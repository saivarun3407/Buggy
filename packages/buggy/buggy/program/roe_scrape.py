"""Scrape a program's rules-of-engagement page into an :class:`OfficialScope`.

The operator gives a link; this fetches the page (following the given URL and,
when the page points at an obvious scope/policy subpage on the same host, that
too), turns the HTML into text, and pulls out the assets listed under
in-scope and out-of-scope headings: domains, ``*.`` wildcards, URLs, IP
addresses and CIDRs.

Nothing here is trusted or enforced on its own. The page is untrusted text:
assets are only extracted by pattern, never executed, and the operator
confirms the in/out lists before :func:`buggy.program.importer.build_documents`
writes the enforced RoE (approval still required for anything state-changing).
A scrape is a convenience over typing ``--scope`` by hand, not an official
source — it is recorded as ``source="rules-of-engagement page (scraped)"``.
"""

from __future__ import annotations

import html
import html.parser
import ipaddress
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from hashlib import sha256
from urllib.parse import urljoin, urlsplit

from buggy.program.importer import OfficialScope, ScopeImportError

#: Cap on bytes read from a page, so a huge or hostile page cannot exhaust memory.
MAX_PAGE_BYTES = 5 * 1024 * 1024
#: HTTP timeout per request.
TIMEOUT = 20.0
USER_AGENT = "buggy-scope-import/1 (authorized security testing)"
#: At most this many extra same-host pages are fetched looking for the scope.
MAX_EXTRA_PAGES = 3

#: Headings that open an out-of-scope / exclusions section.
_OUT_HEADING = re.compile(
    r"\b(out[\s-]*of[\s-]*scope|not\s+in\s+scope|exclusion|excluded|ineligible|"
    r"out[\s-]*of[\s-]*bounds|do\s+not\s+test)\b",
    re.IGNORECASE,
)
#: Headings that open an in-scope / targets section.
_IN_HEADING = re.compile(
    r"\b(in[\s-]*scope|in\s+scope|scope|targets?|assets?|domains?|eligible)\b",
    re.IGNORECASE,
)
#: A link worth following to find the scope when the first page is thin.
_SCOPE_LINK = re.compile(
    r"scope|policy|rules|engagement|targets?|bug[\s-]*bounty|program|security",
    re.IGNORECASE,
)
#: The program forbids automated scanning.
_NO_AUTOMATION = re.compile(
    r"no\s+automated|do\s+not\s+use\s+automated|automated\s+(scanning|tools?)\s+"
    r"(is|are)\s+(not\s+)?(allowed|permitted|prohibited|forbidden)|no\s+scanners?",
    re.IGNORECASE,
)

# Asset patterns, applied to one line of text.
_URL = re.compile(r"\bhttps?://[^\s<>\"')]+", re.IGNORECASE)
_WILDCARD = re.compile(r"(?<![\w.])\*{1,2}\.[a-z0-9.-]+\.[a-z]{2,}\b", re.IGNORECASE)
_CIDR = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b")
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_DOMAIN = re.compile(
    r"(?<![\w@.])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.IGNORECASE
)
#: File-ish hosts we never want to read as a domain (e.g. ``report.pdf``).
_FILE_SUFFIX = re.compile(
    r"\.(?:png|jpe?g|gif|svg|webp|pdf|docx?|xlsx?|csv|zip|gz|md|txt|json|ya?ml)$", re.IGNORECASE
)


@dataclass(slots=True)
class _Extraction:
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    no_automated_tools: bool = False
    title: str = ""


# ── HTML → text ──────────────────────────────────────────────────────


class _TextExtractor(html.parser.HTMLParser):
    """Turn HTML into newline-separated text, keeping list/row/heading breaks.

    Links are emitted inline as ``text <href>`` so the scope-link finder and the
    asset patterns both see the destination.
    """

    _BLOCK = {
        "p", "div", "br", "li", "tr", "ul", "ol", "table", "section", "article",
        "h1", "h2", "h3", "h4", "h5", "h6", "header", "footer", "td", "th", "pre",
    }  # fmt: skip
    _SKIP = {"script", "style", "noscript", "svg"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.links: list[str] = []
        self._skip = 0
        self._title_next = False
        self.title = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self._SKIP:
            self._skip += 1
        if tag == "title":
            self._title_next = True
        if tag in self._BLOCK:
            self.parts.append("\n")
        if tag == "a":
            for name, value in attrs:
                if name == "href" and value:
                    self.parts.append(f" {value} ")
                    self.links.append(value)

    def handle_endtag(self, tag: str) -> None:
        if tag in self._SKIP and self._skip:
            self._skip -= 1
        if tag in self._BLOCK:
            self.parts.append("\n")
        if tag == "title":
            self._title_next = False

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        if self._title_next and not self.title:
            self.title = data.strip()
        self.parts.append(data)

    def text(self) -> str:
        return html.unescape("".join(self.parts))


def html_to_text(body: str) -> tuple[str, list[str], str]:
    """``(text, links, title)`` for an HTML document (or plain text)."""
    parser = _TextExtractor()
    try:
        parser.feed(body)
    except (AssertionError, ValueError):
        pass
    text = parser.text()
    # Collapse runs of blank lines so sections stay close to their heading.
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n[ \t]*\n+", "\n", text)
    return text.strip(), parser.links, parser.title


# ── asset extraction ─────────────────────────────────────────────────


def _assets_in_line(line: str) -> list[str]:
    """Every asset-looking token on one line, normalised, order preserved."""
    found: list[str] = []

    def add(value: str) -> None:
        value = value.strip().strip(".,;:)]}\"'").lower()
        if value and value not in found:
            found.append(value)

    for match in _URL.findall(line):
        host = urlsplit(match if "//" in match else "//" + match).hostname
        if host:
            add(host)
    for match in _WILDCARD.findall(line):
        add(match)
    for match in _CIDR.findall(line):
        add(match)
    # Bare IPs that are not part of a CIDR already captured.
    line_no_cidr = _CIDR.sub(" ", line)
    for match in _IPV4.findall(line_no_cidr):
        try:
            ipaddress.ip_address(match)
        except ValueError:
            continue
        add(match)
    for match in _DOMAIN.findall(line):
        if _FILE_SUFFIX.search(match):
            continue
        add(match)
    return found


def extract_scope(text: str, *, title: str = "") -> _Extraction:
    """Split a page's text into in-scope and out-of-scope assets by section.

    A line that matches an out-of-scope heading starts an out-of-scope section;
    an in-scope heading starts an in-scope section. Assets before any heading,
    or under an in-scope heading, are candidates for in-scope; assets under an
    out-of-scope heading are out. An asset that appears in both lists is out
    (an exclusion never loses to a candidate).
    """
    out = _Extraction(title=title)
    section = "in"  # assets before any heading are candidate in-scope
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        heading = len(line) <= 80
        if heading and _OUT_HEADING.search(line):
            section = "out"
        elif heading and _IN_HEADING.search(line) and not _OUT_HEADING.search(line):
            section = "in"
        bucket = out.out_of_scope if section == "out" else out.in_scope
        for asset in _assets_in_line(line):
            if asset not in bucket:
                bucket.append(asset)
    if _NO_AUTOMATION.search(text):
        out.no_automated_tools = True
    # An exclusion wins over a candidate.
    out.in_scope = [a for a in out.in_scope if a not in out.out_of_scope]
    return out


# ── fetching ─────────────────────────────────────────────────────────


def _fetch(url: str) -> tuple[str, bytes]:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ScopeImportError(f"{url!r} is not an http(s) URL")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310 - scheme checked
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # noqa: S310
            raw = response.read(MAX_PAGE_BYTES + 1)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise ScopeImportError(f"could not fetch {url}: {exc}") from exc
    if len(raw) > MAX_PAGE_BYTES:
        raw = raw[:MAX_PAGE_BYTES]
    return raw.decode("utf-8", "replace"), raw


def _scope_subpages(base_url: str, links: list[str]) -> list[str]:
    """Same-host links whose href looks like a scope/policy page, de-duplicated."""
    base_host = urlsplit(base_url).hostname
    out: list[str] = []
    for href in links:
        target = urljoin(base_url, href)
        parts = urlsplit(target)
        if parts.scheme not in ("http", "https") or parts.hostname != base_host:
            continue
        if target.rstrip("/") == base_url.rstrip("/"):
            continue
        if _SCOPE_LINK.search(parts.path) and target not in out:
            out.append(target)
    return out[:MAX_EXTRA_PAGES]


def from_roe_url(url: str, *, follow: bool = True) -> OfficialScope:
    """Fetch a rules-of-engagement page and scrape its scope into OfficialScope.

    With ``follow`` (default), same-host scope/policy subpages the page links to
    are also fetched and merged, so a program's landing page that points at its
    policy still yields the scope. The operator reviews the result before it is
    written; nothing here enforces anything.
    """
    body, raw = _fetch(url)
    text, links, title = html_to_text(body)
    merged = extract_scope(text, title=title)
    digests = [sha256(raw).hexdigest()]
    pages = [url]

    if follow and len(merged.in_scope) < 2:
        for sub in _scope_subpages(url, links):
            try:
                sub_body, sub_raw = _fetch(sub)
            except ScopeImportError:
                continue
            sub_text, _sub_links, _sub_title = html_to_text(sub_body)
            part = extract_scope(sub_text)
            for asset in part.in_scope:
                if asset not in merged.in_scope and asset not in merged.out_of_scope:
                    merged.in_scope.append(asset)
            for asset in part.out_of_scope:
                if asset not in merged.out_of_scope:
                    merged.out_of_scope.append(asset)
            merged.no_automated_tools = merged.no_automated_tools or part.no_automated_tools
            digests.append(sha256(sub_raw).hexdigest())
            pages.append(sub)
            if len(merged.in_scope) >= 2:
                break

    merged.in_scope = [a for a in merged.in_scope if a not in merged.out_of_scope]
    if not merged.in_scope:
        raise ScopeImportError(
            f"no in-scope asset found on {url}. The page may need JavaScript, or the scope may "
            "be behind a login — download it and pass the text with --scope-file, or list the "
            "assets with --scope."
        )

    host = urlsplit(url).hostname or "roe"
    handle = re.sub(r"[^a-z0-9_-]+", "-", host.lower()).strip("-")[:100] or "roe"
    return OfficialScope(
        platform="roe",
        handle=handle,
        name=title or host,
        url=url,
        in_scope=merged.in_scope,
        out_of_scope=merged.out_of_scope,
        no_automated_tools=merged.no_automated_tools,
        policy_excerpt=text[:1000],
        policy_notes=[f"scraped from {p}" for p in pages],
        source="rules-of-engagement page (scraped)",
        source_sha256=",".join(digests),
    )


__all__ = [
    "MAX_EXTRA_PAGES",
    "MAX_PAGE_BYTES",
    "extract_scope",
    "from_roe_url",
    "html_to_text",
]
