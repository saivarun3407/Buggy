"""Server-side request forgery probe that needs no callback host.

``ssrf`` (never more than ``SSRF_MAX_REQUESTS``) asks whether one named
parameter makes the server fetch the URL it is given. The only destinations it
names are the target's own public pages and one host under the reserved
``.example`` TLD that nobody resolves; an internal address is never sent.

1. the original value (baseline, and a control);
2. two reference pages fetched directly, without credentials: the target's
   front page and a random path that does not exist on it;
3. the parameter set to each of those two URLs and to
   ``http://<random>.example/``;
4. when a callback listener is configured, the parameter set to a canary URL.

Three proofs, each with its control:

* ``response_content``: the answer to the front-page URL carries text that
  only the front page has (not the missing page, the baseline or the answer
  to the unresolvable host), and the answer to the missing-page URL does not.
  The response follows the URL, so the server fetched it and returned it.
* ``resolver_error``: the answer to the unresolvable host carries the name
  resolution failure of an HTTP client library, and the answers to the
  target's own URLs do not. The server tried to reach the host it was given.
* ``callback``: the canary URL was fetched (``capture/canary.py``).

Without a proof the verdict is ``false`` only when a callback listener was
there to catch a blind fetch; otherwise a blind fetch cannot be ruled out and
the verdict is ``null``.
"""

from __future__ import annotations

import html
import re
import secrets
from typing import Any
from urllib.parse import urljoin

from buggy.capture.probes.base import Context, ProbeResult, text
from buggy.capture.probes.injection import _outcome
from buggy.capture.probes.misc import _guarded, _target, random_host
from buggy.capture.probes.web import _GetRun, _origin, _wait_seconds
from buggy.capture.probes.xss import _header, _PathTarget
from buggy.capture.store import Capture

SSRF_PROBE = "ssrf"
SSRF_CLASS = "ssrf"
SSRF_CWE = "CWE-918"
# baseline + 2 reference pages (each may redirect once) + 3 URLs in the parameter + the canary URL
SSRF_MAX_REQUESTS = 9
SSRF_WAIT_SECONDS = 3.0
SSRF_MAX_WAIT_SECONDS = 10.0
SSRF_REMEDIATION = (
    "Do not fetch caller-supplied URLs server-side. If required, resolve and validate the "
    "destination against an allow-list and block internal, link-local and metadata ranges, "
    "re-checking the address after every redirect; return a fixed error, never the HTTP "
    "client's own message or the fetched body."
)
SSRF_CONTROL = (
    "the target's front page and a random missing page are fetched directly and then named in "
    "the parameter: text that only the front page has must come back for its URL and not for "
    "the missing page's, the baseline or an unresolvable host; a resolver error must appear "
    "for the unresolvable host only"
)
FRAGMENT_LENGTH = 40
FRAGMENT_COUNT = 8
MIN_FRAGMENT = 12  # shorter text (a short title, a tiny page) proves nothing
#: What an HTTP client library says when a host name does not resolve.
RESOLVER_ERROR = re.compile(
    r"getaddrinfo|ENOTFOUND|EAI_AGAIN|EAI_NONAME|name or service not known"
    r"|nodename nor servname provided|temporary failure in name resolution"
    r"|no address associated with hostname|name does not resolve"
    r"|could(?: not|n't) resolve host|UnknownHostException|NameResolutionError"
    r"|failed to resolve '|no such host|php_network_getaddresses|ERR_NAME_NOT_RESOLVED"
    r"|failed to lookup address information|remote name could not be resolved"
    r"|no such host is known",
    re.IGNORECASE,
)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TAG = re.compile(r"<[^>]*>")
_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
_NOISE = re.compile(r"\\[nrt]|[\s\\]+")


def _plain(value: str) -> str:
    """``value`` as it reads once JSON and HTML escaping and all whitespace are taken off.

    A fetched page may come back inside a JSON string or an HTML attribute;
    both sides of every comparison go through this.
    """
    value = _UNICODE_ESCAPE.sub(lambda match: chr(int(match.group(1), 16)), value)
    return _NOISE.sub("", html.unescape(value))


def _forms(page: str) -> tuple[str, str]:
    """``page`` with and without its markup: an excerpt or a preview often has the tags taken out."""
    return _plain(page), _plain(_TAG.sub(" ", page))


def _within(piece: str, page: str) -> bool:
    return any(piece in form for form in _forms(page))


def fragments(page: str) -> list[str]:
    """Pieces of ``page`` that show it was fetched: its title and evenly spaced runs of text."""
    found: list[str] = []
    title = _TITLE.search(page)
    if title:
        found.append(_plain(title.group(1)))
    for flat in _forms(page):
        step = max(1, (len(flat) - FRAGMENT_LENGTH) // FRAGMENT_COUNT)
        for start in range(0, max(1, len(flat) - FRAGMENT_LENGTH + 1), step):
            found.append(flat[start : start + FRAGMENT_LENGTH])
    return [piece for piece in dict.fromkeys(found) if len(piece) >= MIN_FRAGMENT]


def ssrf(ctx: Context, params: dict[str, Any]) -> ProbeResult:
    """Does one named parameter make the server fetch the URL it is given?"""
    run = _GetRun(
        ctx,
        _target(params, _PathTarget),
        probe=SSRF_PROBE,
        vuln_class=SSRF_CLASS,
        cwe=SSRF_CWE,
        remediation=SSRF_REMEDIATION,
        control=SSRF_CONTROL,
        bound=SSRF_MAX_REQUESTS,
    )
    wait = _wait_seconds(params, SSRF_WAIT_SECONDS, SSRF_MAX_WAIT_SECONDS)
    return _guarded(run, lambda r: _examine(r, wait))


def _reference(run: _GetRun, role: str, url: str) -> tuple[str, Capture]:
    """``(url, its page)`` fetched directly without credentials, one same-site redirect followed."""
    page = run.fetch(role, "GET", url, note=f"reference page ({role})", anonymous=True)
    location = _header(page, "location")
    if page.status is not None and 300 <= page.status < 400 and location:
        onward = urljoin(url, location)
        if _origin(onward) == _origin(url):
            url = onward.split("#", 1)[0]
            page = run.fetch(f"{role}_redirect", "GET", url, note="its redirect", anonymous=True)
    return url, page


def _examine(run: _GetRun, wait: float) -> ProbeResult:
    ctx, target = run.ctx, run.target
    parameter = target.parameter
    baseline = run.send("baseline", target.value, "baseline (original value)")
    if baseline.error or baseline.status is None:
        return run.result(
            None, f"the baseline request failed ({_outcome(baseline)}); nothing to compare against"
        )
    origin = _origin(target.request(target.value)[0])
    own_url, own_page = _reference(run, "reference_page", f"{origin}/")
    missing_url = f"{origin}/bg{secrets.token_hex(6)}"
    _url, missing_page = _reference(run, "reference_missing", missing_url)
    unresolvable = f"http://{random_host()}/"
    run.info.update({"own_url": own_url, "missing_url": missing_url, "unresolvable": unresolvable})

    answers: dict[str, Capture] = {}
    for role, value in (
        ("own_page", own_url),
        ("own_missing", missing_url),
        ("unresolvable", unresolvable),
    ):
        answers[role] = run.send(role, value, f"URL in the parameter ({role})")
        if answers[role].error or answers[role].status is None:
            run.unresolved.append(f"the {role} request got no answer ({_outcome(answers[role])})")
    token = ""
    if ctx.canary is not None and ctx.canary.available:
        token, canary_url = ctx.canary.mint(ctx.engagement)
        run.send("callback", canary_url, "URL in the parameter (callback listener)")
    run.info["statuses"] = {role: capture.status for role, capture in answers.items()}

    # Proof 1: the response follows the URL.
    # A response that only echoes the URL it was given must not count as its content.
    elsewhere = [text(c) for c in (missing_page, baseline, answers["unresolvable"])] + [own_url]
    only_own = [
        piece
        for piece in fragments(text(own_page))
        if not any(_within(piece, other) for other in elsewhere)
    ]
    returned = [piece for piece in only_own if _within(piece, text(answers["own_page"]))]
    for_missing = [piece for piece in only_own if _within(piece, text(answers["own_missing"]))]
    run.info["content"] = {
        "fragments_only_on_the_front_page": len(only_own),
        "returned_for_its_url": len(returned),
        "returned_for_the_missing_page": len(for_missing),
    }
    if returned and not for_missing:
        run.technique = "response_content"
        return run.result(
            True,
            f"{parameter!r} makes the server fetch a URL and return what it finds: given "
            f"{own_url}, the response (HTTP {answers['own_page'].status}) carries that page's "
            f"own text ({returned[0][:60]!r}); given a page that does not exist, the baseline "
            "value or a host that does not resolve, it does not. Internal addresses were not "
            "requested",
        )

    # Proof 2: the HTTP client's own resolver error, for the unresolvable host only.
    error = RESOLVER_ERROR.search(text(answers["unresolvable"]))
    elsewhere_too = any(
        RESOLVER_ERROR.search(text(answers[role])) for role in ("own_page", "own_missing")
    )
    run.info["resolver_error"] = error.group(0) if error else None
    if error and not elsewhere_too:
        run.technique = "resolver_error"
        return run.result(
            True,
            f"{parameter!r} makes the server try to reach the host it is given (blind): for "
            f"{unresolvable}, a host that does not exist, the response (HTTP "
            f"{answers['unresolvable'].status}) carries the HTTP client's resolver error "
            f"({error.group(0)!r}); for the target's own URLs it does not. The fetched content "
            "is not returned and internal addresses were not requested",
        )

    # Proof 3: the callback.
    if token and ctx.canary is not None:
        hits = ctx.canary.wait_for_hit(ctx.engagement, token, timeout=wait)
        run.info["callbacks"] = [hit.to_dict() for hit in hits]
        if hits:
            run.technique = "callback"
            return run.result(
                True,
                f"{parameter!r} makes the server fetch the URL it is given: the callback "
                f"listener was called from {hits[0].remote}",
            )
    if run.unresolved:
        return run.result(None, "cannot tell: " + "; ".join(run.unresolved))
    if token:
        return run.result(
            False,
            f"no server-side request through {parameter!r}: no fetched content, no resolver "
            f"error and no callback (waited {wait:g} s)",
        )
    return run.result(
        None,
        f"no fetched content and no resolver error through {parameter!r}, but a blind fetch "
        "cannot be ruled out without a callback listener (BUGGY_CANARY_BASE_URL); cannot tell",
    )


__all__ = ["RESOLVER_ERROR", "SSRF_MAX_REQUESTS", "fragments", "ssrf"]
