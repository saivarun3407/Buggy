"""Probe sweep plan: which read-only probes to run on which inputs.

Fixed rules, no network and no model. :func:`plan` reads the recon records
(``parameter``, ``http_service``, ``graphql``, ``auth_surface``, ``url``) and
returns the probe runs that are worth making, most valuable first, within a
budget. The caller sends each step to the capture server's ``probe_run``; a
positive result is queued, re-proven and graded there, by code.

Only what cannot change state is planned:

* query-string parameters of ``GET`` requests, path segments (for the probes
  that can inject one), and non-credential request headers and cookies, never
  a request body or an auth header or cookie;
* never a parameter that looks like a credential (hint ``auth-like``, or an
  example the pipeline redacted);
* only probes whose requests are read-only: ``sqli`` (no time payloads),
  ``xss_reflected``, ``ssti``, ``open_redirect``, ``path_traversal``, ``rfi``,
  ``ssrf``, ``clickjacking``, ``cors`` and ``graphql_checks``. Probes that write, or that
  need test accounts, are left to a run the operator approves
  (:func:`plan_state_changing`).

Which probe a parameter gets is decided by its hints:

==============  =========================================================
``file-like``   ``path_traversal``, ``rfi``, ``xss_reflected``
``url-like``    ``ssrf``, ``open_redirect``, ``rfi``, ``xss_reflected``
``id-like``     ``sqli``, ``xss_reflected``
``numeric``     ``sqli``, ``xss_reflected``
(none of them)  ``sqli``, ``xss_reflected``, ``ssti``
==============  =========================================================

A URL that still has a placeholder (``/orders/{orderId}/invoice``, from an API
description) cannot be requested as it is. Its placeholders are filled with an
identifier seen in the same place in a concrete URL (recon's, or one a test
account reached); a run whose placeholder nobody has a value for is not
planned and is counted under ``unresolved``, never sent and called clean.

A parameter with a hint gets ``xss_reflected`` as well: a typed value is echoed
into pages as often as free text (a hidden ``next`` field, "page 3 of 9",
"order 1042 not found").

Every live service gets one ``cors`` run, as do the first API ``GET``
endpoints (``MAX_SERVICES``), and every GraphQL endpoint one
``graphql_checks`` run. Pages that hold a state-changing form, and account
and admin pages (``auth_surface``), get one ``clickjacking`` run each.

:func:`by_class` puts the planned runs in testing order (``PROBE_ORDER``).

:func:`plan_leads` plans the runs the lead queue asks for (recon's ranked
surface, scanner hits, the siblings of proven findings) that neither plan
above has made: the same steps, picked by lead instead of by budget order.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

from buggy.findings.model import normalize_endpoint

DEFAULT_BUDGET = 120
MAX_BUDGET = 500
#: The same parameter name on one endpoint (its route template, ids collapsed)
#: is probed on at most this many URLs. Distinct endpoints that share a common
#: name (``/api/users?id`` and ``/api/orders?id``) are each probed.
MAX_URLS_PER_NAME = 2
#: Probes that can inject a path segment (the others take only query/body/form).
PATH_PROBES = frozenset({"path_traversal", "rfi", "open_redirect", "xss_reflected", "sqli"})
#: A header or cookie name whose value is a credential is never probed, so a
#: live session or login is never sent an injection payload. This is on top of
#: the recon ``auth-like`` hint and a redacted example, which catch most; it
#: adds the names recon does not flag (``Authorization``, a bare ``sid``).
_CREDENTIAL_LOCATION = re.compile(
    r"auth|session|sessid|token|secret|bearer|jwt|credential|csrf|xsrf|api[_-]?key"
    r"|password|passwd|signature|cookie|(?:^|[_-])sid(?:$|[_-])",
    re.IGNORECASE,
)
MAX_SERVICES = 10
MAX_GRAPHQL = 5
#: Pages that get a ``clickjacking`` run, at most.
MAX_FRAME_PAGES = 10
#: ``auth_surface`` kinds whose page is worth framing (it holds account data or actions).
FRAME_KINDS = ("account", "admin")
REDACTED = "<redacted>"

#: Lower runs first. The order follows what a positive is worth.
PRIORITY: dict[str, int] = {
    "graphql_checks": 0,
    "path_traversal": 1,
    "ssrf": 1,
    "rfi": 2,
    "sqli": 3,
    "ssti": 4,
    "open_redirect": 5,
    "xss_reflected": 6,
    "clickjacking": 7,
    "cors": 8,
}
TEXT_PROBES = ("sqli", "xss_reflected", "ssti")
#: A valid value for a parameter that takes a URL (a reserved documentation host).
URL_VALUE = "https://example.com/"
#: A baseline value when recon saw the parameter without one.
DEFAULT_VALUE = {
    "path_traversal": "index.html",
    "rfi": "index.html",
    "open_redirect": "/",
    "ssrf": URL_VALUE,
    "sqli": "1",
}


def _attrs(record: dict[str, Any]) -> dict[str, Any]:
    attrs = record.get("attrs")
    return attrs if isinstance(attrs, dict) else {}


def _http_url(value: Any) -> str:
    text = str(value or "").strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    return text if parts.scheme in ("http", "https") and parts.hostname else ""


#: A path segment that is a placeholder, and one that is an object identifier.
_PLACEHOLDER_SEGMENT = re.compile(r"^\{[^{}/]+\}$")
_IDENTIFIER_SEGMENT = re.compile(
    r"^(?:[0-9]+|[0-9a-f]{24}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
    re.IGNORECASE,
)
#: Templated URLs named in the plan's ``unresolved`` list, at most.
MAX_UNRESOLVED_LISTED = 20


def _known_urls(records: dict[str, list[dict[str, Any]]]) -> list[str]:
    """Every URL recon holds, concrete or not: where identifiers for a template are looked up."""
    urls: list[str] = []
    for kind in ("api_operation", "api_profile", "parameter", "url", "endpoint"):
        for record in records.get(kind, []):
            url = _http_url(_attrs(record).get("url")) or _http_url(record.get("value"))
            if url:
                urls.append(url)
    return urls


def _prefix(parts: Any, segments: list[str]) -> str:
    return f"{parts.scheme}://{parts.netloc.lower()}{'/'.join(segments)}"


def _bindings(urls: Iterable[Any], filled: Iterable[Any] = ()) -> dict[str, str]:
    """``{URL up to a path segment: the identifier seen there}``; the first one seen wins.

    ``filled`` are ``{"template", "url"}`` pairs (a test account's walk): the
    value that stood in for the placeholder is taken whatever it looks like. In
    ``urls`` only a segment that is an identifier (digits, a UUID, 24 hex) is.
    """
    found: dict[str, str] = {}
    for pair in filled:
        if not isinstance(pair, dict):
            continue
        template, url = _http_url(pair.get("template")), _http_url(pair.get("url"))
        shape, parts = urlsplit(template).path.split("/"), urlsplit(url)
        segments = parts.path.split("/")
        if not template or not url or len(shape) != len(segments):
            continue
        for index, segment in enumerate(shape):
            if _PLACEHOLDER_SEGMENT.match(segment) and segments[index]:
                found.setdefault(_prefix(parts, segments[:index]), segments[index])
    for raw in urls:
        url = _http_url(raw)
        parts = urlsplit(url)
        segments = parts.path.split("/")
        for index, segment in enumerate(segments):
            if index > 1 and _IDENTIFIER_SEGMENT.match(segment):
                found.setdefault(_prefix(parts, segments[:index]), segment)
    return found


def _resolve(url: str, keep: str, bindings: dict[str, str]) -> str | None:
    """``url`` with its path placeholders filled from ``bindings``; ``None`` when one is unknown.

    ``{keep}`` is left alone: it is the path parameter a probe injects into.
    """
    parts = urlsplit(url)
    segments = parts.path.split("/")
    for index, segment in enumerate(segments):
        if not _PLACEHOLDER_SEGMENT.match(segment) or segment == "{" + keep + "}":
            continue
        value = bindings.get(_prefix(parts, segments[:index]))
        if value is None:
            return None
        segments[index] = value
    return urlunsplit(parts._replace(path="/".join(segments)))


def _resolved(
    steps: list[dict[str, Any]], bindings: dict[str, str]
) -> tuple[list[dict[str, Any]], list[str]]:
    """``(steps with a requestable URL, the templated URLs nobody had an identifier for)``."""
    kept: list[dict[str, Any]] = []
    missing: dict[str, None] = {}
    for step in steps:
        params = step["params"]
        keep = str(params.get("parameter") or "") if params.get("location") == "path" else ""
        url = _resolve(params["url"], keep, bindings)
        if url is None:
            missing.setdefault(params["url"].split("?", 1)[0])
            continue
        kept.append(step if url == params["url"] else {**step, "params": {**params, "url": url}})
    return kept, list(missing)


def _chosen(
    steps: list[dict[str, Any]],
    priority: dict[str, int],
    budget: int,
    share: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    """The first ``budget`` steps in running order.

    The first run of every probe on every host comes before anyone's second,
    and within one probe every endpoint's first input comes before any
    endpoint's second, so a small budget is spread over the endpoints instead
    of spent on the parameters of the first few. A probe of priority 0 is rare
    and aimed at an input that names itself (a GraphQL endpoint, a field that
    takes a URL, a quantity): all of its runs come first. A probe named in
    ``share`` gets that many runs in each turn instead of one.
    """
    nth: dict[tuple[str, str], int] = defaultdict(int)
    spread: list[tuple[int, int, dict[str, Any]]] = []
    for index, step in enumerate(steps):
        endpoint = (step["probe"], normalize_endpoint(step["params"]["url"]))
        spread.append((nth[endpoint], index, step))
        nth[endpoint] += 1
    spread.sort(key=lambda row: row[:2])
    turn: dict[tuple[str, str], int] = defaultdict(int)
    ordered: list[tuple[int, int, str, int, dict[str, Any]]] = []
    for index, (_nth, _index, step) in enumerate(spread):
        key = (step["host"], step["probe"])
        rank = priority[step["probe"]]
        runs = (share or {}).get(step["probe"], 1)
        ordered.append((turn[key] // runs if rank else 0, rank, step["host"], index, step))
        turn[key] += 1
    ordered.sort(key=lambda row: row[:4])
    return [row[4] for row in ordered[:budget]]


def _planned(
    steps: list[dict[str, Any]],
    priority: dict[str, int],
    budget: int,
    bindings: dict[str, str],
    share: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Fill the templated URLs, order the runs, and apply the budget."""
    steps, unresolved = _resolved(steps, bindings)
    chosen = _chosen(steps, priority, budget, share)
    return {
        "steps": chosen,
        "considered": len(steps),
        "left_out": len(steps) - len(chosen),
        "unresolved": unresolved[:MAX_UNRESOLVED_LISTED],
    }


def probes_for(hints: list[str]) -> tuple[str, ...]:
    """The read-only probes a query parameter with these hints gets; ``()`` for a credential."""
    if "auth-like" in hints:
        return ()
    chosen: list[str] = []
    if "file-like" in hints:
        chosen.append("path_traversal")
    if "url-like" in hints:
        chosen += ["ssrf", "open_redirect"]
    if "file-like" in hints or "url-like" in hints:
        chosen.append("rfi")
    if "id-like" in hints or "numeric" in hints:
        chosen.append("sqli")
    return (*chosen, "xss_reflected") if chosen else TEXT_PROBES


def _query_parameters(records: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """GET query parameters by URL, each ``{"name", "example", "hints"}``."""
    by_url: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        attrs = _attrs(record)
        url = _http_url(attrs.get("url"))
        name = str(attrs.get("name") or "")
        method = str(attrs.get("method") or "GET").upper()
        if not url or not name or attrs.get("location") != "query" or method != "GET":
            continue
        if urlsplit(url).query or urlsplit(url).fragment:
            continue  # a parameter record's URL carries no query; anything else is not ours
        hints = [str(h) for h in attrs.get("hints") or [] if isinstance(h, str)]
        by_url[url].append(
            {
                "name": name,
                "example": str(attrs.get("example") or ""),
                "hints": hints,
                "kind": str(attrs.get("kind") or ""),
            }
        )
    return by_url


def _path_placeholder_url(url: str, name: str, example: str) -> str | None:
    """A URL whose path carries the ``{name}`` placeholder the path probes substitute.

    A declared operation already has it (``/files/{id}``); a crawled URL has a
    concrete segment, which is turned back into the placeholder (recon stored
    that segment as the example).
    """
    base = url.split("#", 1)[0].split("?", 1)[0]
    if "{" + name + "}" in base:
        return base
    if not example:
        return None
    segments = base.split("/")
    if example not in segments:
        return None
    segments[len(segments) - 1 - segments[::-1].index(example)] = "{" + name + "}"
    return "/".join(segments)


def _path_parameters(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Path parameters, each ``{"url"`` (with its placeholder) ``, "name", "example", "hints"}``."""
    out: list[dict[str, Any]] = []
    for record in records:
        attrs = _attrs(record)
        url = _http_url(attrs.get("url"))
        name = str(attrs.get("name") or "")
        if not url or not name or attrs.get("location") != "path":
            continue
        example = str(attrs.get("example") or "")
        placeholder = _path_placeholder_url(url, name, example)
        if placeholder is None:
            continue
        hints = [str(h) for h in attrs.get("hints") or [] if isinstance(h, str)]
        out.append({"url": placeholder, "name": name, "example": example, "hints": hints})
    return out


def _is_credential_location(name: str, hints: list[str], example: str) -> bool:
    """Whether a header or cookie named ``name`` carries a credential and must not be probed."""
    return (
        "auth-like" in hints or example == REDACTED or _CREDENTIAL_LOCATION.search(name) is not None
    )


def _header_cookie_parameters(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Non-credential header and cookie parameters, each with its ``location`` kept."""
    out: list[dict[str, Any]] = []
    for record in records:
        attrs = _attrs(record)
        url = _http_url(attrs.get("url"))
        name = str(attrs.get("name") or "")
        location = attrs.get("location")
        if not url or not name or location not in ("header", "cookie"):
            continue
        example = str(attrs.get("example") or "")
        hints = [str(h) for h in attrs.get("hints") or [] if isinstance(h, str)]
        if _is_credential_location(name, hints, example):
            continue
        out.append(
            {"url": url, "name": name, "example": example, "hints": hints, "location": location}
        )
    return out


def _with_siblings(url: str, parameters: list[dict[str, Any]], target: str, value: str) -> str:
    """The URL with the target parameter and its siblings' known values in the query.

    A sibling whose example was redacted (a credential) is left out.
    """
    pairs = [(target, value)]
    pairs += [
        (p["name"], p["example"])
        for p in sorted(parameters, key=lambda p: p["name"])
        if p["name"] != target and p["example"] and p["example"] != REDACTED
    ]
    return f"{url}?{urlencode(pairs)}"


def _baseline(parameter: dict[str, Any], probe: str) -> str:
    """The valid value a run starts from: recon's example, else one of the parameter's kind."""
    if parameter["example"]:
        return parameter["example"]
    value = KIND_VALUES.get(parameter.get("kind") or "")
    # A file or URL probe starts from a file name or a URL whatever the type says.
    if value not in (None, []) and probe not in ("path_traversal", "rfi", "open_redirect"):
        return str(value).lower() if isinstance(value, bool) else str(value)
    return DEFAULT_VALUE.get(probe, "test")


def _reason(kind: str, parameter: dict[str, Any]) -> str:
    hints = parameter["hints"]
    return f"{kind} parameter {parameter['name']!r}" + (f" ({', '.join(hints)})" if hints else "")


def _parameter_steps(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    per_endpoint: dict[tuple[str, str, str], int] = defaultdict(int)

    def within_cap(url: str, name: str, probe: str) -> bool:
        """The same name on one route template is probed on at most MAX_URLS_PER_NAME URLs."""
        key = (normalize_endpoint(url), name, probe)
        if per_endpoint[key] >= MAX_URLS_PER_NAME:
            return False
        per_endpoint[key] += 1
        return True

    by_url = _query_parameters(records)
    for url in sorted(by_url):
        host = urlsplit(url).netloc.lower()
        for parameter in sorted(by_url[url], key=lambda p: p["name"]):
            if parameter["example"] == REDACTED:
                continue
            for probe in probes_for(parameter["hints"]):
                if not within_cap(url, parameter["name"], probe):
                    continue
                value = _baseline(parameter, probe)
                steps.append(
                    {
                        "probe": probe,
                        "host": host,
                        "params": {
                            "url": _with_siblings(url, by_url[url], parameter["name"], value),
                            "parameter": parameter["name"],
                            "method": "GET",
                            "location": "query",
                        },
                        "why": _reason("query", parameter),
                    }
                )
    for parameter in _path_parameters(records):
        url, host = parameter["url"], urlsplit(parameter["url"]).netloc.lower()
        for probe in probes_for(parameter["hints"]):
            if probe not in PATH_PROBES or not within_cap(url, parameter["name"], probe):
                continue
            steps.append(
                {
                    "probe": probe,
                    "host": host,
                    "params": {
                        "url": url,
                        "parameter": parameter["name"],
                        "method": "GET",
                        "location": "path",
                        "value": parameter["example"] or DEFAULT_VALUE.get(probe, "test"),
                    },
                    "why": _reason("path", parameter),
                }
            )
    for parameter in _header_cookie_parameters(records):
        url, host = parameter["url"], urlsplit(parameter["url"]).netloc.lower()
        for probe in probes_for(parameter["hints"]):
            if not within_cap(url, parameter["name"], probe):
                continue
            steps.append(
                {
                    "probe": probe,
                    "host": host,
                    "params": {
                        "url": url,
                        "parameter": parameter["name"],
                        "method": "GET",
                        "location": parameter["location"],
                        "value": parameter["example"] or DEFAULT_VALUE.get(probe, "test"),
                    },
                    "why": _reason(parameter["location"], parameter),
                }
            )
    return steps


def _endpoint_steps(records: list[dict[str, Any]], probe: str, cap: int, why: str) -> list[dict]:
    seen: list[str] = []
    for record in records:
        url = _http_url(_attrs(record).get("url")) or _http_url(record.get("value"))
        if url and url not in seen:
            seen.append(url)
    return [
        {
            "probe": probe,
            "host": urlsplit(url).netloc.lower(),
            "params": {"url": url},
            "why": why,
        }
        for url in sorted(seen)[:cap]
    ]


def _api_reads(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The ``GET`` operations of an API, without a path placeholder: where ``cors`` matters.

    A site's front page is often static while its API, on another path or
    host, is what answers with ``Access-Control-Allow-*`` headers.
    """
    return [
        record
        for record in records
        if str(_attrs(record).get("method") or "").upper() == "GET"
        and "{" not in str(_attrs(record).get("url") or "")
    ]


def _form_writes(form: Any) -> bool:
    return isinstance(form, dict) and str(form.get("method") or "GET").upper() != "GET"


def _frame_steps(records: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """One ``clickjacking`` run per page worth framing: account and admin pages first.

    Pages come from ``auth_surface`` records (kind account or admin) and from
    crawled ``url`` records that carry a form that posts.
    """
    pages: dict[str, str] = {}

    def add(url: str, why: str) -> None:
        page = _http_url(url).split("#", 1)[0]
        if page and page not in pages:
            pages[page] = why

    surfaces = []
    for record in records.get("auth_surface", []):
        attrs = _attrs(record)
        kind = str(attrs.get("kind") or "")
        url = _http_url(attrs.get("url")) or _http_url(record.get("value"))
        if kind in FRAME_KINDS and url:
            surfaces.append((url, f"{kind} page"))
    forms = []
    for record in records.get("url", []):
        raw = _attrs(record).get("form")
        listed = raw if isinstance(raw, list) else []
        if any(_form_writes(form) for form in listed):
            forms.append((str(record.get("value") or ""), "page with a form that posts"))
    # A form's action URL is never framed: it is where the form is sent, and a
    # GET to it can act. Only the page that shows the form is requested.
    for url, why in sorted(surfaces) + sorted(forms):
        add(url, why)
    return [
        {
            "probe": "clickjacking",
            "host": urlsplit(url).netloc.lower(),
            "params": {"url": url},
            "why": why,
        }
        for url, why in list(pages.items())[:MAX_FRAME_PAGES]
    ]


def plan(
    records: dict[str, list[dict[str, Any]]],
    *,
    budget: int = DEFAULT_BUDGET,
    reached: Iterable[Any] = (),
    filled: Iterable[Any] = (),
) -> dict[str, Any]:
    """The probe runs to make, in order, and how many were left out by the budget.

    Returns ``{"steps": [{"probe", "params", "host", "why"}], "considered": n,
    "left_out": n, "unresolved": [templated URL]}``. The first run of every
    probe on every host comes before anyone's second, so a small budget still
    touches every host.

    ``reached`` (concrete URLs a test account reached) and ``filled`` (the
    walk's ``{"template", "url"}`` pairs) give the identifiers that templated
    URLs are filled with, on top of the ones in ``records``.
    """
    budget = max(0, min(int(budget), MAX_BUDGET))
    steps = _endpoint_steps(
        records.get("graphql", []), "graphql_checks", MAX_GRAPHQL, "GraphQL endpoint"
    )
    steps += _parameter_steps(records.get("parameter", []))
    steps += _endpoint_steps(records.get("http_service", []), "cors", MAX_SERVICES, "live service")
    steps += _endpoint_steps(
        _api_reads(records.get("api_operation", [])), "cors", MAX_SERVICES, "API endpoint"
    )
    steps += _frame_steps(records)
    bindings = _bindings([*reached, *_known_urls(records)], filled)
    return _planned(steps, PRIORITY, budget, bindings)


# ── runs that can change state: planned here, sent only after approval ──

DEFAULT_STATE_BUDGET = 15
STATE_METHODS = ("POST", "PUT", "PATCH")
#: Lower runs first.
STATE_PRIORITY: dict[str, int] = {
    "ssrf": 0,
    "numeric_boundary": 0,
    "mass_assignment": 1,
    "sqli": 2,
    "csrf": 3,
    "command_injection": 4,
    "xss_stored": 5,
    "ssti": 6,
    "xss_reflected": 7,
    "xss_blind": 8,
}
#: Runs a probe gets in each turn of a small budget. Injection into a stored
#: query is the costliest bug a body field carries, and every field can carry it.
STATE_SHARE: dict[str, int] = {"sqli": 3}
#: Text fields one ``xss_blind`` run plants in, at most (the probe's own bound).
BLIND_FIELDS = 5
#: A field with one of these words in its name carries a business quantity.
QUANTITY_WORDS = frozenset(
    {
        "quantity", "qty", "amount", "price", "total", "count", "balance", "points", "discount",
        "credit", "credits", "rate", "fee", "cost", "units", "stock", "limit",
    }
)  # fmt: skip
#: A field with one of these words in its name may reach a system command.
COMMAND_WORDS = frozenset({"host", "hostname", "ip", "domain", "cmd", "command", "exec", "ping"})
#: Fields a client should not be able to set; each must be refused or ignored.
PRIVILEGED_FIELDS: dict[str, Any] = {"role": "admin", "isAdmin": True, "admin": True}
_WORDS = re.compile(r"[A-Za-z][a-z0-9]*|[A-Z]+(?![a-z])")
#: A value the server's validation accepts, by what the API description or a
#: browsed request says the field is (``kind``, see ``pipeline/tools/params.py``).
KIND_VALUES: dict[str, Any] = {
    "integer": 1,
    "number": 1,
    "boolean": True,
    "array": [],
    "uuid": "00000000-0000-4000-8000-000000000000",
    "email": "buggy@example.com",
    "uri": "https://example.com/",
    "date": "2024-01-01",
    "date-time": "2024-01-01T00:00:00Z",
}
ENUM_KIND = "enum:"
_ID_SUFFIX = re.compile(r"(?:[_-]?(?:id|uuid))$", re.IGNORECASE)


def _name_words(name: str) -> set[str]:
    """The lower-cased words of a field name (``orderLines[].unitPrice`` -> order, lines, ...)."""
    return {word.lower() for word in _WORDS.findall(name.split(".")[-1])}


def _known_id(name: str, bindings: dict[str, str]) -> str | None:
    """An identifier recon saw for the collection a field refers to (``productId`` -> /products/…)."""
    leaf = name.split(".")[-1].removesuffix("[]")
    stem = _ID_SUFFIX.sub("", leaf).lower()
    if not stem or stem == leaf.lower():
        return None
    for prefix in sorted(bindings):
        if prefix.rsplit("/", 1)[-1].lower() in (stem, f"{stem}s", f"{stem}es"):
            return bindings[prefix]
    return None


def _body_value(parameter: dict[str, Any], bindings: dict[str, str] | None = None) -> Any:
    """A plausible valid value for a body field: its example, else by its kind and name.

    A body the server's validation refuses tests nothing, so a field that
    refers to an object gets an identifier recon saw for that collection, and a
    typed field gets a value of its type.
    """
    example = parameter["example"]
    if example and example != REDACTED:
        try:
            return int(example)
        except ValueError:
            return example
    kind = parameter.get("kind") or ""
    if kind.startswith(ENUM_KIND):
        return kind[len(ENUM_KIND) :]
    hints, words = parameter["hints"], _name_words(parameter["name"])
    known = _known_id(parameter["name"], bindings or {}) if "id-like" in hints else None
    if known is not None and kind in ("", "string", "uuid", "integer"):
        return int(known) if known.isdigit() and kind != "string" else known
    if kind in KIND_VALUES:
        return KIND_VALUES[kind]
    if "numeric" in hints or "id-like" in hints or words & QUANTITY_WORDS:
        return 1
    if words & COMMAND_WORDS:
        return "localhost"  # a value the feature accepts, so the probe has a working baseline
    if "url-like" in hints:
        return URL_VALUE  # "test" is refused by a URL field, and the whole body with it
    return "test"


def _put(body: dict[str, Any], name: str, value: Any) -> None:
    """Set a dotted field in a JSON body; ``a[].b`` becomes a one-element list of objects."""
    cursor: Any = body
    parts = name.split(".")
    for index, part in enumerate(parts):
        last = index == len(parts) - 1
        listed = part.endswith("[]")
        key = part[:-2] if listed else part
        if not key:
            return
        if listed:
            items = cursor.setdefault(key, [{}] if not last else [value])
            if last or not isinstance(items, list) or not items or not isinstance(items[0], dict):
                return
            cursor = items[0]
        elif last:
            cursor[key] = value
        else:
            nxt = cursor.setdefault(key, {})
            if not isinstance(nxt, dict):
                return
            cursor = nxt


def _body_operations(
    records: list[dict[str, Any]],
) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
    """Fields by ``(method, url, kind)`` for the methods that write.

    ``kind`` is ``json`` for a body described by an API specification and
    ``form`` for the fields of an HTML form.
    """
    operations: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        attrs = _attrs(record)
        url = _http_url(attrs.get("url"))
        name = str(attrs.get("name") or "")
        method = str(attrs.get("method") or "").upper()
        kind = {"body": "json", "form": "form"}.get(str(attrs.get("location") or ""))
        # A form recon kept as a form is one whose submission changes something, even
        # when it is sent with GET (a change-password form often is).
        writes = method in STATE_METHODS or (kind == "form" and method == "GET")
        if not url or not name or kind is None or not writes:
            continue
        hints = [str(h) for h in attrs.get("hints") or [] if isinstance(h, str)]
        operations[(method, url, kind)].append(
            {
                "name": name,
                "example": str(attrs.get("example") or ""),
                "hints": hints,
                "kind": str(attrs.get("kind") or ""),
            }
        )
    return operations


def _field_probes(parameter: dict[str, Any]) -> tuple[str, ...]:
    """The state-changing probes one body field gets. A credential field gets none."""
    hints, words = parameter["hints"], _name_words(parameter["name"])
    kind = parameter.get("kind") or ""
    if "auth-like" in hints or parameter["example"] == REDACTED or "[]" in parameter["name"]:
        return ()
    if kind in ("boolean", "array") or kind.startswith(ENUM_KIND):
        return ()  # no payload passes validation; the field still goes in the body
    if words & QUANTITY_WORDS:
        return ("numeric_boundary",)
    if "url-like" in hints or kind == "uri":
        # Most server-side fetches take their URL from a request body (a webhook, an
        # import). The value has to stay a URL, so no other payload goes into it.
        return ("ssrf",)
    if words & COMMAND_WORDS:
        return ("command_injection", "sqli")
    if "numeric" in hints or "id-like" in hints or kind in ("integer", "number", "uuid", "email"):
        return ("sqli",)
    return ("sqli", "ssti", "xss_reflected", "xss_stored")


def plan_state_changing(
    records: dict[str, list[dict[str, Any]]],
    *,
    budget: int = DEFAULT_STATE_BUDGET,
    identity: str = "",
    reached: Iterable[Any] = (),
    filled: Iterable[Any] = (),
) -> dict[str, Any]:
    """Probe runs on request bodies of write operations. Each needs the operator's approval.

    Read from ``parameter`` records whose location is ``body`` (API
    specifications and contracts) or ``form`` (HTML forms that post). For
    every write operation a body is built from the fields recon knows, with
    their examples or a value their name implies. Planned per operation: one
    ``mass_assignment`` run (JSON), one ``xss_blind`` run over its text fields,
    one ``csrf`` run when an ``identity`` is given; and per field
    ``numeric_boundary`` (a business quantity), ``ssrf`` (a field that
    takes a URL), ``command_injection`` (a field that names a host or a
    command) or the injection probes and ``xss_stored``.

    Nothing here is sent by planning. The caller hands each step to
    ``probe_run``, where a run that can change state is held until the
    operator approves that run. ``identity`` (a declared test account) is put
    on every step when given, because write operations usually need a login.
    ``reached`` and ``filled`` are as for :func:`plan`.
    """
    budget = max(0, min(int(budget), MAX_BUDGET))
    steps: list[dict[str, Any]] = []
    bindings = _bindings([*reached, *_known_urls(records)], filled)
    operations = _body_operations(records.get("parameter", []))
    for (method, url, kind), fields in sorted(operations.items()):
        fields = sorted(fields, key=lambda f: f["name"])
        body: dict[str, Any] = {}
        for parameter in fields:
            if parameter["example"] == REDACTED or "auth-like" in parameter["hints"]:
                continue
            if kind == "form":
                # A form field keeps the value the page gave it (a submit button's
                # label, a hidden field), so the server sees the form it sent.
                body[parameter["name"]] = parameter["example"] or str(_body_value(parameter))
            else:
                _put(body, parameter["name"], _body_value(parameter, bindings))
        if not body:
            continue
        host = urlsplit(url).netloc.lower()
        common: dict[str, Any] = {"url": url, "method": method, "body": body}
        if method == "GET":
            # Sent as a query string, and declared state-changing so the gateway holds it.
            common = {"url": f"{url}?{urlencode(body)}", "method": "GET", "state_changing": True}
        if identity:
            common["identity"] = identity
        where = "query" if method == "GET" else kind
        path = urlsplit(url).path
        if kind == "json":
            steps.append(
                {
                    "probe": "mass_assignment",
                    "host": host,
                    "params": {**common, "extra_fields": dict(PRIVILEGED_FIELDS)},
                    "why": f"{method} operation that stores an object",
                }
            )
        if identity:
            # Forgery only means something for a signed-in user's request.
            steps.append(
                {
                    "probe": "csrf",
                    "host": host,
                    "params": {**common, "location": where},
                    "why": f"{method} {path} as a signed-in user, sent from another site",
                }
            )
        texts = [p["name"] for p in fields if "xss_reflected" in _field_probes(p)]
        if texts:
            steps.append(
                {
                    "probe": "xss_blind",
                    "host": host,
                    "params": {**common, "parameters": texts[:BLIND_FIELDS], "location": where},
                    "why": f"text fields of {method} {path}, rendered later by someone else",
                }
            )
        for parameter in fields:
            for probe in _field_probes(parameter):
                params = dict(common)
                if probe == "numeric_boundary":
                    if kind == "form":
                        continue  # the boundary probe sends JSON
                    params.update({"field": parameter["name"], "values": [-1, 0]})
                else:
                    params.update({"parameter": parameter["name"], "location": where})
                    if probe == "sqli":
                        params["allow_time"] = False
                steps.append(
                    {
                        "probe": probe,
                        "host": host,
                        "params": params,
                        "why": f"body field {parameter['name']!r} of {method} {urlsplit(url).path}",
                    }
                )
    return _planned(steps, STATE_PRIORITY, budget, bindings, STATE_SHARE)


# ── bug classes: the order they are tested in, and what tests each ──────

#: The class every planned probe tests (the probe registry's own classes).
PROBE_CLASS: dict[str, str] = {
    "idor": "access_control",
    "idor_write": "access_control",  # planned by capture.authz_matrix.plan_access_probes
    "idor_read_body": "access_control",  # likewise
    "sqli": "injection",
    "xss_reflected": "xss",
    "xss_stored": "xss",
    "xss_blind": "xss",
    "xss_dom": "xss",
    "command_injection": "injection",
    "ssti": "injection",
    "path_traversal": "file_handling",
    "rfi": "file_handling",
    "clickjacking": "misconfiguration",
    "csrf": "csrf",
    "ssrf_canary": "ssrf",
    "ssrf": "ssrf",
    "open_redirect": "open_redirect",
    "numeric_boundary": "business_logic",
    "mass_assignment": "api",
    "graphql_checks": "graphql",
    "cors": "misconfiguration",
    "jwt_alg_none": "auth_session",
}
#: The order the probes run in: access control first, then injection, XSS, file
#: inclusion, framing, forgery, server-side requests, then the rest.
PROBE_ORDER: tuple[str, ...] = tuple(PROBE_CLASS)
#: The coverage table's order: each class where its first probe runs, then the
#: classes no probe tests. Every class of the findings model is here.
CLASS_ORDER: tuple[str, ...] = (
    *dict.fromkeys(PROBE_CLASS.values()),
    "crypto",
    "info_exposure",
)
#: Why a class has no automatic check at all (it is left to the scanner or the agent stage).
NO_AUTOMATIC_CHECK: dict[str, str] = {
    "auth_session": "needs a session token to tamper with, which only the agent stage handles",
    "crypto": "no automatic check exists; scanner results and the agent stage cover it",
    "info_exposure": "covered by the scanner's known issues, not by a probe",
}


def class_of(probe: str) -> str:
    """The bug class a probe tests; ``""`` for a name that is not a planned probe."""
    return PROBE_CLASS.get(probe, "")


def by_class(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``steps`` in testing order (``PROBE_ORDER``); the order of one probe's runs is kept.

    A probe outside ``PROBE_ORDER`` runs after all of them, by its class.
    """

    def rank(step: dict[str, Any]) -> tuple[int, int]:
        probe = str(step.get("probe"))
        if probe in PROBE_ORDER:
            return PROBE_ORDER.index(probe), 0
        cls = class_of(probe)
        return len(PROBE_ORDER), CLASS_ORDER.index(cls) if cls in CLASS_ORDER else len(CLASS_ORDER)

    return sorted(steps, key=rank)


# ── leads: the runs the lead queue asks for and no plan above made ──────

DEFAULT_LEAD_BUDGET = 40
#: A lead's suggested check that is a request to make by hand, not a probe.
LEAD_MANUAL = "http_send"
#: Read-only probes that can be aimed at a query parameter recon holds no record of.
LEAD_QUERY_PROBES = frozenset(
    {"sqli", "xss_reflected", "ssti", "path_traversal", "rfi", "open_redirect", "ssrf"}
)
#: Why a lead was not turned into a run.
LEAD_NO_CHECK = "it names no automatic check; it is left to you or the agent stage"
LEAD_BY_MATRIX = (
    "access control is tested by the account matrix (two test accounts and an object one of "
    "them owns), which the idor probe would only repeat"
)
LEAD_OFF = "its check is switched off for this run (a probe budget of 0)"
LEAD_NO_INPUT = "no input that the check could be aimed at is known at its endpoint"
LEAD_NO_IDENTIFIER = "its endpoint has an object id nobody has a value for"


def _route(url: str) -> str:
    """The endpoint a URL is one case of: no query, every id and placeholder as ``{id}``."""
    segments = normalize_endpoint(url).split("/")
    return "/".join("{id}" if _PLACEHOLDER_SEGMENT.match(s) else s for s in segments)


def step_key(step: dict[str, Any]) -> tuple[str, str, str]:
    """``(probe, endpoint, parameter)``: what one run tests, whatever object id it was sent to."""
    params = step["params"]
    return (
        str(step["probe"]),
        _route(str(params["url"])),
        str(params.get("parameter") or params.get("field") or ""),
    )


def _lead_query_step(
    lead: dict[str, Any], records: list[dict[str, Any]], bindings: dict[str, str]
) -> dict[str, Any] | str:
    """A run of the lead's probe on its query parameter, which no plan has: the step, or why not.

    Recon saw the endpoint but never this parameter on it (a sibling of a
    proven finding often takes the same, unlinked, parameter). Never a
    credential, never a parameter recon knows as a body or path input, and only
    on a ``GET``: the run stays read-only.
    """
    endpoint, name, probe = str(lead["endpoint"]).split("?", 1)[0], lead["parameter"], lead["probe"]
    known = [
        _attrs(r)
        for r in records
        if _attrs(r).get("name") == name
        and _route(str(_attrs(r).get("url") or "")) == _route(endpoint)
    ]
    example = next((str(a.get("example") or "") for a in known), "")
    hints = [str(h) for a in known for h in a.get("hints") or []]
    if (
        probe not in LEAD_QUERY_PROBES
        or not _http_url(endpoint)
        or str(lead.get("method") or "GET").upper() != "GET"
        or any(a.get("location") != "query" for a in known)
        or _is_credential_location(name, hints, example)
    ):
        return LEAD_NO_INPUT
    url = _resolve(endpoint, "", bindings)
    if url is None:
        return LEAD_NO_IDENTIFIER
    value = _baseline({"example": example, "kind": ""}, probe)
    return {
        "probe": probe,
        "host": urlsplit(url).netloc.lower(),
        "params": {
            "url": f"{url}?{urlencode([(name, value)])}",
            "parameter": name,
            "method": "GET",
            "location": "query",
        },
        "why": f"lead: query parameter {name!r}, not seen on this endpoint by recon",
    }


def plan_leads(
    records: dict[str, list[dict[str, Any]]],
    leads: Iterable[dict[str, Any]],
    *,
    done: Iterable[tuple[str, str, str]] = (),
    budget: int = DEFAULT_LEAD_BUDGET,
    identity: str = "",
    reached: Iterable[Any] = (),
    filled: Iterable[Any] = (),
    reads: bool = True,
    writes: bool = True,
) -> dict[str, Any]:
    """The probe runs the queued leads ask for that have not been made yet. No model.

    A lead is ``{"id", "class", "endpoint", "method", "parameter", "probe"}``:
    a place recon, the scanner or a proven finding's siblings called worth
    testing, with the check it suggests (``probe``, may be empty). Its runs are
    the ones :func:`plan` and :func:`plan_state_changing` would make at that
    endpoint (and parameter, when the lead names one) for that probe, or for
    the probes of the lead's class when it suggests none that is planned here.
    So a lead reaches the runs a budget left out, with the same bodies,
    baselines and filled identifiers. A lead that names a query parameter
    recon has no record of gets one run on it (:func:`_lead_query_step`).

    ``done`` holds the :func:`step_key` of every run already planned: none is
    planned twice. ``reads`` / ``writes`` switch the read-only and the
    state-changing runs off (a budget of 0 for that side of the hunt).

    Returns ``{"steps": [step + "leads": [lead id]], "left_out": n,
    "covered": [lead id], "skipped": {lead id: reason}}``. ``covered`` are the
    leads whose every run was already made; ``skipped`` the leads no run could
    be planned for. The first run of every lead comes before any lead's second.
    """
    budget = max(0, min(int(budget), MAX_BUDGET))
    known = {"reached": list(reached), "filled": list(filled)}
    plans = [plan(records, budget=MAX_BUDGET, **known)] if reads else []
    if writes:
        plans.append(plan_state_changing(records, budget=MAX_BUDGET, identity=identity, **known))
    pool = [step for planned in plans for step in planned["steps"]]
    unresolved = [url for planned in plans for url in planned["unresolved"]]
    planned_probes = {*(PRIORITY if reads else ()), *(STATE_PRIORITY if writes else ())}
    bindings = _bindings([*known["reached"], *_known_urls(records)], known["filled"])
    seen = set(done)
    per_lead: list[list[dict[str, Any]]] = []
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    covered: list[str] = []
    skipped: dict[str, str] = {}
    for lead in leads:
        probe, route = str(lead.get("probe") or ""), _route(str(lead.get("endpoint") or ""))
        name = str(lead.get("parameter") or "")
        probes = (
            {probe}
            if probe in planned_probes
            else {p for p in planned_probes if PROBE_CLASS.get(p) == lead.get("class")}
        )
        if probe == LEAD_MANUAL or not probes:
            every = {*PRIORITY, *STATE_PRIORITY}
            why = LEAD_NO_CHECK
            if probe == LEAD_MANUAL:
                pass
            elif probe in every or any(PROBE_CLASS.get(p) == lead.get("class") for p in every):
                why = LEAD_OFF
            elif lead.get("class") == "access_control":
                why = LEAD_BY_MATRIX
            skipped[lead["id"]] = why
            continue
        matched = [
            step
            for step in pool
            if step["probe"] in probes
            and step_key(step)[1] == route
            and (not name or step_key(step)[2] == name)
        ]
        # The lead's own method when a run has it; a sibling lead may not know the method.
        method = str(lead.get("method") or "GET").upper()
        same = [s for s in matched if str(s["params"].get("method") or "GET").upper() == method]
        matched = same or matched
        if not matched and name and reads:
            made = _lead_query_step(
                {**lead, "probe": probe, "parameter": name}, records.get("parameter", []), bindings
            )
            if isinstance(made, str):
                skipped[lead["id"]] = made
                continue
            matched = [made]
        if not matched:
            templated = any(_route(url) == route for url in unresolved)
            skipped[lead["id"]] = LEAD_NO_IDENTIFIER if templated else LEAD_NO_INPUT
            continue
        fresh: list[dict[str, Any]] = []
        for step in matched:
            key = step_key(step)
            if key in by_key:
                by_key[key]["leads"].append(lead["id"])
            elif key not in seen:
                by_key[key] = {**step, "leads": [lead["id"]]}
                fresh.append(by_key[key])
        if fresh:
            per_lead.append(fresh)
        elif not any(lead["id"] in step["leads"] for step in by_key.values()):
            covered.append(lead["id"])
    steps = [
        step
        for turn in range(max(map(len, per_lead), default=0))
        for mine in per_lead
        for step in mine[turn : turn + 1]
    ]
    return {
        "steps": steps[:budget],
        "left_out": max(0, len(steps) - budget),
        "covered": covered,
        "skipped": skipped,
    }


__all__ = [
    "CLASS_ORDER",
    "DEFAULT_LEAD_BUDGET",
    "NO_AUTOMATIC_CHECK",
    "PROBE_CLASS",
    "PROBE_ORDER",
    "by_class",
    "class_of",
    "DEFAULT_BUDGET",
    "DEFAULT_STATE_BUDGET",
    "MAX_BUDGET",
    "PRIORITY",
    "STATE_PRIORITY",
    "plan",
    "plan_leads",
    "plan_state_changing",
    "probes_for",
    "step_key",
]
