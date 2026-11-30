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
  ``clickjacking``, ``cors`` and ``graphql_checks``. Probes that write, or that
  need test accounts, are left to a run the operator approves
  (:func:`plan_state_changing`).

Which probe a parameter gets is decided by its hints:

==============  =====================================
``file-like``   ``path_traversal``, ``rfi``
``url-like``    ``open_redirect``, ``rfi``
``id-like``     ``sqli``
``numeric``     ``sqli``
(none of them)  ``sqli``, ``xss_reflected``, ``ssti``
==============  =====================================

Every live service gets one ``cors`` run and every GraphQL endpoint one
``graphql_checks`` run. Pages that hold a state-changing form, and account
and admin pages (``auth_surface``), get one ``clickjacking`` run each.

:func:`by_class` puts the planned runs in testing order (``PROBE_ORDER``).
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any
from urllib.parse import urlencode, urlsplit

from buggy.findings.model import normalize_endpoint

DEFAULT_BUDGET = 120
MAX_BUDGET = 500
#: The same parameter name on one endpoint (its route template, ids collapsed)
#: is probed on at most this many URLs. Distinct endpoints that share a common
#: name (``/api/users?id`` and ``/api/orders?id``) are each probed.
MAX_URLS_PER_NAME = 2
#: Probes that can inject a path segment (the others take only query/body/form).
PATH_PROBES = frozenset({"path_traversal", "rfi", "open_redirect", "xss_reflected"})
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
    "rfi": 2,
    "sqli": 3,
    "ssti": 4,
    "open_redirect": 5,
    "xss_reflected": 6,
    "clickjacking": 7,
    "cors": 8,
}
TEXT_PROBES = ("sqli", "xss_reflected", "ssti")
#: A baseline value when recon saw the parameter without one.
DEFAULT_VALUE = {
    "path_traversal": "index.html",
    "rfi": "index.html",
    "open_redirect": "/",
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


def probes_for(hints: list[str]) -> tuple[str, ...]:
    """The read-only probes a query parameter with these hints gets; ``()`` for a credential."""
    if "auth-like" in hints:
        return ()
    chosen: list[str] = []
    if "file-like" in hints:
        chosen.append("path_traversal")
    if "url-like" in hints:
        chosen.append("open_redirect")
    if "file-like" in hints or "url-like" in hints:
        chosen.append("rfi")
    if "id-like" in hints or "numeric" in hints:
        chosen.append("sqli")
    return tuple(chosen) or TEXT_PROBES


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
            {"name": name, "example": str(attrs.get("example") or ""), "hints": hints}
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
                value = parameter["example"] or DEFAULT_VALUE.get(probe, "test")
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
    records: dict[str, list[dict[str, Any]]], *, budget: int = DEFAULT_BUDGET
) -> dict[str, Any]:
    """The probe runs to make, in order, and how many were left out by the budget.

    Returns ``{"steps": [{"probe", "params", "host", "why"}], "considered": n,
    "left_out": n}``. The first run of every probe on every host comes before
    anyone's second, so a small budget still touches every host.
    """
    budget = max(0, min(int(budget), MAX_BUDGET))
    steps = _endpoint_steps(
        records.get("graphql", []), "graphql_checks", MAX_GRAPHQL, "GraphQL endpoint"
    )
    steps += _parameter_steps(records.get("parameter", []))
    steps += _endpoint_steps(records.get("http_service", []), "cors", MAX_SERVICES, "live service")
    steps += _frame_steps(records)

    turn: dict[tuple[str, str], int] = defaultdict(int)
    ordered: list[tuple[int, int, str, int, dict[str, Any]]] = []
    for index, step in enumerate(steps):
        key = (step["host"], step["probe"])
        ordered.append((turn[key], PRIORITY[step["probe"]], step["host"], index, step))
        turn[key] += 1
    ordered.sort(key=lambda row: row[:4])
    chosen = [row[4] for row in ordered[:budget]]
    return {"steps": chosen, "considered": len(steps), "left_out": len(steps) - len(chosen)}


# ── runs that can change state: planned here, sent only after approval ──

DEFAULT_STATE_BUDGET = 15
STATE_METHODS = ("POST", "PUT", "PATCH")
#: Lower runs first.
STATE_PRIORITY: dict[str, int] = {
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


def _name_words(name: str) -> set[str]:
    """The lower-cased words of a field name (``orderLines[].unitPrice`` -> order, lines, ...)."""
    return {word.lower() for word in _WORDS.findall(name.split(".")[-1])}


def _body_value(parameter: dict[str, Any]) -> Any:
    """A plausible valid value for a body field: its example, else by what its name says."""
    example = parameter["example"]
    if example and example != REDACTED:
        try:
            return int(example)
        except ValueError:
            return example
    hints, words = parameter["hints"], _name_words(parameter["name"])
    if "numeric" in hints or "id-like" in hints or words & QUANTITY_WORDS:
        return 1
    if words & COMMAND_WORDS:
        return "localhost"  # a value the feature accepts, so the probe has a working baseline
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
            {"name": name, "example": str(attrs.get("example") or ""), "hints": hints}
        )
    return operations


def _field_probes(parameter: dict[str, Any]) -> tuple[str, ...]:
    """The state-changing probes one body field gets. A credential field gets none."""
    hints, words = parameter["hints"], _name_words(parameter["name"])
    if "auth-like" in hints or parameter["example"] == REDACTED or "[]" in parameter["name"]:
        return ()
    if words & QUANTITY_WORDS:
        return ("numeric_boundary",)
    if words & COMMAND_WORDS:
        return ("command_injection", "sqli")
    if "numeric" in hints or "id-like" in hints:
        return ("sqli",)
    return ("sqli", "ssti", "xss_reflected", "xss_stored")


def plan_state_changing(
    records: dict[str, list[dict[str, Any]]],
    *,
    budget: int = DEFAULT_STATE_BUDGET,
    identity: str = "",
) -> dict[str, Any]:
    """Probe runs on request bodies of write operations. Each needs the operator's approval.

    Read from ``parameter`` records whose location is ``body`` (API
    specifications and contracts) or ``form`` (HTML forms that post). For
    every write operation a body is built from the fields recon knows, with
    their examples or a value their name implies. Planned per operation: one
    ``mass_assignment`` run (JSON), one ``xss_blind`` run over its text fields,
    one ``csrf`` run when an ``identity`` is given; and per field
    ``numeric_boundary`` (a business quantity), ``command_injection`` (a field
    that names a host or a command) or the injection probes and ``xss_stored``.

    Nothing here is sent by planning. The caller hands each step to
    ``probe_run``, where a run that can change state is held until the
    operator approves that run. ``identity`` (a declared test account) is put
    on every step when given, because write operations usually need a login.
    """
    budget = max(0, min(int(budget), MAX_BUDGET))
    steps: list[dict[str, Any]] = []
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
                _put(body, parameter["name"], _body_value(parameter))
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
    turn: dict[tuple[str, str], int] = defaultdict(int)
    ordered: list[tuple[int, int, str, int, dict[str, Any]]] = []
    for index, step in enumerate(steps):
        key = (step["host"], step["probe"])
        ordered.append((turn[key], STATE_PRIORITY[step["probe"]], step["host"], index, step))
        turn[key] += 1
    ordered.sort(key=lambda row: row[:4])
    chosen = [row[4] for row in ordered[:budget]]
    return {"steps": chosen, "considered": len(steps), "left_out": len(steps) - len(chosen)}


# ── bug classes: the order they are tested in, and what tests each ──────

#: The class every planned probe tests (the probe registry's own classes).
PROBE_CLASS: dict[str, str] = {
    "idor": "access_control",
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
    "ssrf": "needs an input that makes the server fetch a URL, chosen by the agent stage",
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


__all__ = [
    "CLASS_ORDER",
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
    "plan_state_changing",
    "probes_for",
]
