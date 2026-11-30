"""DOM XSS probe: does a value in the page's URL run as script in a real browser?

The scoped browser loads the page once per payload, each load in a fresh
context with a hook function installed (:data:`buggy.capture.browser.HOOK`).
Every payload is a constant here built around a marker sent in that load only,
and all it does is call the hook with the marker. The hook called with that
marker is the proof: script the value made the page run, which the page cannot
produce by coincidence.

The control is one load with a plain alphanumeric marker. It must load, and it
shows whether the value reaches the page at all. Every page, XHR and fetch the
browser made is recorded as a capture; the evidence is the control and the load
whose payload ran, and the payload's own capture tells a client-side sink (the
server never returned the payload) from a server reflection.

Out of bounds: values that reach a sink only after a click or an input event (a
browser recipe describes those), and stored DOM XSS.
"""

from __future__ import annotations

import json
import secrets
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from buggy.capture.browser import HOOK, PageLoad, PageView, load
from buggy.capture.probes.base import Context, ProbeInputError, ProbeResult, require

PROBE = "xss_dom"
VULN_CLASS = "xss"
CWE = "CWE-79"
LOCATIONS = ("query", "fragment")
MARKER_PREFIX = "bg"
#: (the sink context a payload is shaped for, the payload)
PAYLOADS = (
    ("html", '<img src="data:," onerror="{hook}(\'{marker}\')">'),
    ("attribute", '"><img src="data:," onerror="{hook}(\'{marker}\')">'),
    ("script_string", "'-{hook}('{marker}')-'"),
    ("url", "javascript:{hook}('{marker}')"),
)
REMEDIATION = (
    "Do not write URL-controlled values into the page as markup or code: use textContent "
    "or setAttribute for text, allow only http(s) URLs before navigating to one, and never "
    "pass such a value to eval, a setTimeout string, innerHTML or document.write."
)


def _marker() -> str:
    return MARKER_PREFIX + secrets.token_hex(6)


def _place(url: str, location: str, parameter: str, value: str) -> str:
    """``url`` with ``value`` as the parameter: encoded in the query, raw in the fragment.

    The fragment is left raw so the browser encodes it the way it would for a
    victim who follows the link.
    """
    parts = urlsplit(url)
    if location == "fragment":
        return urlunsplit(parts._replace(fragment=f"{parameter}={value}" if parameter else value))
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != parameter]
    return urlunsplit(
        parts._replace(query=urlencode([*pairs, (parameter, value)], quote_via=quote))
    )


def _served(ctx: Context, view: PageView, marker: str) -> bool:
    capture = ctx.gateway.store.get(ctx.engagement, view.document_capture_id)
    return capture is not None and marker.encode() in capture.response_body


def _target(params: dict[str, Any]) -> tuple[str, str, str]:
    """``(url, parameter, location)`` from the caller's parameters."""
    require(params, "url")
    url = str(params["url"])
    parameter = str(params.get("parameter") or "")
    location = str(params.get("location") or "query")
    if location not in LOCATIONS:
        raise ProbeInputError(f"location must be one of {', '.join(LOCATIONS)}")
    if location == "query" and not parameter:
        raise ProbeInputError("parameter is required for location query")
    if urlsplit(url).scheme not in ("http", "https"):
        raise ProbeInputError("url must be an absolute http(s) URL")
    return url, parameter, location


def xss_dom(ctx: Context, params: dict[str, Any]) -> ProbeResult:
    url, parameter, location = _target(params)
    plain = _marker()
    reached = f"document.documentElement.outerHTML.includes({json.dumps(plain)})"
    markers = [_marker() for _ in PAYLOADS]
    loads = [PageLoad("control", _place(url, location, parameter, plain), ctx.identity, (reached,))]
    loads += [
        PageLoad(
            name,
            _place(url, location, parameter, template.format(hook=HOOK, marker=m)),
            ctx.identity,
        )
        for (name, template), m in zip(PAYLOADS, markers, strict=True)
    ]
    control, *tried = load(ctx.gateway, ctx.engagement, loads, probe=ctx.probe)
    ran = [(view, m) for view, m in zip(tried, markers, strict=True) if m in view.hits]
    details: dict[str, Any] = {
        "method": "GET",
        "parameter": parameter,
        "location": location,
        "reaches_page": control.value(reached) is True,
        "loads": [{"payload": v.label, "status": v.status, "error": v.error} for v in tried],
    }
    if not control.loaded:
        cause = control.error or f"status {control.status}"
        summary = f"The control page did not load ({cause}); nothing was concluded."
        return _result(None, summary, details, [control])
    if ran:
        view, marker = ran[0]
        served = _served(ctx, view, marker)
        details.update(ran=[v.label for v, _ in ran], server_returned_payload=served)
        where = "the server returned it" if served else "never returned by the server"
        summary = (
            f"A value in the URL {location} ran as script in the browser ({view.label} "
            f"payload; {where})."
        )
        return _result(True, summary, details, [control, *(v for v, _ in ran)])
    reach = "reached the page" if details["reaches_page"] else "never reached the page"
    summary = f"None of the {len(tried)} payloads ran in the browser; the plain marker {reach}."
    return _result(False, summary, details, [control, *tried])


def _result(
    vulnerable: bool | None, summary: str, details: dict[str, Any], views: list[PageView]
) -> ProbeResult:
    evidence = [v.document_capture_id for v in views if v.document_capture_id]
    return ProbeResult(PROBE, VULN_CLASS, CWE, vulnerable, summary, evidence, details, REMEDIATION)


__all__ = ["PAYLOADS", "PROBE", "xss_dom"]
