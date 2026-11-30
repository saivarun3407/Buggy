"""Client-side checks: the scoped browser loads the pages, the gateway records what it saw.

A probe or recipe that needs JavaScript describes page loads (:class:`PageLoad`).
:func:`load` attaches each load's test-account session, has the scoped browser
run them (its ``browser_check`` tool: each load in a fresh context, every request
scope-checked there) and records every page, XHR, fetch and WebSocket exchange as
a capture through the gateway, the only writer of captures. What each page did comes back
as a :class:`PageView` for the caller to judge.

The session reaches the browser from here, never from an agent: cookies are set
HttpOnly and headers are added to in-scope requests only, so page script cannot
read either. :func:`open_as` signs the agent's own browser page in the same way.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any

from buggy.capture.gateway import CaptureGateway, GatewayRefusal

#: The global function every check page has: a probe's payload calls it with its marker.
HOOK = "__buggyHit"


@dataclass(frozen=True, slots=True)
class PageLoad:
    label: str
    url: str
    identity: str = ""
    expressions: tuple[str, ...] = ()
    #: Steps after the load and the origin it is opened from
    #: (``buggy.scoped_browser.session.CheckRun``).
    steps: tuple[dict[str, Any], ...] = ()
    origin: str = "target"


@dataclass(frozen=True, slots=True)
class Socket:
    """A WebSocket a page opened whose handshake was answered."""

    url: str
    opened: bool
    #: The text frames received, one per line.
    received: str


@dataclass(frozen=True, slots=True)
class PageView:
    label: str
    url: str
    status: int | None
    error: str
    hits: tuple[str, ...]
    dialogs: tuple[str, ...]
    #: expression -> {"value": ...} or {"error": ...}
    values: dict[str, dict[str, Any]]
    capture_ids: tuple[str, ...]
    #: The capture of the page itself ("" when the browser recorded none).
    document_capture_id: str
    sockets: tuple[Socket, ...] = ()

    @property
    def loaded(self) -> bool:
        return not self.error and self.status is not None and self.status < 400

    def value(self, expression: str) -> Any:
        return self.values.get(expression, {}).get("value")


def _over_mcp(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    from buggy.pipeline.mcp_client import call_mcp_sync, server_configured  # noqa: PLC0415

    if not server_configured("browser"):
        return {"error": "no scoped browser is configured for the gateway (BUGGY_MCP_BROWSER_URL)"}
    return call_mcp_sync("browser", tool, arguments)


def load(
    gateway: CaptureGateway, engagement: str, loads: list[PageLoad], *, probe: str
) -> list[PageView]:
    """Run ``loads`` in the scoped browser and record their exchanges as ``probe``.

    Raises :class:`GatewayRefusal` for an unknown identity or a failed login
    (before the browser is asked) and ``BROWSER_FAILED`` when the browser did not
    run the check.
    """
    runs = []
    for page in loads:
        run: dict[str, Any] = {
            "label": page.label,
            "url": page.url,
            "expressions": list(page.expressions),
            "steps": list(page.steps),
            "origin": page.origin,
        }
        if page.identity:
            # The gateway's own lookup: an unknown name or a failed login is a refusal.
            session, _fresh = gateway._session(engagement, page.identity)  # noqa: SLF001
            run["headers"], run["cookies"] = dict(session.headers), dict(session.cookies)
        runs.append(run)
    seen = _over_mcp(
        "browser_check", {"engagement": engagement, "plan_json": json.dumps({"runs": runs})}
    )
    reported = seen.get("runs")
    if seen.get("error") or not isinstance(reported, list) or len(reported) != len(loads):
        raise GatewayRefusal(
            "BROWSER_FAILED",
            f"the scoped browser did not run the check: {str(seen.get('error'))[:300]}",
        )
    return [
        _view(gateway, engagement, page, run, probe)
        for page, run in zip(loads, reported, strict=True)
    ]


def open_as(gateway: CaptureGateway, engagement: str, url: str, identity: str) -> dict[str, Any]:
    """Open ``url`` in the engagement's browser page signed in as ``identity``.

    Nothing is logged in for a URL outside the scope. The session goes from the
    gateway to the browser; what comes back is the browser's ``browser_open`` result.
    """
    gateway.check_target(engagement, url, "GET")
    session, _fresh = gateway._session(engagement, identity)  # noqa: SLF001
    return _over_mcp(
        "browser_open",
        {
            "engagement": engagement,
            "url": url,
            "identity": identity,
            "session_json": json.dumps({"headers": session.headers, "cookies": session.cookies}),
        },
    )


def _view(
    gateway: CaptureGateway, engagement: str, page: PageLoad, run: dict[str, Any], probe: str
) -> PageView:
    ids: list[str] = []
    document = ""
    sockets: list[Socket] = []
    for exchange in run.get("exchanges") or []:
        response_body = base64.b64decode(exchange.get("response_body") or "")
        capture = gateway.record_observed(
            engagement,
            method=str(exchange.get("method") or "GET"),
            url=str(exchange.get("url") or ""),
            request_headers={str(k): str(v) for k, v in exchange["request_headers"].items()},
            request_body=base64.b64decode(exchange.get("request_body") or ""),
            status=exchange.get("status"),
            response_headers={str(k): str(v) for k, v in exchange["response_headers"].items()},
            response_body=response_body,
            error=str(exchange.get("error") or ""),
            probe=probe,
            identity=page.identity,
            note=f"browser {page.label}",
        )
        ids.append(capture.id)
        if not document and exchange.get("resource") == "document":
            document = capture.id
        if exchange.get("resource") == "websocket":
            received = response_body.decode("utf-8", "replace")
            sockets.append(Socket(capture.url, capture.status == 101, received))
    return PageView(
        label=page.label,
        url=str(run.get("url") or page.url),
        status=run.get("status"),
        error=str(run.get("error") or ""),
        hits=tuple(str(h) for h in run.get("hits") or []),
        dialogs=tuple(str(d) for d in run.get("dialogs") or []),
        values=dict(run.get("values") or {}),
        capture_ids=tuple(ids),
        document_capture_id=document,
        sockets=tuple(sockets),
    )


__all__ = ["HOOK", "PageLoad", "PageView", "Socket", "load", "open_as"]
