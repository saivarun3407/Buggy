"""Playwright session with scope enforcement in the request path."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import glob
import json
import os
import re
import shutil
import tempfile
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from buggy.capture import halt as halt_switch
from buggy.capture.browser import HOOK
from buggy.capture.gateway import SAFE_METHODS, CaptureGateway, internal_address_block
from buggy.capture.store import MIN_SCRUBBED_VALUE, REDACTED
from buggy.egress_guard.ledger import Ledger
from buggy.pipeline.scope import ScopeError, ScopeFilter

LOCAL_SCHEMES = frozenset({"data", "blob", "about", "chrome-error"})
MAX_LOG = 500
MAX_TEXT = 20000

# ── proof recording ─────────────────────────────────────────────────
PROOF_ID = re.compile(r"^F-[0-9a-f]{6,40}$")
MAX_PROOF_HTML = 2 * 1024 * 1024
PROOF_MAX_STEPS = 8
PROOF_VIEWPORT = {"width": 1280, "height": 720}
# The title card, then each step, then a short hold: at most 2.5 + 8 * 2.5 + 1 = 23.5 s.
PROOF_TITLE_SECONDS = 2.5
PROOF_STEP_SECONDS = 2.5
PROOF_END_SECONDS = 1.0
PROOF_VIDEO = "proof.webm"
PROOF_SCREENSHOT = "proof.png"
PROOF_FULL_SCREENSHOT = "proof-full.png"

# ── checks (fixed page loads the capture server judges) ─────────────
CHECK_MAX_RUNS = 6
CHECK_MAX_EXCHANGES = 40
CHECK_MAX_BODY = 256 * 1024
CHECK_RECORDED = frozenset({"document", "xhr", "fetch"})
# Six loads of up to 15 + 3 + 1 s and 24 steps of up to 2 s stay under the capture
# server's 180 s call.
CHECK_LOAD_MS = 15000
CHECK_IDLE_MS = 3000
CHECK_SETTLE_SECONDS = 0.5
CHECK_MAX_STEPS = 24
CHECK_STEP_MS = 2000
CHECK_STEP_KINDS = ("click", "fill", "post_message", "websocket", "wait_ms")
CHECK_MAX_SOCKETS = 8
CHECK_MAX_FRAMES = 50
CHECK_MAX_FRAME = 4096
#: Where a run with ``origin: "foreign"`` starts: a blank page the browser serves itself
#: (``.invalid`` is reserved and never resolves), playing a site the attacker controls.
FOREIGN_ORIGIN = "http://foreign.buggy.invalid"


class BrowserError(RuntimeError):
    """Something the caller can act on (no page open, selector missing, no scope)."""


class ProofError(BrowserError):
    """A proof recording that was refused or failed, with a code for the caller."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code

    def to_dict(self) -> dict[str, Any]:
        return {"ok": False, "error": self.code, "detail": str(self)}


@dataclass
class RequestLog:
    entries: list[dict[str, Any]] = field(default_factory=list)

    def add(self, **entry: Any) -> None:
        self.entries.append({"at": time.time(), **entry})
        del self.entries[:-MAX_LOG]


@dataclass(frozen=True, slots=True)
class CheckRun:
    """One page load of a check: where, as whom, from where, what to do, what to read after.

    ``origin`` is ``target`` (the URL is opened itself) or ``foreign`` (a page of
    :data:`FOREIGN_ORIGIN` opens it in a window). Each step is one of ``{"click": sel}``,
    ``{"fill": sel, "text": t}``, ``{"post_message": value}`` (from the foreign page to
    the window), ``{"websocket": url, "send": t}`` (opened from the first page) or
    ``{"wait_ms": n}``, run in order once the page has settled.
    """

    label: str
    url: str
    expressions: tuple[str, ...] = ()
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    origin: str = "target"
    steps: tuple[dict[str, Any], ...] = ()


def parse_check(plan_json: str) -> list[CheckRun]:
    """The runs of a check plan the capture server built: ``{"runs": [CheckRun fields]}``."""
    try:
        raw = json.loads(plan_json)["runs"]
        runs = [
            CheckRun(
                **{
                    **run,
                    "expressions": tuple(run.get("expressions", ())),
                    "steps": tuple(run.get("steps", ())),
                }
            )
            for run in raw
        ]
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise BrowserError(f"not a check plan: {exc}") from exc
    if not 1 <= len(runs) <= CHECK_MAX_RUNS:
        raise BrowserError(f"a check plan has 1-{CHECK_MAX_RUNS} runs")
    if sum(len(run.steps) for run in runs) > CHECK_MAX_STEPS:
        raise BrowserError(f"a check plan has at most {CHECK_MAX_STEPS} steps")
    for run in runs:
        if run.origin not in ("target", "foreign"):
            raise BrowserError(f"run {run.label}: origin is target or foreign")
        for step in run.steps:
            if not isinstance(step, dict) or len(set(step) & set(CHECK_STEP_KINDS)) != 1:
                raise BrowserError(f"run {run.label}: each step is one of {CHECK_STEP_KINDS}")
    return runs


def parse_session(session_json: str) -> tuple[dict[str, str], dict[str, str]]:
    """``(headers, cookies)`` of a test account's session, as the capture server sent it."""
    try:
        session = json.loads(session_json)
        return dict(session["headers"]), dict(session["cookies"])
    except (ValueError, TypeError, KeyError) as exc:
        raise BrowserError(f"not a session: {exc}") from exc


def _session_values(headers: dict[str, str], cookies: dict[str, str]) -> tuple[str, ...]:
    """The strings of a session to keep out of what the agent reads, longest first."""
    values = {v.strip() for v in headers.values()} | set(cookies.values())
    values |= {v.strip().rpartition(" ")[2] for v in headers.values()}  # "Bearer <token>"
    return tuple(sorted((v for v in values if len(v) >= MIN_SCRUBBED_VALUE), key=len, reverse=True))


async def _record_exchange(request: Any, exchanges: list[dict[str, Any]]) -> None:
    """Append one finished or failed page/XHR/fetch request, with its response."""
    from playwright.async_api import Error as PlaywrightError  # noqa: PLC0415 - optional

    failure = request.failure or ""
    if (
        request.resource_type not in CHECK_RECORDED
        or urlsplit(request.url).scheme not in ("http", "https")
        or "BLOCKED_BY_CLIENT" in failure  # refused by the scope check: it never left
        or request.url.startswith(FOREIGN_ORIGIN)  # served by the browser itself
        or len(exchanges) >= CHECK_MAX_EXCHANGES
    ):
        return
    response = await request.response()
    body = b""
    if response is not None:
        with contextlib.suppress(PlaywrightError):  # a redirect has no body
            body = await response.body()
    exchanges.append(
        {
            "method": request.method,
            "url": request.url,
            "resource": request.resource_type,
            "request_headers": await request.all_headers(),
            "request_body": base64.b64encode(request.post_data_buffer or b"").decode("ascii"),
            "status": response.status if response else None,
            "response_headers": await response.all_headers() if response else {},
            "response_body": base64.b64encode(body[:CHECK_MAX_BODY]).decode("ascii"),
            "error": failure,
        }
    )


async def _read(page: Any, expression: str) -> dict[str, Any]:
    from playwright.async_api import Error as PlaywrightError  # noqa: PLC0415 - optional

    try:
        value = await page.evaluate(expression)
    except PlaywrightError as exc:
        return {"error": str(exc).splitlines()[0][:300]}
    text = json.dumps(value, default=str)
    if len(text) > MAX_TEXT:
        return {"error": f"the value is longer than {MAX_TEXT} characters"}
    return {"value": json.loads(text)}


async def _dismiss(dialog: Any, dialogs: list[str]) -> None:
    dialogs.append(str(dialog.message)[:500])
    await dialog.dismiss()


async def _foreign_page(route: Any, _request: Any) -> None:
    await route.fulfill(
        status=200, content_type="text/html", body="<!doctype html><title>x</title>"
    )


async def _watch_sockets(context: Any, page: Any) -> dict[str, dict[str, Any]]:
    """The WebSockets ``page`` opens, as Chromium itself saw them (not page script).

    Per socket: the URL, the handshake as sent (``Origin`` and ``Cookie`` included) and
    as answered, and the text of the frames each way, filled in as events arrive.
    """
    cdp = await context.new_cdp_session(page)
    sockets: dict[str, dict[str, Any]] = {}

    def created(event: dict[str, Any]) -> None:
        if len(sockets) < CHECK_MAX_SOCKETS:
            sockets[event["requestId"]] = {
                "url": event["url"],
                "request_headers": {},
                "status": None,
                "response_headers": {},
                "sent": [],
                "received": [],
            }

    def update(key: str, part: str) -> Callable[[dict[str, Any]], None]:
        def on(event: dict[str, Any]) -> None:
            socket = sockets.get(event["requestId"])
            if socket is None:
                return
            message = event[part]
            if key in ("sent", "received"):
                if len(socket[key]) < CHECK_MAX_FRAMES:
                    socket[key].append(str(message["payloadData"])[:CHECK_MAX_FRAME])
            elif key == "status":
                socket["status"], socket["response_headers"] = message["status"], message["headers"]
            else:
                socket[key] = message["headers"]

        return on

    cdp.on("Network.webSocketCreated", created)
    cdp.on("Network.webSocketWillSendHandshakeRequest", update("request_headers", "request"))
    cdp.on("Network.webSocketHandshakeResponseReceived", update("status", "response"))
    cdp.on("Network.webSocketFrameSent", update("sent", "response"))
    cdp.on("Network.webSocketFrameReceived", update("received", "response"))
    await cdp.send("Network.enable")
    return sockets


def _socket_exchange(socket: dict[str, Any]) -> dict[str, Any]:
    """A socket whose handshake was answered, as an exchange the capture server records.

    The request body is the frames sent and the response body the frames received,
    one per line.
    """
    return {
        "method": "GET",
        "url": socket["url"],
        "resource": "websocket",
        "request_headers": socket["request_headers"],
        "request_body": base64.b64encode("\n".join(socket["sent"]).encode()).decode("ascii"),
        "status": socket["status"],
        "response_headers": socket["response_headers"],
        "response_body": base64.b64encode("\n".join(socket["received"]).encode()).decode("ascii"),
        "error": "",
    }


#: How a websocket step opens its socket (kept on the page so it stays open).
OPEN_SOCKET = """({url, send}) => {
  const socket = new WebSocket(url);
  if (send !== null) socket.addEventListener("open", () => socket.send(send));
  (window.__buggySockets = window.__buggySockets || []).push(socket);
}"""


def find_chromium() -> str | None:
    """An installed Chromium to fall back on when Playwright's own build is absent."""
    explicit = os.environ.get("BUGGY_BROWSER_EXECUTABLE")
    if explicit:
        return explicit
    for pattern in (
        "/opt/pw-browsers/chromium-*/chrome-linux*/chrome",
        "/ms-playwright/chromium-*/chrome-linux*/chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ):
        found = sorted(glob.glob(pattern))
        if found:
            return found[-1]
    return None


class ScopedBrowser:
    """One browser context per engagement, with every request scope-checked."""

    def __init__(self, control_root: Path, audit_root: Path, *, headless: bool = True) -> None:
        self._control = Path(control_root)
        self._audit = Path(audit_root)
        self._headless = headless
        self._playwright: Any = None
        self._browser: Any = None
        self._contexts: dict[str, Any] = {}
        self._pages: dict[str, Any] = {}
        self._logs: dict[str, RequestLog] = {}
        self._ledgers: dict[str, Ledger] = {}
        # Per engagement: the test account its context is signed in as, and that
        # session's values, which never reach the agent in text, HTML or eval results.
        self._signed_in: dict[str, tuple[str, tuple[str, ...]]] = {}
        self._lock = asyncio.Lock()
        # How a proof recording waits between steps (a test makes it instant).
        self._pause: Callable[[float], Awaitable[Any]] = asyncio.sleep

    # ── scope ───────────────────────────────────────────────────────

    @staticmethod
    def _check_engagement(engagement: str) -> None:
        if not engagement or "/" in engagement or engagement.startswith("."):
            raise BrowserError("engagement name is required")

    def _scope(self, engagement: str) -> tuple[ScopeFilter, dict[str, Any]]:
        self._check_engagement(engagement)
        path = self._control / engagement / "roe.json"
        try:
            scope = ScopeFilter.from_file(path)
            document = json.loads(path.read_text(encoding="utf-8"))
        except ScopeError as exc:
            raise BrowserError(str(exc)) from exc
        return scope, document

    def _drop(self, engagement: str, url: str, method: str, reason: str, resource: str) -> None:
        self._logs.setdefault(engagement, RequestLog()).add(
            url=url[:500], method=method, resource=resource, outcome="blocked", reason=reason
        )
        ledger = self._ledgers.setdefault(
            engagement, Ledger(self._audit / engagement / "browser-drops.jsonl")
        )
        try:
            ledger.append(
                {
                    "ts": time.time(),
                    "event": "browser_request_blocked",
                    "engagement": engagement,
                    "decision": "drop",
                    "method": method,
                    "url": url[:2000],
                    "resource": resource,
                    "reason": reason,
                }
            )
        except OSError:
            pass

    def _decide(self, engagement: str, url: str, method: str) -> tuple[bool, str]:
        scheme = urlsplit(url).scheme.lower()
        if scheme in LOCAL_SCHEMES:
            return True, "LOCAL"
        if scheme not in ("http", "https", "ws", "wss"):
            return False, "UNSUPPORTED_SCHEME"
        try:
            scope, document = self._scope(engagement)
        except BrowserError:
            return False, "NO_ENFORCED_SCOPE"
        allowed, reason = scope.decide(url)
        if not allowed:
            return False, reason
        if internal_address_block(url, scope, document) is not None:
            return False, "INTERNAL_ADDRESS"
        # The operator's halt switch stops the browser too; unreadable state refuses.
        try:
            if halt_switch.read_state(self._control, engagement).halted:
                return False, "HALTED"
        except halt_switch.ControlStateError:
            return False, "HALT_STATE_UNREADABLE"
        if method.upper() not in SAFE_METHODS and CaptureGateway.approval_required(document):
            return False, "APPROVAL_REQUIRED_USE_HTTP_SEND"
        return True, reason

    # ── lifecycle ───────────────────────────────────────────────────

    async def _ensure_browser(self) -> None:
        if self._browser is not None:
            return
        from playwright.async_api import async_playwright  # noqa: PLC0415 - optional dependency

        self._playwright = await async_playwright().start()
        # Every request and socket is scope-checked by _enforce. Chromium's own local
        # network check would also refuse a foreign-origin run's socket to a lab target.
        args = [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-features=LocalNetworkAccessChecks",
        ]
        try:
            self._browser = await self._playwright.chromium.launch(
                headless=self._headless, args=args
            )
        except Exception:  # noqa: BLE001 - fall back to an installed Chromium
            executable = find_chromium()
            if executable is None:
                raise
            self._browser = await self._playwright.chromium.launch(
                headless=self._headless, args=args, executable_path=executable
            )

    async def _page(
        self, engagement: str, *, create: bool = False, headers: dict[str, str] | None = None
    ) -> Any:
        if engagement in self._pages and not self._pages[engagement].is_closed():
            return self._pages[engagement]
        if not create:
            raise BrowserError("no page is open for this engagement; call browser_open first")
        self._scope(engagement)  # fail before launching anything
        await self._ensure_browser()
        context = await self._browser.new_context(ignore_https_errors=True, service_workers="block")
        await self._enforce(context, engagement, headers)
        page = await context.new_page()
        self._contexts[engagement] = context
        self._pages[engagement] = page
        return page

    async def _enforce(
        self, context: Any, engagement: str, headers: dict[str, str] | None = None
    ) -> None:
        """Put every request and socket of ``context`` through the scope decision.

        ``headers`` (a test account's session) go on every allowed request only.
        """
        log = self._logs.setdefault(engagement, RequestLog())

        async def on_route(route: Any, request: Any) -> None:
            allowed, reason = self._decide(engagement, request.url, request.method)
            if not allowed:
                self._drop(engagement, request.url, request.method, reason, request.resource_type)
                await route.abort("blockedbyclient")
                return
            log.add(
                url=request.url[:500],
                method=request.method,
                resource=request.resource_type,
                outcome="allowed",
            )
            if headers:
                await route.continue_(headers={**request.headers, **headers})
            else:
                await route.continue_()

        await context.route("**/*", on_route)
        if hasattr(context, "route_web_socket"):

            async def on_socket(socket: Any) -> None:
                allowed, reason = self._decide(engagement, socket.url, "GET")
                if allowed:
                    socket.connect_to_server()
                else:
                    self._drop(engagement, socket.url, "GET", reason, "websocket")
                    await socket.close()

            await context.route_web_socket("**/*", on_socket)

    async def close(self, engagement: str | None = None) -> None:
        names = [engagement] if engagement else list(self._contexts)
        for name in names:
            context = self._contexts.pop(name, None)
            self._pages.pop(name, None)
            self._signed_in.pop(name, None)
            if context is not None:
                try:
                    await context.close()
                except Exception:  # noqa: BLE001, S110 - already gone
                    pass
        if not self._contexts and self._browser is not None and engagement is None:
            await self._browser.close()
            await self._playwright.stop()
            self._browser = self._playwright = None

    # ── actions ─────────────────────────────────────────────────────

    async def open(
        self, engagement: str, url: str, *, identity: str = "", session_json: str = ""
    ) -> dict[str, Any]:
        """Open ``url`` in the engagement's page.

        ``identity`` with its ``session_json`` (sent by the capture server, never by an
        agent) signs the page in as that test account, in a fresh context when another
        account or none is signed in there. Without them the current context is kept.
        """
        if bool(identity) != bool(session_json):
            raise BrowserError(
                "a test account's session comes from the capture server: name the identity "
                "in the agent's browser_open"
            )
        allowed, reason = self._decide(engagement, url, "GET")
        if not allowed:
            self._drop(engagement, url, "GET", reason, "navigation")
            raise BrowserError(f"{url!r} is not in the enforced scope ({reason}); not opened")
        async with self._lock:
            if identity and self._signed_in.get(engagement, ("",))[0] != identity:
                await self.close(engagement)
            headers, cookies = parse_session(session_json) if identity else ({}, {})
            page = await self._page(engagement, create=True, headers=headers)
            if identity and engagement not in self._signed_in:
                await self._contexts[engagement].add_cookies(
                    [
                        {"name": k, "value": v, "url": url, "httpOnly": True}
                        for k, v in cookies.items()
                    ]
                )
                self._signed_in[engagement] = (identity, _session_values(headers, cookies))
            response = await page.goto(url, wait_until="domcontentloaded", timeout=30000)
            try:
                await page.wait_for_load_state("networkidle", timeout=5000)
            except Exception:  # noqa: BLE001, S110 - a page that keeps polling is still usable
                pass
            return {
                "url": page.url,
                "status": response.status if response else None,
                "title": await page.title(),
                "blocked_requests": self.blocked(engagement)[-10:],
            }

    async def click(self, engagement: str, selector: str) -> dict[str, Any]:
        page = await self._page(engagement)
        await page.click(selector, timeout=10000)
        await asyncio.sleep(0.3)
        return {"url": page.url, "title": await page.title()}

    async def fill(self, engagement: str, selector: str, text: str) -> dict[str, Any]:
        page = await self._page(engagement)
        await page.fill(selector, text, timeout=10000)
        return {"filled": selector}

    async def evaluate(self, engagement: str, expression: str) -> dict[str, Any]:
        page = await self._page(engagement)
        value = await page.evaluate(expression)
        text = self._scrub(engagement, json.dumps(value, default=str))
        return {"result": text[:MAX_TEXT], "truncated": len(text) > MAX_TEXT}

    async def text(self, engagement: str) -> dict[str, Any]:
        page = await self._page(engagement)
        body = self._scrub(engagement, await page.inner_text("body"))
        return {"url": page.url, "text": body[:MAX_TEXT], "truncated": len(body) > MAX_TEXT}

    async def html(self, engagement: str) -> dict[str, Any]:
        page = await self._page(engagement)
        content = self._scrub(engagement, await page.content())
        return {"url": page.url, "html": content[:MAX_TEXT], "truncated": len(content) > MAX_TEXT}

    def _scrub(self, engagement: str, text: str) -> str:
        for secret in self._signed_in.get(engagement, ("", ()))[1]:
            text = text.replace(secret, REDACTED)
        return text

    async def screenshot(self, engagement: str) -> dict[str, Any]:
        page = await self._page(engagement)
        image = await page.screenshot(type="png", full_page=False)
        return {"url": page.url, "png_base64": base64.b64encode(image).decode("ascii")}

    async def cookies(self, engagement: str) -> dict[str, Any]:
        await self._page(engagement)
        cookies = await self._contexts[engagement].cookies()
        return {
            "cookies": [
                {
                    "name": c["name"],
                    "domain": c["domain"],
                    "path": c["path"],
                    "secure": c.get("secure"),
                    "httpOnly": c.get("httpOnly"),
                    "sameSite": c.get("sameSite"),
                    "value_length": len(c.get("value", "")),
                }
                for c in cookies
            ]
        }

    # ── checks ──────────────────────────────────────────────────────

    async def check(self, engagement: str, plan_json: str) -> dict[str, Any]:
        """Load each run of a check plan in a fresh context and report what the page did.

        For the capture server's probes and recipes. Every request is scope-checked as in
        browsing; nothing is judged here. Per run: the page's status, the marker calls to
        the hook (``buggy.capture.browser.HOOK``), dialogs, the value of each expression
        once the page settled and its steps ran, and every page, XHR, fetch and answered
        WebSocket exchange, which the capture server records as captures.
        """
        runs = parse_check(plan_json)
        self._scope(engagement)
        async with self._lock:
            await self._ensure_browser()
            return {"runs": [await self._check_run(engagement, run) for run in runs]}

    async def _check_run(self, engagement: str, run: CheckRun) -> dict[str, Any]:
        from playwright.async_api import Error as PlaywrightError  # noqa: PLC0415 - optional

        seen: dict[str, Any] = {
            "label": run.label,
            "url": run.url,
            "status": None,
            "error": "",
            "hits": [],
            "dialogs": [],
            "values": {},
            "exchanges": [],
        }
        allowed, reason = self._decide(engagement, run.url, "GET")
        if not allowed:
            self._drop(engagement, run.url, "GET", reason, "navigation")
            seen["error"] = f"not opened: {reason}"
            return seen
        context = await self._browser.new_context(ignore_https_errors=True, service_workers="block")
        pending: list[asyncio.Future[Any]] = []
        sockets: list[dict[str, dict[str, Any]]] = []

        def track(work: Awaitable[Any]) -> None:
            pending.append(asyncio.ensure_future(work))

        try:
            await self._enforce(context, engagement, run.headers)
            if run.cookies:
                await context.add_cookies(
                    [
                        {"name": name, "value": value, "url": run.url, "httpOnly": True}
                        for name, value in run.cookies.items()
                    ]
                )
            await context.expose_function(
                HOOK, lambda marker: seen["hits"].append(str(marker)[:200])
            )
            for event in ("requestfinished", "requestfailed"):
                context.on(event, lambda r: track(_record_exchange(r, seen["exchanges"])))
            context.on("dialog", lambda dialog: track(_dismiss(dialog, seen["dialogs"])))
            page, seen["status"] = await self._open_run(context, run, sockets)
            for expression in run.expressions:
                seen["values"][expression] = await _read(page, expression)
            seen["url"] = page.url
        except PlaywrightError as exc:
            seen["error"] = f"{type(exc).__name__}: {str(exc).splitlines()[0][:300]}"
        finally:
            try:
                while pending:
                    batch = list(pending)
                    pending.clear()
                    await asyncio.gather(*batch)
            finally:
                await context.close()
                for late in pending:  # an event between the last drain and the close
                    late.cancel()
        answered = [s for watched in sockets for s in watched.values() if s["status"] is not None]
        seen["exchanges"] += [_socket_exchange(socket) for socket in answered]
        return seen

    async def _open_run(
        self, context: Any, run: CheckRun, sockets: list[dict[str, dict[str, Any]]]
    ) -> tuple[Any, int | None]:
        """Open the run's URL (in a window of a foreign page when asked), let it settle, run
        its steps. Returns the opened page and its status; each page's sockets go to
        ``sockets``."""
        from playwright.async_api import TimeoutError as PlaywrightTimeout  # noqa: PLC0415

        first = page = await context.new_page()
        sockets.append(await _watch_sockets(context, first))
        if run.origin == "foreign":
            await context.route(f"{FOREIGN_ORIGIN}/**", _foreign_page)
            await first.goto(f"{FOREIGN_ORIGIN}/", timeout=CHECK_LOAD_MS)
            async with first.expect_popup(timeout=CHECK_STEP_MS) as popup:
                await first.evaluate("() => { window.__buggyTarget = window.open('about:blank') }")
            page = await popup.value
            sockets.append(await _watch_sockets(context, page))
        response = await page.goto(run.url, wait_until="load", timeout=CHECK_LOAD_MS)
        # A page that keeps polling never goes idle; it is read as it is then.
        with contextlib.suppress(PlaywrightTimeout):
            await page.wait_for_load_state("networkidle", timeout=CHECK_IDLE_MS)
        await self._pause(CHECK_SETTLE_SECONDS)
        for step in run.steps:
            await self._step(first, page, step)
        if run.steps:
            await self._pause(CHECK_SETTLE_SECONDS)
        return page, response.status if response else None

    async def _step(self, first: Any, page: Any, step: dict[str, Any]) -> None:
        """One step on the opened page, or sent from the run's first page (the foreign one)."""
        if "click" in step:
            await page.click(step["click"], timeout=CHECK_STEP_MS)
        elif "fill" in step:
            await page.fill(step["fill"], str(step.get("text", "")), timeout=CHECK_STEP_MS)
        elif "post_message" in step:
            await first.evaluate(
                "message => window.__buggyTarget.postMessage(message, '*')", step["post_message"]
            )
        elif "websocket" in step:
            await first.evaluate(OPEN_SOCKET, {"url": step["websocket"], "send": step.get("send")})
        else:
            await self._pause(min(int(step["wait_ms"]), CHECK_STEP_MS) / 1000)

    # ── proof recording (offline) ───────────────────────────────────

    def _proof_folder(self, engagement: str, finding_id: str, html: Any) -> Path:
        """The evidence folder a recording goes to, after every argument check."""
        if not isinstance(finding_id, str) or not PROOF_ID.fullmatch(finding_id):
            raise ProofError("BAD_FINDING_ID", "finding_id must look like F-<6 to 40 hex digits>")
        if not isinstance(html, str) or not html.strip():
            raise ProofError("BAD_HTML", "html is required: the proof page to record")
        size = len(html.encode("utf-8", "replace"))
        if size > MAX_PROOF_HTML:
            raise ProofError(
                "HTML_TOO_LARGE", f"the proof page is {size} bytes; at most {MAX_PROOF_HTML}"
            )
        try:
            self._scope(engagement)  # the same engagement guard and binding as browsing
        except BrowserError as exc:
            raise ProofError("BAD_ENGAGEMENT", str(exc)) from exc
        root = self._audit.resolve()
        folder = (self._audit / engagement / "evidence" / finding_id).resolve()
        if not folder.is_relative_to(root / engagement):
            raise ProofError("BAD_ENGAGEMENT", "the evidence folder is outside the audit root")
        return folder

    async def proof_record(self, engagement: str, finding_id: str, html: str) -> dict[str, Any]:
        """Record ``html`` (a proof page) as a video plus screenshots, with no network at all.

        The page is shown in a fresh context: JavaScript off, offline, every
        request aborted. Nothing is sent to the target; the page shows what the
        evidence gateway recorded. Files land in
        ``<audit>/<engagement>/evidence/<finding_id>/`` and replace earlier ones.
        """
        folder = self._proof_folder(engagement, finding_id, html)
        async with self._lock:
            await self._ensure_browser()
            with tempfile.TemporaryDirectory(prefix="buggy-proof-") as scratch:
                work = Path(scratch)
                result = await self._record(work, html)
                folder.mkdir(parents=True, exist_ok=True)
                for name in (PROOF_VIDEO, PROOF_SCREENSHOT, PROOF_FULL_SCREENSHOT):
                    staged = folder / f".{name}.part"
                    shutil.copyfile(work / name, staged)
                    staged.chmod(0o644)
                    staged.replace(folder / name)
        relative = f"evidence/{finding_id}"
        return {
            "ok": True,
            "video": f"{relative}/{PROOF_VIDEO}",
            "screenshot": f"{relative}/{PROOF_SCREENSHOT}",
            "full_screenshot": f"{relative}/{PROOF_FULL_SCREENSHOT}",
            "bytes": (folder / PROOF_VIDEO).stat().st_size,
            **result,
        }

    async def _record(self, work: Path, html: str) -> dict[str, Any]:
        blocked: list[str] = []
        context = await self._browser.new_context(
            viewport=dict(PROOF_VIEWPORT),
            record_video_dir=str(work / "video"),
            record_video_size=dict(PROOF_VIEWPORT),
            java_script_enabled=False,
            offline=True,
            service_workers="block",
            accept_downloads=False,
        )

        async def deny(route: Any, request: Any) -> None:
            blocked.append(str(request.url)[:200])
            await route.abort("blockedbyclient")

        video: Any = None
        started = time.monotonic()
        shown = 0
        try:
            await context.route("**/*", deny)
            if hasattr(context, "route_web_socket"):

                async def no_socket(socket: Any) -> None:
                    blocked.append(str(socket.url)[:200])
                    await socket.close()

                await context.route_web_socket("**/*", no_socket)
            page = await context.new_page()
            video = page.video
            started = time.monotonic()
            await page.set_content(html, wait_until="load", timeout=15000)
            await self._pause(PROOF_TITLE_SECONDS)
            for number in range(1, PROOF_MAX_STEPS + 1):
                section = page.locator(f"#step-{number}")
                if await section.count() == 0:
                    break
                await section.scroll_into_view_if_needed(timeout=5000)
                shown += 1
                await self._pause(PROOF_STEP_SECONDS)
            await self._pause(PROOF_END_SECONDS)
            first = page.locator("#step-1")
            if await first.count():
                await first.screenshot(path=str(work / PROOF_SCREENSHOT), timeout=10000)
            else:
                await page.screenshot(path=str(work / PROOF_SCREENSHOT), full_page=False)
            await page.screenshot(path=str(work / PROOF_FULL_SCREENSHOT), full_page=True)
        finally:
            await context.close()  # finalises the video
        seconds = round(time.monotonic() - started, 1)
        if video is None:
            raise ProofError("NO_VIDEO", "the browser did not record a video")
        await video.save_as(str(work / PROOF_VIDEO))
        return {"seconds": seconds, "steps_shown": shown, "blocked_requests": len(blocked)}

    def requests(self, engagement: str, limit: int = 50) -> list[dict[str, Any]]:
        return self._logs.get(engagement, RequestLog()).entries[-max(1, min(limit, MAX_LOG)) :]

    def blocked(self, engagement: str) -> list[dict[str, Any]]:
        return [
            e for e in self._logs.get(engagement, RequestLog()).entries if e["outcome"] == "blocked"
        ]


__all__ = ["BrowserError", "ProofError", "ScopedBrowser", "find_chromium"]
