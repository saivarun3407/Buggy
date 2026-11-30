"""Browser checks and ``xss_dom`` against a real Chromium and local HTTP servers.

Every vulnerable page has a safe twin, and the assertions are on what the
pages did and what the servers received. The capture server's call to the
browser is replaced by an in-process ScopedBrowser; nothing else is.

Opt-in: ``BUGGY_BROWSER_TEST=1`` with Playwright and a Chromium build installed.
"""

from __future__ import annotations

import asyncio
import html
import json
import os
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("BUGGY_BROWSER_TEST") != "1", reason="set BUGGY_BROWSER_TEST=1"
)
pytest.importorskip("playwright")

from buggy.capture import browser  # noqa: E402
from buggy.capture.browser import PageLoad  # noqa: E402
from buggy.capture.gateway import CaptureGateway, Roots  # noqa: E402
from buggy.capture.mcp_server import CaptureTools  # noqa: E402
from buggy.capture.probes import run_probe  # noqa: E402
from buggy.capture.workbench import Workbench  # noqa: E402
from buggy.scoped_browser.session import ScopedBrowser, find_chromium  # noqa: E402

if find_chromium() is None:
    pytest.skip("no Chromium build available for Playwright", allow_module_level=True)

SINK = "<div id=out></div><script>{}</script>"
QUERY = "new URLSearchParams(location.search).get('q')||''"
OUT = "document.getElementById('out').textContent"
LISTEN = (
    "addEventListener('message', e => {{ {}document.getElementById('out').textContent = e.data }});"
)
PAGES = {
    "/xss": SINK.format(f"document.getElementById('out').innerHTML={QUERY};"),
    "/safe": SINK.format(f"document.getElementById('out').textContent={QUERY};"),
    "/hash": SINK.format(
        "document.getElementById('out').innerHTML=decodeURIComponent(location.hash.slice(1));"
    ),
    "/listen": SINK.format(LISTEN.format("")),
    "/listen-checked": SINK.format(LISTEN.format("if (e.origin !== location.origin) return; ")),
    "/reveal": "<input id=q><button id=go onclick=\"document.getElementById('out')"
    ".textContent='shown:'+document.getElementById('q').value\">go</button><div id=out></div>",
}


class _Origin:
    def __init__(self, pages: dict[str, str]) -> None:
        self.seen: list[tuple[str, str, str]] = []
        origin = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                origin.seen.append(("GET", self.path, self.headers.get("Cookie") or ""))
                path, query = urlsplit(self.path).path, parse_qs(urlsplit(self.path).query)
                if path == "/reflect":
                    body = f"<p>{query.get('q', [''])[0]}</p>"
                elif path == "/whoami":
                    body = f"<p id=who>{html.escape(self.headers.get('Cookie') or 'nobody')}</p>"
                else:
                    body = pages.get(path, "not found")
                data = f"<!doctype html><html><body>{body}</body></html>".encode()
                self.send_response(200 if body != "not found" else 404)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _in_process(control: Path, audit: Path):
    def call(tool: str, arguments: dict) -> dict:
        assert tool == "browser_check"

        async def once() -> dict:
            scoped = ScopedBrowser(control, audit)
            try:
                return await scoped.check(arguments["engagement"], arguments["plan_json"])
            finally:
                await scoped.close()

        return asyncio.run(once())

    return call


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    outside = _Origin({"/pixel": "x"})
    # 127.0.0.1 is in scope; the name "localhost" is another host and is not.
    off_scope = f"http://localhost:{outside.port}"
    pages = {**PAGES, "/leaky": f"<img src='{off_scope}/pixel'><p>leaky</p>"}
    inside = _Origin(pages)
    roots = Roots(tmp_path / "control", tmp_path / "audit", tmp_path / "data", tmp_path / "s")
    (roots.control / "acme").mkdir(parents=True)
    scope = {
        "machine_enforcement": {"mode": "enforce", "in_scope": ["127.0.0.1"]},
        "network": {"allow_private_targets": True},
    }
    (roots.control / "acme" / "roe.json").write_text(json.dumps(scope))
    monkeypatch.setattr(browser, "_over_mcp", _in_process(roots.control, roots.audit))
    gateway = CaptureGateway(roots, sleep=lambda _s: None)
    yield SimpleNamespace(
        base=f"http://127.0.0.1:{inside.port}",
        inside=inside,
        outside=outside,
        roots=roots,
        gateway=gateway,
    )
    gateway.store.close()
    inside.close()
    outside.close()


@pytest.fixture
def sockets() -> Iterator[SimpleNamespace]:
    """A WebSocket server that says which Origin and Cookie it saw and echoes what it gets."""
    sync_server = pytest.importorskip("websockets.sync.server")
    seen: list[str] = []

    def handler(socket) -> None:
        origin = socket.request.headers.get("Origin") or ""
        seen.append(origin)
        socket.send(f"origin:{origin}")
        socket.send(f"cookie:{socket.request.headers.get('Cookie') or 'none'}")
        for message in socket:
            socket.send(f"echo:{message}")

    server = sync_server.serve(handler, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield SimpleNamespace(port=server.socket.getsockname()[1], seen=seen)
    server.shutdown()


def _check(env: SimpleNamespace, runs: list[dict]) -> list[dict]:
    plan = {"engagement": "acme", "plan_json": json.dumps({"runs": runs})}
    return browser._over_mcp("browser_check", plan)["runs"]  # noqa: SLF001


def test_a_check_reports_hook_calls_values_and_the_page_exchange(env) -> None:
    payload = f"<img src='data:,' onerror=\"{browser.HOOK}('bg0123456789ab')\">"
    xss, safe = _check(
        env,
        [
            {"label": "xss", "url": f"{env.base}/xss?q={payload}", "expressions": ["1+1"]},
            {"label": "safe", "url": f"{env.base}/safe?q={payload}"},
        ],
    )
    assert xss["hits"] == ["bg0123456789ab"] and safe["hits"] == []
    assert xss["values"] == {"1+1": {"value": 2}}
    document = xss["exchanges"][0]
    assert document["resource"] == "document" and document["status"] == 200


def test_a_session_cookie_reaches_the_server_but_not_page_script(env) -> None:
    run = {
        "label": "who",
        "url": f"{env.base}/whoami",
        "cookies": {"sid": "alice-0123456789"},
        "expressions": ["document.cookie"],
    }
    (seen,) = _check(env, [run])
    assert seen["values"]["document.cookie"] == {"value": ""}
    assert "sid=alice-0123456789" in env.inside.seen[-1][2]


def test_a_check_never_lets_an_out_of_scope_request_leave(env) -> None:
    (seen,) = _check(env, [{"label": "leaky", "url": f"{env.base}/leaky"}])
    assert seen["status"] == 200 and env.outside.seen == []
    assert all("localhost" not in exchange["url"] for exchange in seen["exchanges"])


@pytest.mark.parametrize(
    ("path", "params", "vulnerable", "served"),
    [
        ("/xss", {"parameter": "q"}, True, False),
        ("/hash", {"location": "fragment"}, True, False),
        ("/reflect", {"parameter": "q"}, True, True),
        ("/safe", {"parameter": "q"}, False, None),
    ],
)
def test_xss_dom_tells_running_payloads_from_inert_ones(
    env, path, params, vulnerable, served
) -> None:
    result = run_probe(env.gateway, "acme", "xss_dom", {"url": env.base + path, **params})
    assert result["vulnerable"] is vulnerable, result
    assert result["details"].get("server_returned_payload") is served
    assert result["evidence_capture_ids"]


def test_finding_verify_re_proves_dom_xss_in_the_browser(env) -> None:
    tools = CaptureTools(env.gateway, None, "acme")
    bench = Workbench(env.gateway, None, tools._engagement)  # noqa: SLF001
    tools.workbench = bench
    try:
        params = {"url": f"{env.base}/xss", "parameter": "q"}
        result = tools.probe_run("acme", "xss_dom", json.dumps(params))
        outcome = bench.finding_verify("acme", result["finding_id"])
        assert outcome["finding"]["status"] == "exploit_verified", outcome
    finally:
        bench.close()


def test_steps_fill_and_click_on_the_opened_page(env) -> None:
    steps = [{"fill": "#q", "text": "abc"}, {"click": "#go"}]
    (seen,) = _check(
        env,
        [{"label": "reveal", "url": f"{env.base}/reveal", "steps": steps, "expressions": [OUT]}],
    )
    assert seen["values"][OUT] == {"value": "shown:abc"}, seen


def test_a_foreign_page_posts_into_the_window_it_opened(env) -> None:
    def run(path: str) -> dict:
        return {
            "label": path.strip("/"),
            "url": env.base + path,
            "origin": "foreign",
            "steps": [{"post_message": "from-elsewhere"}],
            "expressions": [OUT],
        }

    trusting, checked = _check(env, [run("/listen"), run("/listen-checked")])
    assert trusting["values"][OUT] == {"value": "from-elsewhere"}, trusting
    assert checked["values"][OUT] == {"value": ""}, checked
    urls = [e["url"] for seen in (trusting, checked) for e in seen["exchanges"]]
    assert urls and all(url.startswith(env.base) for url in urls)


def test_websockets_are_recorded_with_their_handshake_and_frames(env, sockets) -> None:
    feed = f"ws://127.0.0.1:{sockets.port}/feed"
    off_scope = f"ws://localhost:{sockets.port}/feed"
    page = f"{env.base}/listen"
    loads = [
        PageLoad("own", page, steps=({"websocket": feed, "send": "ping"}, {"wait_ms": 500})),
        PageLoad("foreign", page, origin="foreign", steps=({"websocket": feed}, {"wait_ms": 500})),
        PageLoad("off", page, steps=({"websocket": off_scope}, {"wait_ms": 500})),
    ]
    own, foreign, off = browser.load(env.gateway, "acme", loads, probe="test")
    ((socket,), (other,)) = own.sockets, foreign.sockets
    assert socket.opened and socket.url == feed
    assert socket.received.splitlines() == [f"origin:{env.base}", "cookie:none", "echo:ping"]
    assert other.received.splitlines()[0] == "origin:http://foreign.buggy.invalid"
    assert off.sockets == () and sockets.seen == [env.base, "http://foreign.buggy.invalid"]
    capture = env.gateway.store.get("acme", own.capture_ids[-1])
    assert capture is not None and (capture.url, capture.status) == (feed, 101)
    assert capture.request_headers["Origin"] == env.base and capture.request_body == b"ping"
