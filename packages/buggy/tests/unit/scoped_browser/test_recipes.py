"""Browser recipes against a real Chromium: SPA auth bypass, postMessage, prototype
pollution and cross-site WebSocket hijacking; and the hunt's signed-in browser walk.

Each class has a vulnerable app under ``/open/`` and a fixed twin under ``/safe/``
on the same local servers, and every recipe carries a control. The capture
server's call to the browser is replaced by an in-process ScopedBrowser; nothing
else is.

Opt-in: ``BUGGY_BROWSER_TEST=1`` with Playwright and a Chromium build installed.
"""

from __future__ import annotations

import asyncio
import http
import json
import os
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("BUGGY_BROWSER_TEST") != "1", reason="set BUGGY_BROWSER_TEST=1"
)
pytest.importorskip("playwright")
sync_server = pytest.importorskip("websockets.sync.server")

from buggy.capture import browser  # noqa: E402
from buggy.capture.gateway import CaptureGateway, Roots  # noqa: E402
from buggy.capture.mcp_server import CaptureTools  # noqa: E402
from buggy.capture.workbench import Workbench  # noqa: E402
from buggy.scoped_browser.session import ScopedBrowser, find_chromium  # noqa: E402

if find_chromium() is None:
    pytest.skip("no Chromium build available for Playwright", allow_module_level=True)

SESSION = "alice-session-0123456789"
REMEDIATION = "Enforce the check on the server, or on the message origin, before trusting it."
ADMIN_APP = """<div id=view></div><script>
fetch("api/admin").then(r => r.ok && r.json()).then(rows => {
  if (rows) document.getElementById("view").innerHTML = "<table id=admin></table>";
});</script>"""
LISTENER = """<div id=out></div><script>
addEventListener("message", e => {
  if (SAFE && e.origin !== location.origin) return;
  document.getElementById("out").innerHTML = e.data;
});</script>"""
PARAMS = """<script>window.params = {};
for (const [name, value] of new URLSearchParams(location.search)) {
  const keys = name.split(/\\[|\\]\\[|\\]/).filter(Boolean);
  if (SAFE && keys.includes("__proto__")) continue;
  let node = window.params;
  for (const key of keys.slice(0, -1)) node = node[key] = node[key] || {};
  node[keys[keys.length - 1]] = value;
}</script>"""


class _App(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        variant, _, page = urlsplit(self.path).path.strip("/").partition("/")
        safe = "true" if variant == "safe" else "false"
        status, kind, body = 200, "text/html", ""
        if page == "app":
            body = ADMIN_APP
        elif page == "listen":
            body = LISTENER.replace("SAFE", safe)
        elif page == "params":
            body = PARAMS.replace("SAFE", safe)
        elif page == "api/admin":
            signed_in = f"sid={SESSION}" in (self.headers.get("Cookie") or "")
            status = 200 if signed_in or variant == "open" else 401
            kind, body = "application/json", '[{"user": "root"}]' if status == 200 else "{}"
        else:
            status, body = 404, "not found"
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _sockets(app_origin: str):
    """``/open/ws`` accepts any Origin; ``/safe/ws`` only the app's own."""

    def check_origin(connection, request):
        if request.path == "/safe/ws" and request.headers.get("Origin") != app_origin:
            return connection.respond(http.HTTPStatus.FORBIDDEN, "origin not allowed\n")
        return None

    def handler(socket) -> None:
        socket.send(f"welcome to {socket.request.path}")

    server = sync_server.serve(handler, "127.0.0.1", 0, process_request=check_origin)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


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
    app = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=app.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{app.server_address[1]}"
    sockets = _sockets(base)
    roots = Roots(tmp_path / "control", tmp_path / "audit", tmp_path / "data", tmp_path / "s")
    (roots.control / "acme").mkdir(parents=True)
    scope = {
        "machine_enforcement": {"mode": "enforce", "in_scope": ["127.0.0.1"]},
        "network": {"allow_private_targets": True},
    }
    (roots.control / "acme" / "roe.json").write_text(json.dumps(scope))
    (roots.secrets / "acme").mkdir(parents=True)
    alice = {"name": "alice", "static": {"cookies": {"sid": SESSION}}}
    (roots.secrets / "acme" / "identities.json").write_text(json.dumps({"identities": [alice]}))
    monkeypatch.setattr(browser, "_over_mcp", _in_process(roots.control, roots.audit))
    gateway = CaptureGateway(roots, sleep=lambda _s: None)
    tools = CaptureTools(gateway, None, "acme")
    bench = Workbench(gateway, None, tools._engagement)  # noqa: SLF001
    yield SimpleNamespace(
        base=base, ws=f"ws://127.0.0.1:{sockets.socket.getsockname()[1]}", bench=bench
    )
    bench.close()
    gateway.store.close()
    sockets.shutdown()
    app.shutdown()
    app.server_close()


def _recipe(name: str, vuln_class: str, endpoint: str, runs: list, verdict: dict) -> str:
    return json.dumps(
        {
            "name": name,
            "class": vuln_class,
            "title": f"{name} in the browser",
            "endpoint": endpoint,
            "remediation": REMEDIATION,
            "runs": runs,
            "verdict": verdict,
        }
    )


def _run(env: SimpleNamespace, recipe: str) -> dict[str, Any]:
    return env.bench.browser_recipe_run("acme", recipe)


def _spa(env: SimpleNamespace, variant: str) -> str:
    app = f"{env.base}/{variant}/app#/admin"
    return _recipe(
        "spa-admin",
        "access_control",
        f"{env.base}/{variant}/api/admin",
        [{"id": "anon", "url": app}, {"id": "user", "url": app, "identity": "alice"}],
        {
            "vulnerable_if": [
                {"run": "anon", "selector": "#admin"},
                {"run": "anon", "request": {"url_contains": "/api/admin", "status": 200}},
            ],
            "control": [{"run": "user", "selector": "#admin"}],
        },
    )


@pytest.mark.parametrize(("variant", "vulnerable"), [("open", True), ("safe", False)])
def test_spa_auth_bypass_shows_the_admin_view_to_a_signed_out_browser(
    env, variant, vulnerable
) -> None:
    result = _run(env, _spa(env, variant))
    assert result["vulnerable"] is vulnerable, result
    assert ("finding_id" in result) is vulnerable


def test_a_control_that_does_not_hold_decides_nothing(env) -> None:
    recipe = json.loads(_spa(env, "open"))
    recipe["runs"][1]["url"] = f"{env.base}/open/missing"
    result = _run(env, json.dumps(recipe))
    assert (result["vulnerable"], result["outcome"]) == (None, "control_failed"), result


@pytest.mark.parametrize(("variant", "vulnerable"), [("open", True), ("safe", False)])
def test_a_message_listener_that_trusts_any_origin_runs_a_foreign_payload(
    env, variant, vulnerable
) -> None:
    payload = f"<img src='data:,' onerror=\"{browser.HOOK}('pm0123456789')\">"
    page = f"{env.base}/{variant}/listen"
    recipe = _recipe(
        "message-sink",
        "xss",
        page,
        [
            {
                "id": "attacker",
                "url": page,
                "origin": "foreign",
                "steps": [{"post_message": payload}],
            }
        ],
        {
            "vulnerable_if": [{"run": "attacker", "hook": "pm0123456789"}],
            "control": [{"run": "attacker", "selector": "#out"}],
        },
    )
    assert _run(env, recipe)["vulnerable"] is vulnerable


@pytest.mark.parametrize(("variant", "vulnerable"), [("open", True), ("safe", False)])
def test_prototype_pollution_from_the_query_string(env, variant, vulnerable) -> None:
    page = f"{env.base}/{variant}/params"
    recipe = _recipe(
        "query-proto",
        "injection",
        page,
        [
            {"id": "attack", "url": f"{page}?__proto__[buggy]=polluted"},
            {"id": "plain", "url": f"{page}?x[buggy]=polluted"},
        ],
        {
            "vulnerable_if": [{"run": "attack", "js": "({}).buggy === 'polluted'"}],
            "control": [{"run": "plain", "js": "window.params.x.buggy === 'polluted'"}],
        },
    )
    assert _run(env, recipe)["vulnerable"] is vulnerable


@pytest.mark.parametrize(("variant", "vulnerable"), [("open", True), ("safe", False)])
def test_a_websocket_that_accepts_a_foreign_origin_is_cross_site_hijackable(
    env, variant, vulnerable
) -> None:
    socket = f"{env.ws}/{variant}/ws"
    steps = [{"websocket": socket}, {"wait_ms": 500}]
    page = f"{env.base}/{variant}/listen"
    welcome = {"url_contains": "/ws", "received_contains": "welcome"}
    recipe = _recipe(
        "socket-origin",
        "csrf",
        socket,
        [
            {"id": "attacker", "url": page, "origin": "foreign", "steps": steps},
            {"id": "own", "url": page, "steps": steps},
        ],
        {
            "vulnerable_if": [{"run": "attacker", "websocket": welcome}],
            "control": [{"run": "own", "websocket": welcome}],
        },
    )
    result = _run(env, recipe)
    assert result["vulnerable"] is vulnerable, result
    captures = [c for run in result["runs"] for c in run["captures"]]
    assert captures and result["outcome"] == ("vulnerable" if vulnerable else "not_vulnerable")


def test_finding_verify_loads_the_pages_of_a_browser_recipe_again(env) -> None:
    finding_id = _run(env, _spa(env, "open"))["finding_id"]
    outcome = env.bench.finding_verify("acme", finding_id)
    assert outcome["finding"]["status"] == "exploit_verified", outcome


def test_a_browser_walk_names_the_json_call_a_signed_in_page_made(env) -> None:
    walked = env.bench.browser_walk("acme", json.dumps([f"{env.base}/safe/app"]), "alice")
    (operation,) = walked["operations"]
    assert (operation["method"], operation["url"], operation["status"]) == (
        "GET",
        f"{env.base}/safe/api/admin",
        200,
    )
    assert operation["response_properties"] == ["[].user"] and operation["captures"]
    assert "root" not in json.dumps(walked)
