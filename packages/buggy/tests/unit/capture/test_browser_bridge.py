"""``buggy.capture.browser``: sessions go to the scoped browser, what it saw becomes captures.

The browser is replaced at its network edge by a stand-in that reports one page
exchange per load, carrying the headers and cookies it was given. A real Chromium
runs the browser side in ``tests/unit/scoped_browser/test_checks.py``.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from buggy.capture import browser
from buggy.capture.browser import PageLoad
from buggy.capture.gateway import CaptureGateway, GatewayRefusal, Roots
from buggy.capture.store import REDACTED

PAGE = "https://app.acme.test/account"
TOKEN = "session-of-alice-0123456789abcdef"


class Browser:
    """Reports each run as loaded, with one page exchange that carries its session."""

    def __init__(self) -> None:
        self.plans: list[dict] = []

    def __call__(self, tool: str, arguments: dict) -> dict:
        assert (tool, arguments["engagement"]) == ("browser_check", "acme")
        plan = json.loads(arguments["plan_json"])
        self.plans.append(plan)
        return {"runs": [self.load(run) for run in plan["runs"]]}

    @staticmethod
    def load(run: dict) -> dict:
        cookie = "; ".join(f"{k}={v}" for k, v in run.get("cookies", {}).items())
        body = f"<p>signed in as {TOKEN}</p>" if cookie else "<p>signed out</p>"
        return {
            "label": run["label"],
            "url": run["url"],
            "status": 200,
            "error": "",
            "hits": ["bg0123456789ab"],
            "dialogs": [],
            "values": {expression: {"value": True} for expression in run["expressions"]},
            "exchanges": [
                {
                    "method": "GET",
                    "url": run["url"],
                    "resource": "document",
                    "request_headers": {**run.get("headers", {}), "cookie": cookie},
                    "request_body": "",
                    "status": 200,
                    "response_headers": {"content-type": "text/html"},
                    "response_body": base64.b64encode(body.encode()).decode(),
                    "error": "",
                }
            ],
        }


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    roots = Roots(tmp_path / "control", tmp_path / "audit", tmp_path / "data", tmp_path / "secrets")
    (roots.control / "acme").mkdir(parents=True)
    scope = {"machine_enforcement": {"mode": "enforce", "in_scope": ["app.acme.test"]}}
    (roots.control / "acme" / "roe.json").write_text(json.dumps(scope))
    (roots.secrets / "acme").mkdir(parents=True)
    (roots.secrets / "acme" / "identities.json").write_text(
        json.dumps({"identities": [{"name": "alice", "static": {"cookies": {"sid": TOKEN}}}]})
    )
    gateway = CaptureGateway(roots, sleep=lambda _s: None)
    fake = Browser()
    monkeypatch.setattr(browser, "_over_mcp", fake)
    yield SimpleNamespace(gateway=gateway, roots=roots, browser=fake)
    gateway.store.close()


def _load(env, *loads: PageLoad) -> list[browser.PageView]:
    return browser.load(env.gateway, "acme", list(loads), probe="page_check")


def test_every_exchange_the_browser_saw_is_a_capture_with_a_browser_ledger_line(env) -> None:
    (view,) = _load(env, PageLoad("page", PAGE, expressions=("1+1",)))
    capture = env.gateway.store.get("acme", view.document_capture_id)
    assert capture is not None and capture.probe == "page_check" and capture.status == 200
    assert view.capture_ids == (capture.id,) and view.loaded and view.value("1+1") is True
    lines = (env.roots.audit / "acme" / "captures.jsonl").read_text().splitlines()
    (line,) = [json.loads(raw) for raw in lines]
    assert (line["capture_id"], line["via"]) == (capture.id, "browser")


def test_an_identity_session_goes_to_the_browser_and_never_back_out(env) -> None:
    (view,) = _load(env, PageLoad("page", PAGE, identity="alice"))
    assert env.browser.plans[0]["runs"][0]["cookies"] == {"sid": TOKEN}
    capture = env.gateway.store.get("acme", view.document_capture_id)
    shown = capture.detail()
    assert capture.identity == "alice" and shown["request_headers"]["cookie"] == REDACTED
    assert TOKEN not in shown["response_body"]


def test_a_websocket_exchange_is_a_capture_and_a_socket_of_the_page(env, monkeypatch) -> None:
    feed = "wss://app.acme.test/feed"

    def check(tool: str, arguments: dict) -> dict:
        (run,) = json.loads(arguments["plan_json"])["runs"]
        assert (run["origin"], run["steps"]) == ("foreign", [{"websocket": feed}])
        socket = {
            "method": "GET",
            "url": feed,
            "resource": "websocket",
            "request_headers": {"Origin": "http://foreign.buggy.invalid"},
            "request_body": "",
            "status": 101,
            "response_headers": {},
            "response_body": base64.b64encode(b"hello\ninbox:3").decode(),
            "error": "",
        }
        return {"runs": [{**Browser.load(run), "exchanges": [socket]}]}

    monkeypatch.setattr(browser, "_over_mcp", check)
    load = PageLoad("page", PAGE, steps=({"websocket": feed},), origin="foreign")
    (view,) = _load(env, load)
    assert view.sockets == (browser.Socket(feed, True, "hello\ninbox:3"),)
    capture = env.gateway.store.get("acme", view.capture_ids[0])
    assert capture is not None and (capture.url, capture.status) == (feed, 101)


def test_a_load_without_identity_carries_no_session(env) -> None:
    _load(env, PageLoad("page", PAGE))
    assert "cookies" not in env.browser.plans[0]["runs"][0]


def test_an_unknown_identity_is_refused_before_the_browser_is_asked(env) -> None:
    with pytest.raises(GatewayRefusal) as refused:
        _load(env, PageLoad("page", PAGE, identity="mallory"))
    assert refused.value.code == "UNKNOWN_IDENTITY" and env.browser.plans == []


def test_a_browser_that_did_not_run_the_check_is_a_refusal(env, monkeypatch) -> None:
    def down(_tool: str, _arguments: dict) -> dict:
        return {"error": "browser server call failed: ConnectError"}

    monkeypatch.setattr(browser, "_over_mcp", down)
    with pytest.raises(GatewayRefusal) as refused:
        _load(env, PageLoad("page", PAGE))
    assert refused.value.code == "BROWSER_FAILED" and "ConnectError" in refused.value.detail


def test_an_exchange_outside_the_scope_is_never_recorded(env) -> None:
    with pytest.raises(GatewayRefusal) as refused:
        env.gateway.record_observed(
            "acme",
            method="GET",
            url="https://evil.example/",
            request_headers={},
            request_body=b"",
            status=200,
            response_headers={},
            response_body=b"",
            error="",
            probe="page_check",
            identity="",
            note="",
        )
    assert refused.value.code == "OUT_OF_SCOPE" and env.gateway.store.list("acme") == []


def test_open_as_hands_the_session_to_the_agents_browser_page(env, monkeypatch) -> None:
    calls: list[tuple[str, dict]] = []

    def opened(tool: str, arguments: dict) -> dict:
        calls.append((tool, arguments))
        return {"url": PAGE, "status": 200}

    monkeypatch.setattr(browser, "_over_mcp", opened)
    assert browser.open_as(env.gateway, "acme", PAGE, "alice") == {"url": PAGE, "status": 200}
    ((tool, arguments),) = calls
    assert (tool, arguments["identity"], arguments["url"]) == ("browser_open", "alice", PAGE)
    assert json.loads(arguments["session_json"]) == {"headers": {}, "cookies": {"sid": TOKEN}}


def test_open_as_refuses_a_url_outside_the_scope_before_the_browser_is_asked(env) -> None:
    with pytest.raises(GatewayRefusal) as refused:
        browser.open_as(env.gateway, "acme", "https://evil.example/", "alice")
    assert refused.value.code == "OUT_OF_SCOPE" and env.browser.plans == []
