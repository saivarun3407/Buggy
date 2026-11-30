"""Browser recipes: validation, the verdict, and the queue-and-verify loop.

The scoped browser is replaced at its network edge by a stand-in whose pages are
small Python functions of the run (URL, identity, origin, steps). A real
Chromium runs SPA, postMessage, prototype pollution and WebSocket recipes in
``tests/unit/scoped_browser/test_recipes.py``.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from buggy.capture import browser, browser_recipe
from buggy.capture.gateway import CaptureGateway, Roots
from buggy.capture.mcp_server import CaptureTools
from buggy.capture.workbench import Workbench

BASE = "https://app.acme.test"
ADMIN = f"{BASE}/#/admin"
API = f"{BASE}/api/admin"
SHOWN = 'document.querySelector("#admin") !== null'
REMEDIATION = "Check the caller's role on the server for every admin API request."


def recipe(**changes: Any) -> dict[str, Any]:
    base = {
        "name": "admin-api-open",
        "class": "access_control",
        "title": "The admin API answers a signed-out browser",
        "endpoint": API,
        "remediation": REMEDIATION,
        "runs": [{"id": "anon", "url": ADMIN}, {"id": "user", "url": ADMIN, "identity": "alice"}],
        "verdict": {
            "vulnerable_if": [
                {"run": "anon", "selector": "#admin"},
                {"run": "anon", "request": {"url_contains": "/api/admin", "status": 200}},
            ],
            "control": [{"run": "user", "selector": "#admin"}],
        },
    }
    return {**base, **changes}


Page = Callable[[dict[str, Any]], dict[str, Any]]


def admin_app(open_to_anyone: bool) -> Page:
    """An SPA whose admin route shows the table when /api/admin answers 200."""

    def page(run: dict[str, Any]) -> dict[str, Any]:
        signed_in = bool(run.get("cookies"))
        status = 200 if signed_in or open_to_anyone else 401
        return {
            "values": {SHOWN: {"value": status == 200}},
            "exchanges": [_exchange(run["url"], 200, "document"), _exchange(API, status, "xhr")],
        }

    return page


def _exchange(url: str, status: int, resource: str, body: bytes = b"{}") -> dict[str, Any]:
    return {
        "method": "GET",
        "url": url,
        "resource": resource,
        "request_headers": {},
        "request_body": "",
        "status": status,
        "response_headers": {},
        "response_body": base64.b64encode(body).decode(),
        "error": "",
    }


class Browser:
    def __init__(self, page: Page) -> None:
        self.page = page
        self.plans: list[dict] = []

    def __call__(self, tool: str, arguments: dict) -> dict:
        assert tool == "browser_check"
        plan = json.loads(arguments["plan_json"])
        self.plans.append(plan)
        runs = []
        for run in plan["runs"]:
            seen = {"hits": [], "dialogs": [], "error": "", **self.page(run)}
            runs.append({"label": run["label"], "url": run["url"], "status": 200, **seen})
        return {"runs": runs}


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    roots = Roots(tmp_path / "control", tmp_path / "audit", tmp_path / "data", tmp_path / "secrets")
    (roots.control / "acme").mkdir(parents=True)
    scope = {"machine_enforcement": {"mode": "enforce", "in_scope": ["app.acme.test"]}}
    (roots.control / "acme" / "roe.json").write_text(json.dumps(scope))
    (roots.secrets / "acme").mkdir(parents=True)
    (roots.secrets / "acme" / "identities.json").write_text(
        json.dumps({"identities": [{"name": "alice", "static": {"cookies": {"sid": "s" * 16}}}]})
    )
    gateway = CaptureGateway(roots, sleep=lambda _s: None)
    tools = CaptureTools(gateway, None, "acme")
    bench = Workbench(gateway, None, tools._engagement)  # noqa: SLF001

    def use(page: Page) -> Browser:
        fake = Browser(page)
        monkeypatch.setattr(browser, "_over_mcp", fake)
        return fake

    yield SimpleNamespace(gateway=gateway, bench=bench, use=use)
    bench.close()
    gateway.store.close()


def _run(env, **changes: Any) -> dict[str, Any]:
    return env.bench.browser_recipe_run("acme", json.dumps(recipe(**changes)))


class TestValidation:
    @pytest.mark.parametrize(
        ("changes", "path"),
        [
            (
                {"verdict": {"vulnerable_if": [{"run": "anon", "hook": "x"}], "control": []}},
                "verdict.control",
            ),
            (
                {"runs": [{"id": "a", "url": BASE, "steps": [{"post_message": {}}]}]},
                "runs[0].steps[0]",
            ),
            (
                {"runs": [{"id": "a", "url": BASE, "steps": [{"websocket": BASE}]}]},
                "runs[0].steps[0].websocket",
            ),
            (
                {"runs": [{"id": "a", "url": BASE, "steps": [{"wait_ms": 60000}]}]},
                "runs[0].steps[0].wait_ms",
            ),
            ({"runs": [{"id": "a", "url": "javascript:alert(1)"}]}, "runs[0].url"),
            ({"class": "dom_magic"}, "class"),
        ],
    )
    def test_a_bad_recipe_is_refused_at_the_exact_path(self, changes, path) -> None:
        checked = browser_recipe.check(recipe(**changes))
        assert checked["ok"] is False and checked["errors"][0]["path"] == path, checked

    def test_a_condition_on_a_run_the_recipe_does_not_have_is_named(self) -> None:
        verdict = {
            "vulnerable_if": [{"run": "ghost", "hook": "x"}],
            "control": [{"run": "anon", "hook": "y"}],
        }
        checked = browser_recipe.check(recipe(verdict=verdict))
        assert checked["errors"][0]["path"] == "verdict.vulnerable_if[0].run"

    def test_a_good_recipe_checks_out_without_loading_anything(self, env) -> None:
        fake = env.use(admin_app(True))
        assert env.bench.browser_recipe_check("acme", json.dumps(recipe())) == {
            "ok": True,
            "runs": 2,
        }
        assert fake.plans == []


class TestVerdict:
    def test_every_condition_holding_is_vulnerable_and_queued(self, env) -> None:
        env.use(admin_app(open_to_anyone=True))
        result = _run(env)
        assert (result["vulnerable"], result["outcome"]) == (True, "vulnerable"), result
        assert result["finding_id"] and len(result["evidence_capture_ids"]) == 2

    def test_controls_holding_without_the_attack_is_not_vulnerable(self, env) -> None:
        env.use(admin_app(open_to_anyone=False))
        result = _run(env)
        assert (result["vulnerable"], result["outcome"]) == (False, "not_vulnerable"), result
        assert "finding_id" not in result

    def test_a_failed_control_decides_nothing(self, env) -> None:
        env.use(lambda run: {"values": {SHOWN: {"value": False}}, "exchanges": []})
        result = _run(env)
        assert (result["vulnerable"], result["outcome"]) == (None, "control_failed")

    def test_a_run_that_did_not_load_is_not_a_finding(self, env) -> None:
        env.use(lambda run: {"error": "TimeoutError: page.goto", "exchanges": []})
        result = _run(env)
        assert (result["vulnerable"], result["outcome"]) == (None, "precondition_failed")

    def test_the_signed_in_run_carries_the_session_and_the_other_does_not(self, env) -> None:
        fake = env.use(admin_app(open_to_anyone=True))
        _run(env)
        anon, user = fake.plans[0]["runs"]
        assert "cookies" not in anon and user["cookies"] == {"sid": "s" * 16}

    def test_a_websocket_condition_needs_an_open_socket_that_received_the_text(self, env) -> None:
        socket_url = "wss://app.acme.test/ws"
        runs = [
            {
                "id": "foreign",
                "url": BASE,
                "origin": "foreign",
                "steps": [{"websocket": socket_url}],
            },
            {"id": "own", "url": BASE, "steps": [{"websocket": socket_url}]},
        ]
        verdict = {
            "vulnerable_if": [
                {
                    "run": "foreign",
                    "websocket": {"url_contains": "/ws", "received_contains": "inbox"},
                }
            ],
            "control": [{"run": "own", "websocket": {"url_contains": "/ws"}}],
        }

        def server(accepts_foreign: bool) -> Page:
            def page(run: dict[str, Any]) -> dict[str, Any]:
                opened = run.get("origin") != "foreign" or accepts_foreign
                socket = [_exchange(socket_url, 101, "websocket", b"inbox:1")] if opened else []
                return {"exchanges": [_exchange(BASE, 200, "document"), *socket]}

            return page

        env.use(server(accepts_foreign=True))
        assert _run(env, runs=runs, verdict=verdict)["vulnerable"] is True
        env.use(server(accepts_foreign=False))
        assert _run(env, runs=runs, verdict=verdict)["vulnerable"] is False

    def test_a_run_outside_the_scope_is_refused_before_anything_loads(self, env) -> None:
        fake = env.use(admin_app(True))
        runs = [{"id": "anon", "url": "https://evil.example/"}, {"id": "user", "url": ADMIN}]
        result = _run(env, runs=runs)
        assert result["code"] == "OUT_OF_SCOPE" and fake.plans == []


class TestVerify:
    def test_finding_verify_loads_the_pages_again(self, env) -> None:
        fake = env.use(admin_app(open_to_anyone=True))
        finding_id = _run(env)["finding_id"]
        outcome = env.bench.finding_verify("acme", finding_id)
        assert outcome["finding"]["status"] == "exploit_verified", outcome
        assert len(fake.plans) == 2

    def test_a_fixed_app_leaves_the_finding_unverified(self, env) -> None:
        env.use(admin_app(open_to_anyone=True))
        finding_id = _run(env)["finding_id"]
        env.use(admin_app(open_to_anyone=False))
        outcome = env.bench.finding_verify("acme", finding_id)
        assert outcome["finding"]["status"] == "inconclusive", outcome
