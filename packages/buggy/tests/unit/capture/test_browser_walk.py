"""``browser_walk``: a test account's pages in the scoped browser, their JSON API calls by name.

The browser is replaced at its network edge by a stand-in whose page made four
calls: a JSON read with an id in its path, a JSON write, a text answer and an
image. A real Chromium runs it in ``tests/unit/scoped_browser/test_recipes.py``.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from buggy.capture import browser
from buggy.capture.gateway import CaptureGateway, Roots
from buggy.capture.mcp_server import CaptureTools
from buggy.capture.workbench import Workbench

APP = "https://app.acme.test"
EMAIL = "alice@acme.test"


def _exchange(method: str, url: str, sent: bytes, answered: bytes, resource: str = "xhr") -> dict:
    return {
        "method": method,
        "url": url,
        "resource": resource,
        "request_headers": {},
        "request_body": base64.b64encode(sent).decode(),
        "status": 200,
        "response_headers": {},
        "response_body": base64.b64encode(answered).decode(),
        "error": "",
    }


PAGE_CALLS = [
    _exchange("GET", f"{APP}/", b"", b'<html>{"not": "an api call"}</html>', "document"),
    _exchange(
        "GET",
        f"{APP}/api/Users/17?fields=email",
        b"",
        json.dumps({"id": 17, "email": EMAIL, "address": {"city": "Springfield"}}).encode(),
    ),
    _exchange("GET", f"{APP}/api/Users/18", b"", json.dumps({"id": 18, "role": "user"}).encode()),
    _exchange("PUT", f"{APP}/api/prefs", json.dumps({"theme": "dark-0042"}).encode(), b"{}"),
    _exchange("GET", f"{APP}/api/motd", b"", b"hello there"),
]


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    roots = Roots(tmp_path / "control", tmp_path / "audit", tmp_path / "data", tmp_path / "secrets")
    (roots.control / "acme").mkdir(parents=True)
    scope = {"machine_enforcement": {"mode": "enforce", "in_scope": ["app.acme.test"]}}
    (roots.control / "acme" / "roe.json").write_text(json.dumps(scope))
    (roots.secrets / "acme").mkdir(parents=True)
    alice = {"name": "alice", "static": {"cookies": {"sid": "s" * 16}}}
    (roots.secrets / "acme" / "identities.json").write_text(json.dumps({"identities": [alice]}))
    plans: list[dict] = []

    def check(tool: str, arguments: dict) -> dict:
        plan = json.loads(arguments["plan_json"])
        plans.append(plan)
        runs = [
            {"label": run["label"], "url": run["url"], "status": 200, "exchanges": PAGE_CALLS}
            for run in plan["runs"]
        ]
        return {"runs": runs}

    monkeypatch.setattr(browser, "_over_mcp", check)
    gateway = CaptureGateway(roots, sleep=lambda _s: None)
    tools = CaptureTools(gateway, None, "acme")
    bench = Workbench(gateway, None, tools._engagement)  # noqa: SLF001
    yield SimpleNamespace(bench=bench, plans=plans)
    bench.close()
    gateway.store.close()


def _walk(env, pages: list[str], identity: str = "alice") -> dict:
    return env.bench.browser_walk("acme", json.dumps(pages), identity)


def test_the_json_calls_a_signed_in_page_made_are_named_not_copied(env) -> None:
    walked = _walk(env, [f"{APP}/"])
    assert walked["ok"] is True and env.plans[0]["runs"][0]["cookies"] == {"sid": "s" * 16}
    by_call = {(op["method"], op["url"]): op for op in walked["operations"]}
    assert set(by_call) == {("GET", f"{APP}/api/Users/{{id}}"), ("PUT", f"{APP}/api/prefs")}
    user = by_call["GET", f"{APP}/api/Users/{{id}}"]
    assert user["query"] == ["fields"] and len(user["captures"]) == 2
    assert user["response_properties"] == ["id", "email", "address.city", "role"]
    assert by_call["PUT", f"{APP}/api/prefs"]["request_properties"] == ["theme"]
    blob = json.dumps(walked)
    assert EMAIL not in blob and "dark-0042" not in blob and "Springfield" not in blob


def test_a_walk_loads_at_most_one_browser_check_of_pages(env) -> None:
    _walk(env, [f"{APP}/page/{n}" for n in range(9)])
    (plan,) = env.plans
    assert len(plan["runs"]) == 6


@pytest.mark.parametrize(
    ("pages", "identity", "code"),
    [
        ([], "alice", "BAD_ARGUMENT"),
        ([f"{APP}/"], "", "BAD_ARGUMENT"),
        ([f"{APP}/"], "mallory", "UNKNOWN_IDENTITY"),
    ],
)
def test_a_walk_without_pages_or_a_known_account_loads_nothing(env, pages, identity, code) -> None:
    refused = _walk(env, pages, identity)
    assert refused["code"] == code and env.plans == []
