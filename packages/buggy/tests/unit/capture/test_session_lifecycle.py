"""A session the run itself ended is not silently replaced by a new login.

The gateway renews an identity's session when the target answers 401, which keeps a
long hunt going when a token expires. A check of the session lifecycle ("the token
still works after logout") asks exactly the opposite question: there the 401 is the
answer. Renewing would return 200 from a fresh login and report a correct target as
vulnerable, and the verifier's re-run would repeat the mistake.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from buggy.capture.gateway import RENEWED_NOTE, CaptureGateway, Roots
from buggy.capture.mcp_server import CaptureTools
from buggy.capture.workbench import Workbench

from .test_gateway import Site, _roe

BASE = "https://app.acme.test"
LOGIN, LOGOUT, ME = f"{BASE}/auth/login", f"{BASE}/auth/logout", f"{BASE}/api/me"
PASSWORD = "correct-horse-battery-staple"


class Accounts:
    """Bearer sessions: every login mints a token; ``revokes`` says whether logout ends one."""

    def __init__(self, site: Site, *, revokes: bool) -> None:
        self.live: set[str] = set()
        self.minted = 0
        self.revokes = revokes
        site.routes[("POST", LOGIN)] = self.login
        site.routes[("POST", LOGOUT)] = self.logout
        site.routes[("GET", ME)] = self.me

    @staticmethod
    def _token(headers: dict[str, str]) -> str:
        return headers.get("authorization", "").removeprefix("Bearer ")

    def login(self, _headers, body):
        if json.loads(body).get("password") != PASSWORD:
            return 401, {"error": "bad credentials"}
        self.minted += 1
        token = f"session-{self.minted:04d}-0123456789abcdef"
        self.live.add(token)
        return 200, {"token": token}

    def logout(self, headers, _body):
        if self.revokes:
            self.live.discard(self._token(headers))
        return 200, {"ok": True}

    def me(self, headers, _body):
        if self._token(headers) in self.live:
            return 200, {"email": "alice@acme.test"}
        return 401, {"error": "login required"}


def _make(tmp_path: Path, *, revokes: bool) -> SimpleNamespace:
    roots = Roots(
        control=tmp_path / "control",
        audit=tmp_path / "audit",
        data=tmp_path / "data",
        secrets=tmp_path / "secrets",
    )
    (roots.control / "acme").mkdir(parents=True)
    (roots.control / "acme" / "roe.json").write_text(
        json.dumps(_roe(approvals={"state_changing": "not_required"}))
    )
    (roots.secrets / "acme").mkdir(parents=True)
    identity = {
        "name": "alice",
        "login": {
            "request": {
                "method": "POST",
                "url": LOGIN,
                "headers": {"Content-Type": "application/json"},
                "body": '{"email": "alice@acme.test", "password": "{password}"}',
            },
            "credentials": {"password": PASSWORD},
            "extract": [{"name": "token", "from": "json", "path": "token"}],
            "apply": {"headers": {"Authorization": "Bearer {token}"}},
            "success": {"status": 200},
        },
    }
    (roots.secrets / "acme" / "identities.json").write_text(json.dumps({"identities": [identity]}))
    site = Site()
    accounts = Accounts(site, revokes=revokes)
    gateway = CaptureGateway(roots, opener=site, sleep=lambda _s: None)
    tools = CaptureTools(gateway, None, "acme")
    bench = Workbench(gateway, None, tools._engagement)  # noqa: SLF001
    return SimpleNamespace(gateway=gateway, tools=tools, bench=bench, accounts=accounts)


@pytest.fixture
def correct(tmp_path: Path):
    made = _make(tmp_path, revokes=True)
    yield made
    made.bench.close()
    made.gateway.store.close()


@pytest.fixture
def broken(tmp_path: Path):
    made = _make(tmp_path, revokes=False)
    yield made
    made.bench.close()
    made.gateway.store.close()


def logout_recipe() -> dict:
    return {
        "name": "token-after-logout",
        "class": "auth_session",
        "title": "A bearer token still works after its user logged out",
        "endpoint": LOGOUT,
        "remediation": "Revoke the token on the server when its user logs out.",
        "invariant": "a token is refused once its user has logged out",
        "steps": [
            {"id": "before", "method": "GET", "url": ME, "identity": "alice"},
            {"id": "logout", "method": "POST", "url": LOGOUT, "identity": "alice"},
            {"id": "after", "method": "GET", "url": ME, "identity": "alice"},
            {"id": "nobody", "method": "GET", "url": ME},
        ],
        "verdict": {
            "vulnerable_if": [{"step": "after", "status": 200}],
            "control": [
                {"step": "before", "status": 200},
                {"step": "logout", "status": 200},
                {"step": "nobody", "status": 401},
            ],
        },
    }


def _run(made) -> dict:
    return made.bench.recipe_run("acme", json.dumps(logout_recipe()), "hunter:t1")


def test_a_target_that_ends_the_session_on_logout_is_not_reported(correct) -> None:
    result = _run(correct)
    assert result["outcome"] == "not_vulnerable" and result["vulnerable"] is False, result
    assert "finding_id" not in result
    after = correct.gateway.store.get("acme", result["details"]["captures"]["after"])
    assert after.status == 401
    assert correct.accounts.minted == 1  # no second login stood in for the ended session


def test_a_target_whose_token_outlives_logout_is_reported_and_re_proven(broken) -> None:
    result = _run(broken)
    assert result["vulnerable"] is True, result
    outcome = broken.bench.finding_verify("acme", result["finding_id"])
    assert outcome["finding"]["status"] == "exploit_verified"


def test_a_session_that_expired_before_the_run_is_still_renewed(correct) -> None:
    # The cached session died on its own (expiry) before this run used it: the first
    # step logs in again, so an old cache does not turn the check into a false negative.
    correct.tools.http_send("acme", "GET", ME, identity="alice")
    correct.accounts.live.clear()
    result = _run(correct)
    assert [s["status"] for s in result["steps"]] == [200, 200, 401, 401], result
    assert result["outcome"] == "not_vulnerable" and correct.accounts.minted == 2


def test_a_single_request_answered_by_a_new_login_says_so(correct) -> None:
    tools = correct.tools
    assert tools.http_send("acme", "GET", ME, identity="alice")["status"] == 200
    correct.gateway.send("acme", "POST", LOGOUT, identity="alice")
    again = tools.http_send("acme", "GET", ME, identity="alice", note="after logout")
    # The 200 is the new session's. The note names the capture that holds the old one's 401.
    assert again["status"] == 200 and RENEWED_NOTE in again["note"]
    rejected = again["note"].rsplit(" ", 1)[1].rstrip("]")
    assert tools.http_capture("acme", rejected)["status"] == 401
    # The control: a request the first session answered carries no such note.
    assert RENEWED_NOTE not in tools.http_send("acme", "GET", ME, identity="alice")["note"]
