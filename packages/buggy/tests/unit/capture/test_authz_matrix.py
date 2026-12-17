"""Authorization matrix: who gets whose data, on a fake origin with three users."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from buggy.capture import authz_matrix
from buggy.capture import mcp_server as capture_server
from buggy.capture.authz_matrix import (
    ANONYMOUS,
    MAX_INFERRED,
    PROBE,
    SAME,
    finding_id,
    infer_owners,
    normalized_endpoint,
    run_matrix,
)
from buggy.capture.gateway import CaptureGateway, Roots
from buggy.capture.workbench import WORKBENCH_TOOL_NAMES, Workbench

BASE = "https://app.acme.test"
USERS = ("alice", "bob", "carol")
# Built at runtime and shaped like nothing a provider issues.
TOKENS = {name: f"session-of-{name}-" + "0123456789abcdef" for name in USERS}
EMAIL = {name: f"{name}.fixture@acme.test" for name in USERS}
LOGIN_URL = f"{BASE}/session"
PASSWORDS = {"dave": "correct horse battery staple", "erin": "wrong on purpose"}

ORDER = f"{BASE}/api/orders/1001"  # alice's; the server checks the owner
INVOICE = f"{BASE}/api/invoices/2001"  # alice's; any logged-in user can read it
NOTE = f"{BASE}/api/notes/3001"  # alice's; no owner check, and a counter in every response
CATALOG = f"{BASE}/api/catalog"  # the same for everybody, with or without a session
DASHBOARD = f"{BASE}/api/dashboard/alice"  # alice only, different on every request
PROFILE = f"{BASE}/api/profiles/7"  # alice's private object, served to anybody
EXPORT = f"{BASE}/api/export/alice"  # others get another page that leaks alice's address
SUMMARY = f"{BASE}/api/summary/alice"  # others get another page that leaks nothing
MIXED = f"{BASE}/api/mixed/alice"  # others get a page that is half alice's
FLAKY = f"{BASE}/api/flaky/alice"  # others get a 503
MEMBERS = f"{BASE}/api/members/handbook"  # every logged-in user gets the same page
SUBMIT = f"{BASE}/api/orders"  # accepts POST only
BOB_ORDER = f"{BASE}/api/orders/1002"  # bob's; the server checks the owner
DAVE_FILE = f"{BASE}/api/files/dave"  # dave's (a login identity); no owner check
# alice's, in an envelope with a request id and a time; only the second checks the owner
STATEMENT = f"{BASE}/api/statements/5501"
STATEMENT_SAFE = f"{BASE}/api/statements/5502"
# The id is ignored: every signed-in caller gets its own settings, all defaults.
SETTINGS = f"{BASE}/api/users/41/settings"
ME = f"{BASE}/api/me"  # the caller's own record
USER_ID = {name: f"0000000{i}-aaaa-4bbb-8ccc-00000000000{i}" for i, name in enumerate(USERS, 1)}
# alice's, no owner check; names its owner by id only, never by address
RECEIPT = f"{BASE}/api/receipts/6c1f7a0e-1111-4aaa-8bbb-000000000001"
PLAN = f"{BASE}/api/plans/6c1f7a0e-2222-4aaa-8bbb-000000000002"  # the same for every member


def _document(owner: str, kind: str, number: int) -> dict:
    """A private object: long enough that two different ones are clearly different."""
    return {
        "kind": kind,
        "number": number,
        "owner": owner,
        "email": EMAIL[owner] if owner in EMAIL else f"{owner}.fixture@acme.test",
        "lines": [{"sku": f"{kind}-{number}-{i}", "quantity": i + 1} for i in range(12)],
        "address": f"{number} Example Road, Testville",
    }


class Site:
    """The fake origin of ``test_gateway.Site``, with an application behind it."""

    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], object] = {}
        self.seen: list[tuple[str, str, dict[str, str], bytes]] = []
        self.calls = 0
        self.sessions: dict[str, str] = {token: name for name, token in TOKENS.items()}
        self.fixed: set[str] = set()

        def owned(owner: str, body: dict, *, checked: bool):
            def route(headers, _body):
                who = self.who(headers)
                if not who:
                    return 401, {"error": "login required"}
                if checked and who != owner:
                    return 403, {"error": "forbidden"}
                return 200, body

            return route

        get = self.routes
        get[("GET", ORDER)] = owned("alice", _document("alice", "order", 1001), checked=True)
        get[("GET", BOB_ORDER)] = owned("bob", _document("bob", "order", 1002), checked=True)
        get[("GET", INVOICE)] = owned("alice", _document("alice", "invoice", 2001), checked=False)
        get[("GET", DAVE_FILE)] = owned("dave", _document("dave", "file", 9), checked=False)
        get[("GET", CATALOG)] = (200, {"products": [f"juice-{i}" for i in range(40)]})
        get[("GET", PROFILE)] = (200, _document("alice", "profile", 7))
        get[("GET", MEMBERS)] = owned("", {"handbook": "rules " * 60}, checked=False)
        get[("GET", NOTE)] = self._note
        get[("GET", DASHBOARD)] = self._dashboard
        get[("GET", EXPORT)] = self._other_page(leak=True)
        get[("GET", SUMMARY)] = self._other_page(leak=False)
        get[("GET", MIXED)] = self._mixed
        get[("GET", FLAKY)] = self._flaky
        get[("GET", SUBMIT)] = (405, {"error": "method not allowed"})
        get[("POST", SUBMIT)] = (201, {"created": True})
        get[("POST", LOGIN_URL)] = self._login
        get[("HEAD", ORDER)] = self._head(checked=True)
        get[("HEAD", INVOICE)] = self._head(checked=False)
        get[("GET", STATEMENT)] = self._enveloped(checked=False)
        get[("GET", STATEMENT_SAFE)] = self._enveloped(checked=True)
        settings = owned("", {"theme": "light", "locale": "en", "digest": "weekly"}, checked=False)
        get[("GET", SETTINGS)] = get[("GET", f"{BASE}/api/users/96/settings")] = settings
        get[("GET", ME)] = self._me
        receipt = {"customer_id": USER_ID["alice"], "total": 1299, "card": "4242", "lines": [1, 2]}
        get[("GET", RECEIPT)] = owned("alice", receipt, checked=False)
        get[("GET", PLAN)] = owned("", {"name": "team", "seats": 5, "price": 49}, checked=False)

    def who(self, headers: dict[str, str]) -> str:
        return self.sessions.get(headers.get("authorization", "").removeprefix("Bearer "), "")

    def _note(self, headers, _body):
        if not self.who(headers):
            return 401, {"error": "login required"}
        return 200, {**_document("alice", "note", 3001), "served": self.calls}

    def _dashboard(self, headers, _body):
        if self.who(headers) != "alice":
            return 403, {"error": "forbidden"}
        # A feed that shares nothing with the one served a moment ago.
        return 200, {"feed": chr(ord("a") + self.calls % 26) * 600}

    def _other_page(self, *, leak: bool):
        def route(headers, _body):
            who = self.who(headers)
            if who == "alice":
                return 200, _document("alice", "export", 4001)
            if not who:
                return 401, {"error": "login required"}
            contact = EMAIL["alice"] if leak else "the account owner"
            return 200, f"<html><p>ZZZZ QQQQ XXXX JJJJ WWWW: write to {contact}</p></html>".encode()

        return route

    def _mixed(self, headers, _body):
        who = self.who(headers)
        if not who:
            return 401, {"error": "login required"}
        if who == "alice":
            return 200, ("A" * 600 + "B" * 400).encode()
        return 200, ("A" * 600 + "Z" * 400).encode()

    def _flaky(self, headers, _body):
        who = self.who(headers)
        if who == "alice":
            return 200, _document("alice", "flaky", 5001)
        return (503, {"error": "try later"}) if who else (401, {"error": "login required"})

    def _head(self, *, checked: bool):
        def route(headers, _body):
            who = self.who(headers)
            if not who:
                return 401, b""
            return (403, b"") if checked and who != "alice" else (200, b"")

        return route

    def _enveloped(self, *, checked: bool):
        def route(headers, _body):
            meta = {"request_id": f"req-{self.calls}", "time": 1700000000 + self.calls}
            who = self.who(headers)
            if not who:
                return 401, {"error": "login required", "meta": meta}
            if checked and who != "alice":
                return 403, {"error": "forbidden", "meta": meta}
            data = {"account": "DE89 3704 0044 0532 0130 00", "holder": "A. Fixture", "balance": 5}
            return 200, {"data": data, "meta": meta}

        return route

    def _me(self, headers, _body):
        who = self.who(headers)
        if not who:
            return 401, {"error": "login required"}
        return 200, {"id": USER_ID[who], "email": EMAIL[who], "plan_id": PLAN.rsplit("/", 1)[1]}

    def _login(self, _headers, body):
        data = json.loads(body)
        if data.get("user") == "dave" and data.get("password") == PASSWORDS["dave"]:
            token = "issued-to-dave-" + "fedcba9876543210"
            self.sessions[token] = "dave"
            return 200, {"token": token}
        return 401, {"error": "bad credentials"}

    def count(self, method: str, url: str) -> int:
        return sum(1 for m, u, _h, _b in self.seen if (m, u) == (method, url))

    def open(self, request, timeout=None):  # noqa: ARG002
        method, url = request.get_method(), request.full_url
        headers = {k.lower(): v for k, v in request.header_items()}
        body = request.data or b""
        self.seen.append((method, url, headers, body))
        self.calls += 1
        route = self.routes.get((method, url), (404, b"not found"))
        status, payload = route(headers, body) if callable(route) else route
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
        if status >= 300:
            raise urllib.error.HTTPError(url, status, "x", {}, io.BytesIO(payload))
        response = io.BytesIO(payload)
        response.status, response.headers = status, {"Content-Type": "application/json"}
        return response


def _static(name: str, owner_of: list[str] | None = None) -> dict:
    return {
        "name": name,
        "role": "user",
        "owner_of": owner_of or [],
        "static": {"headers": {"Authorization": f"Bearer {TOKENS[name]}"}},
    }


def _login(name: str, owner_of: list[str] | None = None) -> dict:
    return {
        "name": name,
        "owner_of": owner_of or [],
        "login": {
            "request": {
                "method": "POST",
                "url": LOGIN_URL,
                "headers": {"Content-Type": "application/json"},
                "body": '{"user": "{username}", "password": "{password}"}',
            },
            "credentials": {"username": name, "password": PASSWORDS[name]},
            "extract": [{"name": "token", "from": "json", "path": "token"}],
            "apply": {"headers": {"Authorization": "Bearer {token}"}},
            "success": {"status": 200},
        },
    }


def _write_identities(roots: Roots, entries: list[dict]) -> None:
    path = roots.secrets / "acme" / "identities.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"identities": entries}))


@pytest.fixture
def env(tmp_path: Path):
    """A gateway whose engagement REQUIRES approval for state-changing requests."""
    roots = Roots(
        control=tmp_path / "control",
        audit=tmp_path / "audit",
        data=tmp_path / "data",
        secrets=tmp_path / "secrets",
    )
    (roots.control / "acme").mkdir(parents=True)
    (roots.control / "acme" / "roe.json").write_text(
        json.dumps({"machine_enforcement": {"mode": "enforce", "in_scope": ["app.acme.test"]}})
    )
    _write_identities(
        roots,
        [
            _static("alice", [ORDER, f"{BASE}/api/invoices/*"]),
            _static("bob", [BOB_ORDER]),
            _static("carol"),
        ],
    )
    site = Site()
    gateway = CaptureGateway(roots, opener=site, sleep=lambda _s: None)
    yield gateway, site, roots
    gateway.store.close()


def _run(gateway: CaptureGateway, urls, **kwargs) -> dict:
    kwargs.setdefault("identities", list(USERS))
    return run_matrix(gateway, gateway.sessions, "acme", urls, **kwargs)


def _alice_owns(*urls: str) -> dict[str, str]:
    return dict.fromkeys(urls, "alice")


class TestVerdicts:
    def test_endpoint_that_checks_ownership_is_enforced(self, env) -> None:
        gateway, site, _roots = env
        result = _run(gateway, [ORDER])
        assert result["verdicts"][ORDER]["verdict"] == "enforced"
        assert result["verdicts"][ORDER]["owner"] == "alice"  # from owner_of, an exact URL
        assert result["candidates"] == [] and result["public"] == []
        row = result["matrix"][ORDER]
        assert list(row) == ["alice", "bob", "carol", ANONYMOUS]
        assert [row[who]["status"] for who in row] == [200, 403, 403, 401]
        assert row["alice"]["similarity_to_owner"] == 1.0
        assert row["bob"]["similarity_to_owner"] < 0.5
        # One request per identity, one more for the owner, one without credentials.
        assert result["requests"] == 5 == len(site.seen) and result["truncated"] is False

    def test_endpoint_without_an_ownership_check_is_broken_access(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [INVOICE])
        verdict = result["verdicts"][INVOICE]
        assert verdict["verdict"] == "broken_access" and verdict["owner"] == "alice"
        # The logged-in strangers got it; the request without a session did not.
        assert verdict["exposed_to"] == ["bob", "carol"]
        row = result["matrix"][INVOICE]
        assert row["bob"]["sha256"] == row["alice"]["sha256"] and row[ANONYMOUS]["status"] == 401

        (candidate,) = result["candidates"]
        assert candidate["class"] == "access_control" and candidate["cwe"] == "CWE-639"
        assert candidate["status"] == "candidate" and candidate["source"] == "probe:authz_matrix"
        assert candidate["endpoint"] == INVOICE and candidate["method"] == "GET"
        owner, bob, carol = candidate["assertions"]
        assert (owner["capture_id"], owner["identity"]) == (row["alice"]["capture_id"], "alice")
        assert (bob["capture_id"], bob["identity"]) == (row["bob"]["capture_id"], "bob")
        assert carol["identity"] == "carol"
        assert bob["expect"]["status"] == 200
        assert bob["expect"]["same_as"] == owner["capture_id"] != bob["capture_id"]
        # The cited captures are real exchanges, sent as the identity the assertion names.
        for assertion in candidate["assertions"]:
            capture = gateway.store.get("acme", assertion["capture_id"])
            assert capture.identity == assertion["identity"] and capture.probe == PROBE
            assert capture.method == "GET" and capture.url == INVOICE
            assert json.loads(capture.response_body)["owner"] == "alice"

    def test_fixing_the_endpoint_changes_the_verdict(self, env) -> None:
        # The same URL, judged on what the server does: once the owner check is
        # added, the verdict is no longer broken_access.
        gateway, site, _roots = env
        assert _run(gateway, [INVOICE])["verdicts"][INVOICE]["verdict"] == "broken_access"
        site.routes[("GET", INVOICE)] = site.routes[("GET", ORDER)]
        fixed = _run(gateway, [INVOICE])
        assert fixed["verdicts"][INVOICE]["verdict"] == "enforced" and fixed["candidates"] == []

    def test_public_endpoint_is_public_and_not_a_candidate(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [CATALOG, INVOICE])
        assert result["verdicts"][CATALOG]["verdict"] == "public"
        assert result["verdicts"][CATALOG]["owner"] == ""
        assert result["public"] == [CATALOG]
        assert [c["endpoint"] for c in result["candidates"]] == [INVOICE]
        assert result["matrix"][CATALOG]["bob"]["similarity_to_owner"] is None

    def test_marker_on_a_page_everyone_gets_is_not_called_public(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [CATALOG], markers={CATALOG: ["juice-7"]})
        assert result["verdicts"][CATALOG]["verdict"] == "inconclusive"
        assert result["public"] == [] and result["candidates"] == []

    def test_owner_only_page_with_volatile_content_is_inconclusive(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [DASHBOARD], owners=_alice_owns(DASHBOARD))
        verdict = result["verdicts"][DASHBOARD]
        assert verdict["verdict"] == "inconclusive" and "unstable" in verdict["reason"]
        assert verdict["owner_stability"] < SAME
        assert result["candidates"] == []
        row = result["matrix"][DASHBOARD]
        assert row["alice"]["repeat_capture_id"] not in ("", row["alice"]["capture_id"])

    def test_small_change_between_requests_does_not_hide_the_bug(self, env) -> None:
        # Every response carries a counter, so no two are byte-identical. The page is
        # still stable enough to compare, and the stranger's copy is still alice's.
        gateway, _site, _roots = env
        result = _run(gateway, [NOTE], owners=_alice_owns(NOTE))
        verdict = result["verdicts"][NOTE]
        assert verdict["verdict"] == "broken_access"
        assert SAME <= verdict["owner_stability"] < 1.0
        row = result["matrix"][NOTE]
        assert row["bob"]["sha256"] != row["alice"]["sha256"]
        assert row["bob"]["similarity_to_owner"] >= SAME

    def test_anonymous_access_to_a_private_object_is_broken_access(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [PROFILE], owners=_alice_owns(PROFILE), identities=["alice"])
        verdict = result["verdicts"][PROFILE]
        assert verdict["verdict"] == "broken_access" and verdict["exposed_to"] == [ANONYMOUS]
        (candidate,) = result["candidates"]
        assert candidate["cwe"] == "CWE-862"  # no authentication at all
        owner, attacker = candidate["assertions"]
        assert attacker["identity"] == ""  # sent without credentials
        assert attacker["capture_id"] == result["matrix"][PROFILE][ANONYMOUS]["capture_id"]
        sent = gateway.store.get("acme", attacker["capture_id"])
        assert sent.identity == "" and "Authorization" not in sent.request_headers
        assert attacker["expect"]["same_as"] == owner["capture_id"]

    def test_private_object_is_not_judged_without_the_anonymous_column(self, env) -> None:
        # Negative control for the test above: with nobody but the owner asking,
        # nothing was observed, and nothing may be claimed.
        gateway, _site, _roots = env
        result = _run(
            gateway,
            [PROFILE],
            owners=_alice_owns(PROFILE),
            identities=["alice"],
            include_anonymous=False,
        )
        assert result["verdicts"][PROFILE]["verdict"] == "inconclusive"
        assert result["candidates"] == [] and list(result["matrix"][PROFILE]) == ["alice"]

    def test_owner_marker_in_a_different_looking_response_is_broken_access(self, env) -> None:
        gateway, _site, _roots = env
        owners = _alice_owns(EXPORT, SUMMARY)
        markers = {"alice": [EMAIL["alice"]]}
        result = _run(gateway, [EXPORT, SUMMARY], owners=owners, markers=markers)
        assert result["verdicts"][EXPORT]["verdict"] == "broken_access"
        assert result["verdicts"][EXPORT]["exposed_to"] == ["bob", "carol"]
        row = result["matrix"][EXPORT]
        assert row["bob"]["similarity_to_owner"] < 0.5  # found by the marker, not by likeness
        assert row["bob"]["markers_found"] == [EMAIL["alice"]]
        (candidate,) = result["candidates"]
        owner, bob, _carol = candidate["assertions"]
        assert bob["expect"]["body_contains"] == [EMAIL["alice"]]
        assert bob["expect"]["same_as"] == ""  # the responses are not alike
        assert owner["expect"]["body_contains"] == [EMAIL["alice"]]
        # The page that leaks nothing is not flagged by the same markers...
        assert result["verdicts"][SUMMARY]["verdict"] == "enforced"
        assert result["matrix"][SUMMARY]["bob"]["markers_found"] == []
        # ...and without markers the leaking page looks merely different.
        plain = _run(gateway, [EXPORT], owners=owners)
        assert plain["verdicts"][EXPORT]["verdict"] == "enforced" and plain["candidates"] == []

    def test_marker_of_another_identity_proves_nothing(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(
            gateway, [EXPORT], owners=_alice_owns(EXPORT), markers={"bob": [EMAIL["alice"]]}
        )
        assert result["verdicts"][EXPORT]["verdict"] == "enforced"

    def test_partly_similar_response_is_inconclusive(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [MIXED], owners=_alice_owns(MIXED))
        verdict = result["verdicts"][MIXED]
        assert 0.5 <= result["matrix"][MIXED]["bob"]["similarity_to_owner"] < SAME
        assert verdict["verdict"] == "inconclusive" and result["candidates"] == []

    def test_outage_is_inconclusive_not_enforced(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [FLAKY], owners=_alice_owns(FLAKY))
        assert result["matrix"][FLAKY]["bob"]["status"] == 503
        assert result["verdicts"][FLAKY]["verdict"] == "inconclusive"
        assert "503" in result["verdicts"][FLAKY]["reason"]

    def test_owner_who_cannot_read_the_object_is_inconclusive(self, env) -> None:
        gateway, site, _roots = env
        # The caller is wrong about the owner: bob is refused alice's order.
        result = _run(gateway, [ORDER], owners={ORDER: "bob"})
        verdict = result["verdicts"][ORDER]
        assert verdict["verdict"] == "inconclusive" and verdict["owner"] == "bob"
        assert "403" in verdict["reason"] and result["candidates"] == []
        assert site.count("GET", ORDER) == 4  # a failed owner is not asked a second time

    def test_no_known_owner_is_never_a_candidate(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [MEMBERS, PROFILE])
        members = result["verdicts"][MEMBERS]
        # Every user gets the same page and an anonymous request does not: that may be
        # a shared page or an exposed one, and without an owner it cannot be told.
        assert members["verdict"] == "inconclusive" and members["same_for_all_identities"] is True
        # With no owner declared, the profile is served to everyone alike: public.
        assert result["verdicts"][PROFILE]["verdict"] == "public"
        assert result["candidates"] == []

    def test_head_compares_statuses_but_never_bodies(self, env) -> None:
        gateway, site, _roots = env
        result = _run(gateway, [f"HEAD {ORDER}", {"method": "head", "url": INVOICE}])
        assert result["verdicts"][f"HEAD {ORDER}"]["verdict"] == "enforced"
        # Everyone got 200 and nothing else: there is no body to say whose data it was.
        assert result["verdicts"][f"HEAD {INVOICE}"]["verdict"] == "inconclusive"
        assert result["candidates"] == []
        assert {method for method, _u, _h, _b in site.seen} == {"HEAD"}


class TestRealWorldAnswers:
    """Answers as real APIs give them: noise in every body, ids that select nothing,
    sessions that end."""

    def test_request_id_and_time_in_every_answer_do_not_hide_the_bug(self, env) -> None:
        gateway, _site, _roots = env
        urls = [STATEMENT, STATEMENT_SAFE]
        result = _run(gateway, urls, owners=_alice_owns(*urls))
        verdict = result["verdicts"][STATEMENT]
        assert verdict["verdict"] == "broken_access" and verdict["exposed_to"] == ["bob", "carol"]
        # Two of the five fields differ between the owner's own two answers.
        assert verdict["owner_stability"] < SAME
        assert verdict["volatile"] == ["/meta/request_id", "/meta/time"]
        # The twin that checks the owner is not reported.
        assert result["verdicts"][STATEMENT_SAFE]["verdict"] == "enforced"
        (candidate,) = result["candidates"]
        _owner, bob, _carol = candidate["assertions"]
        # A replay cannot expect the same body, so it looks for the owner's values.
        assert bob["expect"]["same_as"] == ""
        assert bob["expect"]["body_contains"] == ["DE89 3704 0044 0532 0130 00", "A. Fixture"]

    def test_answer_that_changes_in_most_fields_is_still_inconclusive(self, env) -> None:
        gateway, site, _roots = env
        site.routes[("GET", STATEMENT)] = lambda _h, _b: (
            200,
            {"account": "DE89", "a": site.calls, "b": site.calls * 2, "c": site.calls * 3},
        )
        result = _run(gateway, [STATEMENT], owners=_alice_owns(STATEMENT))
        verdict = result["verdicts"][STATEMENT]
        assert verdict["verdict"] == "inconclusive" and "unstable" in verdict["reason"]

    def test_identifier_the_server_ignores_is_not_broken_access(self, env) -> None:
        # Everybody gets its own settings whatever the id says, and two new accounts'
        # settings are the same defaults: bob's copy looks like alice's and is not hers.
        gateway, site, _roots = env
        result = _run(gateway, [SETTINGS], owners=_alice_owns(SETTINGS))
        verdict = result["verdicts"][SETTINGS]
        assert verdict["verdict"] == "inconclusive" and result["candidates"] == []
        assert "another identifier" in verdict["reason"] and verdict["exposed_to"] == []
        assert site.count("GET", f"{BASE}/api/users/96/settings") == 1
        control = gateway.store.get("acme", verdict["control_capture_id"])
        assert control.identity == "bob" and control.method == "GET"

    def test_identifier_that_selects_the_object_keeps_the_verdict(self, env) -> None:
        gateway, site, _roots = env
        result = _run(gateway, [INVOICE])
        verdict = result["verdicts"][INVOICE]
        assert verdict["verdict"] == "broken_access"
        # The control asked for another invoice and got something else (404).
        assert gateway.store.get("acme", verdict["control_capture_id"]).status == 404
        assert site.count("GET", f"{BASE}/api/invoices/7556") == 1

    def test_owner_marker_needs_no_control(self, env) -> None:
        gateway, site, _roots = env
        result = _run(gateway, [INVOICE], markers={"alice": [EMAIL["alice"]]})
        assert result["verdicts"][INVOICE]["verdict"] == "broken_access"
        assert site.count("GET", f"{BASE}/api/invoices/7556") == 0

    def test_signed_out_identity_is_not_proof_of_enforcement(self, env) -> None:
        # bob's token has expired: the server answers bob like anybody without
        # credentials. That 401 says nothing about the owner check.
        gateway, site, _roots = env
        del site.sessions[TOKENS["bob"]]
        result = _run(gateway, [ORDER, INVOICE], identities=["alice", "bob"])
        verdict = result["verdicts"][ORDER]
        assert verdict["verdict"] == "inconclusive" and "bob" in verdict["reason"]
        assert result["verdicts"][INVOICE]["verdict"] == "inconclusive"
        assert result["signed_out"] == ["bob"] and result["candidates"] == []

    def test_refused_identity_the_server_recognised_is_enforcement(self, env) -> None:
        gateway, site, _roots = env
        del site.sessions[TOKENS["bob"]]
        # carol is signed in (403, not the 401 of no credentials); bob is not.
        result = _run(gateway, [ORDER], identities=["alice", "carol"])
        assert result["verdicts"][ORDER]["verdict"] == "enforced" and result["signed_out"] == []
        # One URL where the server knew bob is enough for the whole run.
        site.sessions[TOKENS["bob"]] = "bob"
        result = _run(gateway, [ORDER, BOB_ORDER], identities=["alice", "bob"])
        assert result["verdicts"][ORDER]["verdict"] == "enforced"
        assert result["verdicts"][BOB_ORDER]["verdict"] == "enforced"


class TestOwners:
    def test_owner_of_prefix_pattern_names_the_owner(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [INVOICE, BOB_ORDER])
        assert result["verdicts"][INVOICE]["owner"] == "alice"  # .../api/invoices/*
        assert result["verdicts"][BOB_ORDER]["owner"] == "bob"
        assert result["verdicts"][BOB_ORDER]["verdict"] == "enforced"
        assert list(result["matrix"][BOB_ORDER])[0] == "bob"

    def test_explicit_owner_wins_over_owner_of(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [INVOICE], owners={INVOICE: "carol"})
        verdict = result["verdicts"][INVOICE]
        assert verdict["owner"] == "carol" and verdict["exposed_to"] == ["alice", "bob"]

    def test_exact_owner_of_beats_a_prefix_and_a_tie_is_not_guessed(self, env) -> None:
        gateway, site, roots = env
        _write_identities(
            roots,
            [
                _static("alice", [f"{BASE}/api/*"]),
                _static("bob", [BOB_ORDER, f"{BASE}/api/invoices/*"]),
                _static("carol", [f"{BASE}/api/invoices/*"]),
            ],
        )
        result = _run(gateway, [BOB_ORDER, INVOICE])
        assert result["verdicts"][BOB_ORDER]["owner"] == "bob"
        (skipped,) = result["skipped"]
        assert skipped["url"] == INVOICE and "more than one owner" in skipped["reason"]
        assert INVOICE not in result["matrix"] and site.count("GET", INVOICE) == 0

    def test_owner_outside_the_run_skips_the_url(self, env) -> None:
        gateway, site, _roots = env
        result = _run(gateway, [INVOICE], owners={INVOICE: "alice"}, identities=["bob", "carol"])
        (skipped,) = result["skipped"]
        assert "'alice'" in skipped["reason"] and site.seen == []
        assert result["verdicts"] == {} and result["candidates"] == []


class TestLimits:
    def test_max_requests_truncates(self, env) -> None:
        gateway, site, _roots = env
        owners = _alice_owns(ORDER, INVOICE, NOTE)
        result = _run(gateway, [ORDER, INVOICE, NOTE], owners=owners, max_requests=7)
        assert result["truncated"] is True and result["requests"] == 7 == len(site.seen)
        assert result["verdicts"][ORDER]["verdict"] == "enforced"  # finished before the limit
        # The second row stopped after the owner's two requests: nobody was compared.
        assert list(result["matrix"][INVOICE]) == ["alice"]
        assert result["verdicts"][INVOICE]["verdict"] == "inconclusive"
        assert "max_requests" in result["verdicts"][INVOICE]["reason"]
        assert result["candidates"] == []
        (skipped,) = result["skipped"]
        assert skipped["url"] == NOTE and "max_requests" in skipped["reason"]
        assert NOTE not in result["matrix"] and site.count("GET", NOTE) == 0

    def test_exact_budget_is_not_truncated(self, env) -> None:
        gateway, site, _roots = env
        # Five requests for the row and one for the control with another identifier.
        result = _run(gateway, [INVOICE], max_requests=6)
        assert result["truncated"] is False and result["requests"] == 6 == len(site.seen)
        assert result["verdicts"][INVOICE]["verdict"] == "broken_access"
        nothing = _run(gateway, [INVOICE], max_requests=0)
        assert nothing["truncated"] is True and nothing["requests"] == 0
        assert nothing["matrix"] == {} and len(site.seen) == 6

    def test_post_only_url_is_skipped_with_a_reason(self, env) -> None:
        gateway, site, _roots = env
        result = _run(
            gateway,
            [f"POST {SUBMIT}", {"method": "DELETE", "url": ORDER}, SUBMIT],
            owners=_alice_owns(SUBMIT),
        )
        asked, deleted, refused = result["skipped"]
        # Named as POST or DELETE: never sent, by any method.
        assert (asked["url"], asked["method"]) == (SUBMIT, "POST")
        assert "never sends a request that can change state" in asked["reason"]
        assert deleted["method"] == "DELETE" and site.count("DELETE", ORDER) == 0
        # Given as a plain URL: asked once with GET, and the 405 ends it.
        assert refused["url"] == SUBMIT and "405" in refused["reason"]
        assert gateway.store.get("acme", refused["capture_id"]).status == 405
        assert site.seen[0][:2] == ("GET", SUBMIT) and len(site.seen) == 1
        assert result["matrix"] == {} and result["verdicts"] == {} and result["candidates"] == []

    def test_only_get_is_ever_sent(self, env) -> None:
        gateway, site, roots = env
        urls = [ORDER, INVOICE, NOTE, CATALOG, DASHBOARD, PROFILE, EXPORT, MIXED, FLAKY, SUBMIT]
        _run(gateway, urls, owners=_alice_owns(DASHBOARD, PROFILE, EXPORT, MIXED, FLAKY, NOTE))
        assert {method for method, _u, _h, _b in site.seen} == {"GET"}
        # The engagement requires approval for state changes; none was ever asked for.
        assert not (roots.audit / "acme" / "approvals" / "requests.jsonl").exists()

    def test_out_of_scope_url_is_skipped_and_never_sent(self, env) -> None:
        gateway, site, _roots = env
        result = _run(gateway, ["https://other.example/api/orders/1", INVOICE])
        (skipped,) = result["skipped"]
        assert skipped["reason"].startswith("OUT_OF_SCOPE")
        assert all(url.startswith(BASE) for _m, url, _h, _b in site.seen)
        assert result["verdicts"][INVOICE]["verdict"] == "broken_access"

    def test_unknown_identity_is_reported_and_the_rest_still_run(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [INVOICE], identities=["alice", "mallory", "bob"])
        assert result["skipped_identities"] == {"mallory": "not declared for this engagement"}
        assert result["identities"] == ["alice", "bob"]
        assert result["verdicts"][INVOICE]["exposed_to"] == ["bob"]

    def test_result_is_json_and_holds_no_credential(self, env) -> None:
        gateway, _site, _roots = env
        result = _run(gateway, [ORDER, INVOICE, CATALOG], markers={"alice": [EMAIL["alice"]]})
        dumped = json.dumps(result)
        assert all(token not in dumped for token in TOKENS.values())
        for row in result["matrix"].values():
            for cell in row.values():
                assert {"status", "bytes", "sha256", "capture_id", "similarity_to_owner"} <= set(
                    cell
                )
                detail = gateway.store.get("acme", cell["capture_id"]).detail()
                assert all(token not in json.dumps(detail) for token in TOKENS.values())


class TestLoginIdentities:
    def test_login_is_counted_and_a_failed_login_is_tried_once(self, env) -> None:
        gateway, site, roots = env
        _write_identities(roots, [_login("dave", [DAVE_FILE]), _login("erin"), _static("bob")])
        result = _run(gateway, [DAVE_FILE, INVOICE, CATALOG], identities=["dave", "erin", "bob"])
        # dave logged in once; erin's login failed once and was not repeated per URL.
        assert site.count("POST", LOGIN_URL) == 2
        assert list(result["skipped_identities"]) == ["erin"]
        reason = result["skipped_identities"]["erin"]
        assert "401" in reason and PASSWORDS["erin"] not in json.dumps(result)
        assert result["identities"] == ["dave", "bob"]
        assert result["requests"] == len(site.seen)  # both logins are counted
        assert result["verdicts"][DAVE_FILE]["verdict"] == "broken_access"
        assert result["verdicts"][DAVE_FILE]["exposed_to"] == ["bob"]
        assert "erin" not in result["matrix"][DAVE_FILE]
        # The only non-GET requests are the two declared logins.
        assert [(m, u) for m, u, _h, _b in site.seen if m != "GET"] == [("POST", LOGIN_URL)] * 2


class TestCandidateShape:
    CONTRACT_KEYS = {
        "id",
        "engagement",
        "title",
        "class",
        "cwe",
        "severity",
        "endpoint",
        "method",
        "parameter",
        "source",
        "description",
        "remediation",
        "assertions",
        "status",
        "verification",
        "grade",
        "grade_reasons",
        "created_at",
        "updated_at",
    }
    EXPECT_KEYS = {"status", "body_contains", "body_not_contains", "differs_from", "same_as"}

    def test_candidate_has_the_contract_fields(self, env) -> None:
        gateway, _site, _roots = env
        (candidate,) = _run(gateway, [INVOICE])["candidates"]
        assert set(candidate) == self.CONTRACT_KEYS
        assert candidate["engagement"] == "acme" and candidate["severity"] == "high"
        assert candidate["grade"] is None and candidate["grade_reasons"] == []
        assert candidate["verification"] == {"at": 0.0, "replay_capture_ids": [], "reasons": []}
        assert candidate["title"] == "Broken access control on GET /api/invoices/{id}"
        assert candidate["created_at"] == candidate["updated_at"] > 0
        for assertion in candidate["assertions"]:
            assert set(assertion) == {"capture_id", "identity", "expect"}
            assert set(assertion["expect"]) == self.EXPECT_KEYS

    def test_finding_id_is_stable_across_object_ids(self, env) -> None:
        gateway, _site, _roots = env
        (candidate,) = _run(gateway, [INVOICE])["candidates"]
        assert candidate["id"] == finding_id("acme", "access_control", INVOICE)
        assert candidate["id"].startswith("F-") and len(candidate["id"]) == 14
        same = finding_id("acme", "access_control", f"{BASE}/api/invoices/2002?download=1")
        assert candidate["id"] == same
        assert candidate["id"] != finding_id("other", "access_control", INVOICE)
        assert candidate["id"] != finding_id("acme", "access_control", ORDER)
        assert candidate["id"] != finding_id("acme", "access_control", INVOICE, "id")
        uuid_url = "HTTPS://App.Acme.Test/api/files/123e4567-e89b-12d3-a456-426614174000/raw"
        assert normalized_endpoint(uuid_url) == f"{BASE}/api/files/{{id}}/raw"
        assert normalized_endpoint(f"{BASE}/api/v2/users/alice") == f"{BASE}/api/v2/users/alice"


# ── owners inferred from crawls, and the marker they need ───────────


def _with_markers(roots: Roots, **markers: list[str]) -> None:
    """The ``env`` identities again, with ``markers`` declared for some of them."""
    entries = [
        _static("alice", [ORDER, f"{BASE}/api/invoices/*"]),
        _static("bob", [BOB_ORDER]),
        _static("carol"),
    ]
    for entry in entries:
        if entry["name"] in markers:
            entry["markers"] = markers[entry["name"]]
    _write_identities(roots, entries)


class TestInferOwners:
    def test_an_object_only_one_identity_reached_is_given_to_it(self) -> None:
        result = infer_owners(
            {
                "alice": [ORDER, INVOICE, CATALOG, f"{BASE}/api/notes/9#top"],
                "bob": [BOB_ORDER, INVOICE, CATALOG],
            }
        )
        assert result["owners"] == {
            ORDER: "alice",
            f"{BASE}/api/notes/9": "alice",  # the fragment is not part of the URL
            BOB_ORDER: "bob",
        }
        assert result["shared"] == [INVOICE]  # reached by both: nobody's
        assert result["per_identity"] == {"alice": 2, "bob": 1}
        assert result["considered"] == 4  # the catalog is not an object

    def test_only_object_urls_count(self) -> None:
        reached = {
            "alice": [
                f"{BASE}/",
                f"{BASE}/10",  # a bare number is not after a named collection
                f"{BASE}/api/dashboard/alice",  # a name, not an identifier
                f"{BASE}/static/app/123/main.js",  # a static asset
                f"{BASE}/img/7.png",
                "ftp://app.acme.test/files/1",
                "not a url",
                f"{BASE}/api/users/507f1f77bcf86cd799439011",  # 24 hex characters
                f"{BASE}/api/files/123e4567-e89b-12d3-a456-426614174000/raw",
                f"{BASE}/api/view?order_id=55&page=2",  # an id-like query parameter
                f"{BASE}/api/view?accountId=56",
                f"{BASE}/api/view?uuid=123e4567-e89b-12d3-a456-426614174000",
                f"{BASE}/api/search?q=12",  # not an id-like name
                f"{BASE}/api/view?id=abc",  # not an identifier value
            ]
        }
        owners = infer_owners(reached)["owners"]
        assert sorted(owners) == [
            f"{BASE}/api/files/123e4567-e89b-12d3-a456-426614174000/raw",
            f"{BASE}/api/users/507f1f77bcf86cd799439011",
            f"{BASE}/api/view?accountId=56",
            f"{BASE}/api/view?order_id=55&page=2",
            f"{BASE}/api/view?uuid=123e4567-e89b-12d3-a456-426614174000",
        ]
        assert set(owners.values()) == {"alice"}

    def test_opaque_identifiers_name_objects_too(self) -> None:
        reached = {
            "alice": [
                f"{BASE}/api/shipments/01HZX3K9Q4T7M2N8P5R6S0V1WA",  # a ULID
                f"{BASE}/api/documents/doc_8fK2mQx71LpZ",  # a prefixed id
                f"{BASE}/api/v2/orgs/org_7Hq2LmXc9aKd/files/Xw3Tn6Vb0HcR",  # a hashid
                f"{BASE}/api/view?fileId=dGVzdC0xMjM0NTY3OA==",  # base64
                f"{BASE}/docs/getting-started",  # a slug
                f"{BASE}/api/reports/quarterly",  # a word
                f"{BASE}/api/keys/v2",  # too short to be an identifier
            ]
        }
        assert sorted(infer_owners(reached)["owners"]) == [
            f"{BASE}/api/documents/doc_8fK2mQx71LpZ",
            f"{BASE}/api/shipments/01HZX3K9Q4T7M2N8P5R6S0V1WA",
            f"{BASE}/api/v2/orgs/org_7Hq2LmXc9aKd/files/Xw3Tn6Vb0HcR",
            f"{BASE}/api/view?fileId=dGVzdC0xMjM0NTY3OA==",
        ]

    def test_crawler_pages_count_only_when_they_were_read(self) -> None:
        pages: list[Any] = [
            {"url": ORDER, "status": 200, "content_type": "application/json", "capture_id": "c1"},
            {"url": BOB_ORDER, "status": 403, "content_type": "", "capture_id": "c2"},
        ]
        assert infer_owners({"alice": pages})["owners"] == {ORDER: "alice"}

    def test_every_identity_and_template_comes_before_a_second_url(self) -> None:
        alice = [f"{BASE}/api/orders/{n}" for n in range(1, 101)]
        alice += [f"{BASE}/api/invoices/{n}" for n in range(1, 101)]
        alice += [f"{BASE}/api/tickets/{n}" for n in range(1, 3)]
        bob = [f"{BASE}/api/orders/{n}" for n in range(500, 600)]  # same template as alice's
        carol = [f"{BASE}/api/notes/{n}" for n in range(7, 9)]
        result = infer_owners({"alice": alice, "bob": bob, "carol": carol, "dave": []})
        owners = result["owners"]
        assert len(owners) == MAX_INFERRED
        assert set(owners.values()) == {"alice", "bob", "carol"}  # dave reached nothing
        assert result["per_identity"] == {"alice": 202, "bob": 100, "carol": 2, "dave": 0}

        def template(url: str) -> str:
            return url.rsplit("/", 1)[0]

        assert {template(u) for u in owners} == {
            f"{BASE}/api/{kind}" for kind in ("orders", "invoices", "tickets", "notes")
        }
        # The small templates are taken whole; the rest is split between the large ones,
        # and within orders between its two identities.
        counts: dict[str, int] = {}
        for url in owners:
            counts[template(url)] = counts.get(template(url), 0) + 1
        assert counts[f"{BASE}/api/tickets"] == counts[f"{BASE}/api/notes"] == 2
        assert counts[f"{BASE}/api/orders"] == counts[f"{BASE}/api/invoices"] == 28
        orders = [n for u, n in owners.items() if template(u) == f"{BASE}/api/orders"]
        assert orders.count("alice") == orders.count("bob") == 14

    def test_the_cap_reaches_every_identity_first(self) -> None:
        reached = {f"user{i:02d}": [f"{BASE}/api/orders/{i}"] for i in range(70)}
        reached["user00"] = [f"{BASE}/api/orders/{n}" for n in range(1000, 1100)]
        owners = infer_owners(reached)["owners"]
        assert len(owners) == MAX_INFERRED
        assert len(set(owners.values())) == MAX_INFERRED  # one URL each, not 60 of user00's

    def test_identities_with_markers_are_preferred(self) -> None:
        reached = {f"user{i:02d}": [f"{BASE}/api/orders/{i}"] for i in range(70)}
        markers = {"user65": ["User Sixty-Five"], "user69": ["User Sixty-Nine"], "user00": []}
        owners = infer_owners(reached, markers)["owners"]
        assert len(owners) == MAX_INFERRED
        # Without the preference user65 and user69 would be cut by the cap.
        assert {"user65", "user69"} <= set(owners.values())
        assert "user00" in infer_owners(reached)["owners"].values()

    def test_the_result_is_deterministic(self) -> None:
        alice = [f"{BASE}/api/orders/{n}" for n in range(200)]
        bob = [f"{BASE}/api/invoices/{n}" for n in range(200)]
        first = infer_owners({"alice": alice, "bob": bob})
        again = infer_owners({"bob": list(reversed(bob)), "alice": list(reversed(alice))})
        assert first == again
        assert list(first["owners"]) == sorted(first["owners"])

    def test_empty_and_odd_input(self) -> None:
        empty = {
            "owners": {},
            "owned": {},
            "shared": [],
            "per_identity": {},
            "considered": 0,
            "shared_total": 0,
        }
        assert infer_owners({}) == empty
        assert infer_owners({"alice": []}) == {**empty, "per_identity": {"alice": 0}}
        odd: dict[str, Any] = {
            "alice": [None, 7, "", {"no": "url"}, ORDER],
            "": [BOB_ORDER],
            "bob": 5,
        }
        odd_markers: dict[str, Any] = {"alice": "not a list"}
        result = infer_owners(odd, odd_markers)
        assert result["owners"] == {ORDER: "alice"}
        assert result["per_identity"] == {"alice": 1, "bob": 0}
        single: dict[str, Any] = {"alice": ORDER}  # one URL instead of a list
        assert infer_owners(single)["owners"] == {ORDER: "alice"}


class TestInferredOwnersNeedAMarker:
    def test_a_leaked_object_with_the_owners_marker_is_broken_access(self, env) -> None:
        gateway, _site, roots = env
        _with_markers(roots, alice=[EMAIL["alice"]])
        result = _run(gateway, [INVOICE], owners=_alice_owns(INVOICE), require_marker_for=[INVOICE])
        verdict = result["verdicts"][INVOICE]
        assert verdict["verdict"] == "broken_access" and verdict["exposed_to"] == ["bob", "carol"]
        (candidate,) = result["candidates"]
        owner, bob, _carol = candidate["assertions"]
        assert owner["expect"]["body_contains"] == [EMAIL["alice"]]
        assert bob["expect"]["body_contains"] == [EMAIL["alice"]]
        # The declared markers were used without being passed in.
        assert result["matrix"][INVOICE]["bob"]["markers_found"] == [EMAIL["alice"]]

    def test_a_public_page_only_the_owner_crawled_is_not_reported(self, env) -> None:
        gateway, _site, roots = env
        _with_markers(roots, alice=[EMAIL["alice"]])
        result = _run(gateway, [CATALOG], owners=_alice_owns(CATALOG), require_marker_for=[CATALOG])
        verdict = result["verdicts"][CATALOG]
        assert verdict["verdict"] == "inconclusive" and verdict["owner"] == "alice"
        assert "markers" in verdict["reason"] and "inferred" in verdict["reason"]
        assert result["candidates"] == [] and result["public"] == []
        # The control: declared rather than inferred, the same page is "broken_access".
        declared = _run(gateway, [CATALOG], owners=_alice_owns(CATALOG))
        assert declared["verdicts"][CATALOG]["verdict"] == "broken_access"

    def test_an_owner_without_markers_is_inconclusive(self, env) -> None:
        gateway, _site, _roots = env  # env declares no markers
        result = _run(gateway, [INVOICE], owners=_alice_owns(INVOICE), require_marker_for=[INVOICE])
        verdict = result["verdicts"][INVOICE]
        assert verdict["verdict"] == "inconclusive" and result["candidates"] == []
        assert "declares no markers" in verdict["reason"]
        assert "markers field of identities.json" in verdict["reason"]

    def test_the_marker_argument_replaces_the_declared_markers(self, env) -> None:
        gateway, _site, roots = env
        _with_markers(roots, alice=[EMAIL["alice"]])
        result = _run(
            gateway,
            [INVOICE],
            owners=_alice_owns(INVOICE),
            markers={"alice": ["nowhere-in-the-page"]},
            require_marker_for=[INVOICE],
        )
        verdict = result["verdicts"][INVOICE]
        assert verdict["verdict"] == "inconclusive"
        assert "contains none of the owner's markers" in verdict["reason"]

    def test_an_inferred_object_the_server_protects_is_enforced(self, env) -> None:
        gateway, _site, roots = env
        _with_markers(roots, alice=[EMAIL["alice"]])
        urls = [ORDER, SUMMARY]
        result = _run(gateway, urls, owners=_alice_owns(*urls), require_marker_for=urls)
        assert result["verdicts"][ORDER]["verdict"] == "enforced"
        assert result["verdicts"][SUMMARY]["verdict"] == "enforced"
        assert result["candidates"] == []

    def _walked(self, gateway: CaptureGateway, *names: str) -> None:
        """What the user walk leaves in the store: each account asked for its own record."""
        for name in names:
            gateway.send("acme", "GET", ME, identity=name, probe="user_walk")

    def test_the_owners_identifier_marks_an_object_without_its_address(self, env) -> None:
        # The receipt names its owner by id only. alice's id was learnt from her own
        # record (the object that holds her declared marker), so bob's copy is proof.
        gateway, _site, roots = env
        _with_markers(roots, alice=[EMAIL["alice"]], bob=[EMAIL["bob"]])
        self._walked(gateway, "alice", "bob")
        urls = [RECEIPT, PLAN]
        result = _run(gateway, urls, owners=_alice_owns(*urls), require_marker_for=urls)
        verdict = result["verdicts"][RECEIPT]
        assert verdict["verdict"] == "broken_access" and verdict["exposed_to"] == ["bob", "carol"]
        assert result["matrix"][RECEIPT]["bob"]["markers_found"] == [USER_ID["alice"]]
        # Shared reference data only alice reached holds nothing of hers: not reported.
        assert result["verdicts"][PLAN]["verdict"] == "inconclusive"
        assert [c["endpoint"] for c in result["candidates"]] == [RECEIPT]

    def test_without_the_walk_the_object_is_inconclusive(self, env) -> None:
        gateway, _site, roots = env
        _with_markers(roots, alice=[EMAIL["alice"]])
        result = _run(gateway, [RECEIPT], owners=_alice_owns(RECEIPT), require_marker_for=[RECEIPT])
        assert result["verdicts"][RECEIPT]["verdict"] == "inconclusive"

    def test_an_identifier_another_account_was_given_marks_nothing(self, env) -> None:
        # bob's own walk was answered with alice's id (a member list): it is not hers alone.
        gateway, site, roots = env
        _with_markers(roots, alice=[EMAIL["alice"]])
        site.routes[("GET", f"{BASE}/api/members")] = (200, {"ids": [USER_ID["alice"]]})
        self._walked(gateway, "alice", "bob")
        gateway.send("acme", "GET", f"{BASE}/api/members", identity="bob", probe="user_walk")
        result = _run(gateway, [RECEIPT], owners=_alice_owns(RECEIPT), require_marker_for=[RECEIPT])
        assert result["verdicts"][RECEIPT]["verdict"] == "inconclusive"

    def test_a_declared_owner_is_judged_as_before(self, env) -> None:
        gateway, _site, roots = env
        urls = [INVOICE, ORDER, NOTE, CATALOG, EXPORT]
        owners = _alice_owns(NOTE, CATALOG, EXPORT)
        before = _run(gateway, urls, owners=owners)
        _with_markers(roots, bob=["Bob Fixture-Admin"])  # markers of another account
        after = _run(gateway, urls, owners=owners, require_marker_for=[f"{BASE}/elsewhere/1"])
        for verdict in (*before["verdicts"].values(), *after["verdicts"].values()):
            verdict.pop("control_capture_id", None)  # a capture id of its own in each run
        assert after["verdicts"] == before["verdicts"]
        assert [c["endpoint"] for c in after["candidates"]] == [
            c["endpoint"] for c in before["candidates"]
        ]


class TestWorkbench:
    @pytest.fixture
    def bench(self, env):
        gateway, site, roots = env
        wb = Workbench(gateway, None, lambda engagement: engagement)
        yield wb, gateway, site, roots
        wb.close()

    def test_inferred_owners_queue_only_the_sound_mismatch(self, bench) -> None:
        wb, _gateway, _site, roots = bench
        _with_markers(roots, alice=[EMAIL["alice"]])
        urls = [INVOICE, CATALOG, ORDER]
        result = wb.authz_matrix_run(
            "acme",
            json.dumps(urls),
            owners_json=json.dumps(_alice_owns(*urls)),
            inferred_json=json.dumps([INVOICE, CATALOG]),
        )
        verdicts = {url: v["verdict"] for url, v in result["verdicts"].items()}
        assert verdicts == {INVOICE: "broken_access", CATALOG: "inconclusive", ORDER: "enforced"}
        assert result["queue"]["queued"] == 1
        assert [c["endpoint"] for c in result["candidates"]] == [INVOICE]

    def test_finding_behind_volatile_fields_is_re_proven(self, bench) -> None:
        wb, _gateway, _site, _roots = bench
        result = wb.authz_matrix_run(
            "acme", json.dumps([STATEMENT]), owners_json=json.dumps(_alice_owns(STATEMENT))
        )
        (finding_id_,) = result["queue"]["ids"]
        verified = wb.finding_verify("acme", finding_id_)
        assert verified["finding"]["status"] == "exploit_verified"

    def test_inferred_json_must_be_a_list_of_urls(self, bench) -> None:
        wb, _gateway, site, _roots = bench
        bad = wb.authz_matrix_run("acme", json.dumps([INVOICE]), inferred_json='{"a": 1}')
        assert bad["code"] == "BAD_ARGUMENT"
        bad = wb.authz_matrix_run("acme", json.dumps([INVOICE]), inferred_json="[1]")
        assert bad["code"] == "BAD_ARGUMENT"
        assert site.seen == []

    def test_owners_infer_round_trip(self, bench) -> None:
        wb, _gateway, site, roots = bench
        _with_markers(roots, alice=[EMAIL["alice"]])
        crawl = [
            {"identity": "alice", "urls": [INVOICE, CATALOG], "pages": []},
            {
                "identity": "bob",
                "urls": [CATALOG],
                "pages": [{"url": BOB_ORDER, "status": 200, "content_type": "", "capture_id": ""}],
            },
        ]
        inferred = wb.owners_infer("acme", json.dumps(crawl))
        assert inferred["ok"] is True
        assert inferred["owners"] == {INVOICE: "alice", BOB_ORDER: "bob"}
        assert inferred["identities_without_markers"] == ["bob", "carol"]
        assert site.seen == []  # inferring sends nothing
        by_name = wb.owners_infer("acme", json.dumps({"alice": [INVOICE], "bob": [INVOICE]}))
        assert by_name["owners"] == {} and by_name["shared"] == [INVOICE]

        owners = inferred["owners"]
        result = wb.authz_matrix_run(
            "acme",
            json.dumps(list(owners)),
            owners_json=json.dumps(owners),
            inferred_json=json.dumps(list(owners)),
        )
        assert result["verdicts"][INVOICE]["verdict"] == "broken_access"
        # bob declares no markers, so his inferred order cannot be reported either way.
        assert result["verdicts"][BOB_ORDER]["verdict"] == "inconclusive"
        assert "declares no markers" in result["verdicts"][BOB_ORDER]["reason"]

    def test_owners_infer_refuses_bad_input(self, bench) -> None:
        wb, _gateway, _site, _roots = bench
        assert wb.owners_infer("acme", "not json")["code"] == "BAD_ARGUMENT"
        assert wb.owners_infer("acme", '"a string"')["code"] == "BAD_ARGUMENT"
        assert wb.owners_infer("acme", '[{"urls": []}]')["code"] == "BAD_ARGUMENT"
        empty = wb.owners_infer("acme", "")
        assert empty["owners"] == {} and empty["considered"] == 0

    def test_owners_infer_is_a_registered_tool(self) -> None:
        assert {"authz_matrix_run", "owners_infer"} <= set(WORKBENCH_TOOL_NAMES)
        assert {"authz_matrix_run", "owners_infer"} <= set(capture_server.TOOL_NAMES)


# ── objects named in the query string, and routes of privileged accounts ──

ACCOUNT = {name: f"acct_{i}Xb3Vn5Qp1R{i}" for i, name in enumerate(USERS, 1)}
LEDGER = f"{BASE}/api/ledger"  # ?account_id=: any signed-in user reads any account's ledger
LEDGER_SAFE = f"{BASE}/api/ledger-safe"  # the same, and the server checks the owner
FEES = f"{BASE}/api/fees"  # ?account_id=: one fee table, whatever valid account is named
PREFS = f"{BASE}/api/prefs?ref=acct_1Xb3Vn5Qp1R1"  # the reference is ignored: the caller's own
ADMIN_USERS = f"{BASE}/api/admin/users"  # every account, and the role is not checked
ADMIN_AUDIT = f"{BASE}/api/admin/audit"  # the role is checked
ADMIN_STATUS = f"{BASE}/api/admin/status"  # served without credentials too
ADMIN_QUEUE = f"{BASE}/api/admin/queue"  # an empty list for every signed-in caller
ADMIN_ME = f"{BASE}/api/admin/whoami"  # the caller's own record
NEWS = f"{BASE}/api/release-notes"  # for every account; only the admin is shown the link
DIRECTORY = f"{BASE}/api/people"  # every account's address; only the admin is shown the link


def _query_routes(site: Site) -> None:
    """An API that takes the object in the query string, behind a request-id envelope."""

    def enveloped(build, *, checked: bool = False):
        def route(headers, _body, owner: str = "") -> tuple[int, dict]:
            who = site.who(headers)
            if not who:
                return 401, {"error": "login required"}
            if checked and who != owner:
                return 403, {"error": "forbidden"}
            return 200, {"data": build(owner or who), "meta": {"request_id": f"req-{site.calls}"}}

        return route

    def ledger(owner: str) -> dict:
        n = USERS.index(owner) + 1
        return {"iban": f"DE89 3704 0044 0532 0130 0{n}", "balance": 1000 * n, "entries": [n] * 6}

    fees = {"plan": "standard", "per_order": 35, "monthly": 4900, "tiers": [100, 1000, 10000]}
    for name in USERS:
        query = f"?account_id={ACCOUNT[name]}"
        for url, route in (
            (LEDGER, enveloped(ledger)),
            (LEDGER_SAFE, enveloped(ledger, checked=True)),
            (FEES, enveloped(lambda _owner: fees)),
        ):
            site.routes[("GET", url + query)] = lambda h, b, r=route, o=name: r(h, b, o)
    prefs = enveloped(lambda _who: {"theme": "light", "locale": "en", "digest": "weekly"})
    site.routes[("GET", PREFS)] = prefs
    site.routes[("GET", authz_matrix._other_object(PREFS) or PREFS)] = prefs
    site.routes[("GET", ME)] = lambda h, _b: (
        (
            200,
            {
                "id": USER_ID[site.who(h)],
                "email": EMAIL[site.who(h)],
                "account_id": ACCOUNT[site.who(h)],
            },
        )
        if site.who(h)
        else (401, {"error": "login required"})
    )


def _admin_routes(site: Site) -> None:
    def signed_in(build, *, role: str = ""):
        def route(headers, _body):
            who = site.who(headers)
            if not who:
                return 401, {"error": "login required"}
            if role and who != "carol":
                return 403, {"error": "forbidden"}
            return 200, {"data": build(who), "meta": {"request_id": f"req-{site.calls}"}}

        return route

    people = [{"id": USER_ID[name], "email": EMAIL[name], "plan": "team"} for name in USERS]
    site.routes[("GET", ADMIN_USERS)] = signed_in(lambda _who: people)
    site.routes[("GET", ADMIN_AUDIT)] = signed_in(lambda _who: people, role="admin")
    site.routes[("GET", ADMIN_STATUS)] = (200, {"state": "operational", "regions": ["eu", "us"]})
    site.routes[("GET", ADMIN_QUEUE)] = signed_in(lambda _who: [])
    site.routes[("GET", ADMIN_ME)] = signed_in(
        lambda who: {"id": USER_ID[who], "email": EMAIL[who]}
    )
    site.routes[("GET", NEWS)] = signed_in(
        lambda _who: {"version": "4.18", "notes": ["a", "b", "c"]}
    )
    site.routes[("GET", DIRECTORY)] = signed_in(lambda _who: people)


def _with_admin(roots: Roots, admin: str = "carol") -> None:
    """The ``env`` identities with their addresses as markers; ``admin`` has the admin role."""
    entries = [_static("alice"), _static("bob"), _static("carol")]
    for entry in entries:
        entry["markers"] = [EMAIL[entry["name"]]]
        entry["role"] = "admin" if entry["name"] == admin else "user"
    _write_identities(roots, entries)


def _walk_me(gateway: CaptureGateway, *names: str) -> None:
    for name in names:
        gateway.send("acme", "GET", ME, identity=name, probe="user_walk")


class TestQueryObjects:
    def test_a_query_parameter_names_an_object_by_its_value(self) -> None:
        view = f"{BASE}/api/receipts/view"
        reached = {
            "alice": [
                f"{view}?ref=rcp_Aa11Bb22Cc33",  # an opaque identifier under a plain name
                f"{view}?invoice=123e4567-e89b-12d3-a456-426614174000",
                f"{view}?ref=20240117",  # a number under a plain name: a date, a page
                f"{view}?access_token=eyJhbGciOiJIUzI1NiJ9",  # a credential
                f"{view}?sig=a1b2c3d4e5f6a7b8",  # a signed link
                f"{view}?cursor=b2Zmc2V0OjEyMw",  # a paging cursor
                f"{view}?q=pallet40x48",  # a search term
                f"{view}?utm_campaign=spring2024",
            ]
        }
        assert sorted(infer_owners(reached)["owners"]) == [
            f"{view}?invoice=123e4567-e89b-12d3-a456-426614174000",
            f"{view}?ref=rcp_Aa11Bb22Cc33",
        ]

    def test_a_reference_the_server_ignores_is_not_broken_access(self, env) -> None:
        # The control asks with another reference although the parameter is not called "id".
        gateway, site, _roots = env
        _query_routes(site)
        result = _run(gateway, [PREFS], owners=_alice_owns(PREFS))
        verdict = result["verdicts"][PREFS]
        assert verdict["verdict"] == "inconclusive" and "another identifier" in verdict["reason"]
        assert result["candidates"] == []

    def test_query_parameters_are_filled_with_each_accounts_own_identifier(self, env) -> None:
        gateway, site, roots = env
        _query_routes(site)
        _with_markers(roots, alice=[EMAIL["alice"]], bob=[EMAIL["bob"]])
        _walk_me(gateway, "alice", "bob", "carol")
        sent = len(site.seen)
        parameters = [
            {"url": LEDGER, "name": "account_id"},
            {"url": f"{BASE}/api/limits", "name": "accountId"},  # the same field, spelt otherwise
            {"url": f"{BASE}/api/profile", "name": "userId"},  # the record's own id
            {"url": f"{BASE}/api/catalog/item", "name": "itemId"},  # nothing of the account's
            {"url": f"{LEDGER}?page=2", "name": "account_id"},  # not a bare endpoint
        ]
        filled = authz_matrix.query_objects(gateway, "acme", parameters)
        assert filled == {
            name: [
                f"{LEDGER}?account_id={ACCOUNT[name]}",
                f"{BASE}/api/limits?accountId={ACCOUNT[name]}",
                f"{BASE}/api/profile?userId={USER_ID[name]}",
            ]
            for name in ("alice", "bob")  # carol declares no marker: her record is not known
        }
        assert len(site.seen) == sent  # nothing is sent

    def test_an_object_named_by_a_query_parameter_is_compared_and_re_proven(self, env) -> None:
        gateway, site, roots = env
        _query_routes(site)
        _with_markers(roots, alice=[EMAIL["alice"]], bob=[EMAIL["bob"]])
        _walk_me(gateway, "alice", "bob")
        wb = Workbench(gateway, None, lambda engagement: engagement)
        try:
            parameters = [{"url": url, "name": "account_id"} for url in (LEDGER, LEDGER_SAFE, FEES)]
            inferred = wb.owners_infer(
                "acme", json.dumps({"alice": [], "bob": []}), parameters_json=json.dumps(parameters)
            )
            owners = inferred["owners"]
            assert owners == inferred["owned"] and len(owners) == 6
            assert owners[f"{LEDGER}?account_id={ACCOUNT['alice']}"] == "alice"
            result = wb.authz_matrix_run(
                "acme", json.dumps(list(owners)), owners_json=json.dumps(owners)
            )
            verdicts = {
                url.removeprefix(BASE): (v["verdict"], v["exposed_to"])
                for url, v in result["verdicts"].items()
            }
            a, b = ACCOUNT["alice"], ACCOUNT["bob"]
            assert verdicts == {
                f"/api/ledger?account_id={a}": ("broken_access", ["bob", "carol"]),
                f"/api/ledger?account_id={b}": ("broken_access", ["alice", "carol"]),
                # The twin that checks the owner.
                f"/api/ledger-safe?account_id={a}": ("enforced", []),
                f"/api/ledger-safe?account_id={b}": ("enforced", []),
                # The same table for every account: bob's copy of "alice's" is nobody's.
                f"/api/fees?account_id={a}": ("inconclusive", []),
                f"/api/fees?account_id={b}": ("inconclusive", []),
            }
            reason = result["verdicts"][f"{FEES}?account_id={a}"]["reason"]
            assert "bob gets the same content for its own object" in reason
            (finding,) = result["queue"]["ids"]  # one endpoint, one finding
            assert wb.finding_verify("acme", finding)["finding"]["status"] == "exploit_verified"
        finally:
            wb.close()

    def test_an_account_two_identities_share_is_nobodys(self, env) -> None:
        # alice and bob are members of one account: its ledger is theirs both.
        gateway, site, roots = env
        shared = {"account_id": ACCOUNT["alice"]}
        site.routes[("GET", ME)] = lambda h, _b: (200, {"email": EMAIL[site.who(h)], **shared})
        _with_markers(roots, alice=[EMAIL["alice"]], bob=[EMAIL["bob"]])
        _walk_me(gateway, "alice", "bob")
        wb = Workbench(gateway, None, lambda engagement: engagement)
        try:
            inferred = wb.owners_infer(
                "acme",
                json.dumps({"alice": [], "bob": []}),
                parameters_json=json.dumps([{"url": LEDGER, "name": "account_id"}]),
            )
        finally:
            wb.close()
        assert inferred["owners"] == {} and inferred["owned"] == {}


class TestPrivilegedRoles:
    def test_routes_of_a_privileged_identity_are_picked(self) -> None:
        roles = {"alice": "user", "bob": "", "carol": "admin"}
        carol_order = f"{BASE}/api/orders/1003"
        reached = {
            "alice": [CATALOG, ADMIN_AUDIT, ORDER],  # the walk is seeded with the API's routes
            "bob": [CATALOG],
            "carol": [
                CATALOG,
                ADMIN_AUDIT,
                ADMIN_USERS,
                f"{BASE}/api/admin/users/41",
                f"{BASE}/api/admin/users/42",  # one per template
                NEWS,
                carol_order,  # her own object: compared by owner, not here
                f"{BASE}/static/admin/app.js",
            ],
        }
        assert authz_matrix.privileged_functions(reached, roles) == {
            ADMIN_AUDIT: "carol",  # named for admins, although alice was shown it too
            ADMIN_USERS: "carol",
            f"{BASE}/api/admin/users/41": "carol",
            NEWS: "carol",  # no ordinary account was shown it
        }
        # Without both kinds of identity there is nothing to compare.
        assert authz_matrix.privileged_functions(reached, dict.fromkeys(roles, "user")) == {}
        assert authz_matrix.privileged_functions(reached, dict.fromkeys(roles, "admin")) == {}

    def test_an_admin_route_open_to_an_ordinary_account_is_broken_access(self, env) -> None:
        gateway, site, roots = env
        _admin_routes(site)
        _with_admin(roots)
        urls = [ADMIN_USERS, ADMIN_AUDIT, ADMIN_STATUS, ADMIN_QUEUE, ADMIN_ME, NEWS, DIRECTORY]
        result = _run(gateway, [], functions=dict.fromkeys(urls, "carol"))
        verdicts = {url: v["verdict"] for url, v in result["verdicts"].items()}
        assert verdicts == {
            ADMIN_USERS: "broken_access",
            ADMIN_AUDIT: "enforced",  # the role is checked: 403
            ADMIN_STATUS: "public",  # under /admin/, and served to anybody
            ADMIN_QUEUE: "inconclusive",  # the same empty list proves nothing
            ADMIN_ME: "enforced",  # everybody gets its own record
            NEWS: "inconclusive",  # the same for all, and nothing says it is the admin's
            DIRECTORY: "broken_access",  # not named for admins, but it hands out the others
        }
        users = result["verdicts"][ADMIN_USERS]
        assert users["kind"] == "function" and users["owner"] == "carol"
        assert users["exposed_to"] == ["alice", "bob"]
        assert "may be meant for everyone" in result["verdicts"][NEWS]["reason"]
        assert sorted(c["endpoint"] for c in result["candidates"]) == [ADMIN_USERS, DIRECTORY]
        candidate = next(c for c in result["candidates"] if c["endpoint"] == ADMIN_USERS)
        assert candidate["cwe"] == "CWE-285"
        assert candidate["title"].startswith("Privileged function open to an ordinary account")
        assert candidate["title"].endswith("GET /api/admin/users")
        assert [a["identity"] for a in candidate["assertions"]] == ["carol", "alice", "bob"]
        assert {m for m, _u, _h, _b in site.seen} == {"GET"}

    def test_a_route_needs_a_privileged_and_an_ordinary_identity(self, env) -> None:
        gateway, site, roots = env
        _admin_routes(site)
        result = _run(gateway, [], functions={ADMIN_USERS: "carol"})  # carol's role is "user"
        assert result["verdicts"] == {} and "privileged role" in result["skipped"][0]["reason"]
        _with_admin(roots)
        result = _run(gateway, [], functions={ADMIN_USERS: "carol"}, identities=["carol"])
        assert result["verdicts"] == {} and result["candidates"] == [] and site.seen == []

    def test_a_privileged_identity_is_not_asked_for_an_ordinary_accounts_object(self, env) -> None:
        # An admin may read alice's invoice; that it can is not a finding.
        gateway, site, roots = env
        _with_admin(roots)
        result = _run(gateway, [INVOICE], owners=_alice_owns(INVOICE))
        assert result["verdicts"][INVOICE]["exposed_to"] == ["bob"]
        assert sorted(result["matrix"][INVOICE]) == ["alice", "anonymous", "bob"]
        result = _run(
            gateway, [INVOICE], owners=_alice_owns(INVOICE), identities=["alice", "carol"]
        )
        assert result["candidates"] == []
        # The admin's own object is still asked for as everybody else.
        result = _run(gateway, [INVOICE], owners={INVOICE: "carol"})
        assert sorted(result["matrix"][INVOICE]) == ["alice", "anonymous", "bob", "carol"]

    def test_what_an_admin_was_answered_with_takes_no_identifier_from_an_account(self, env) -> None:
        # The admin's walk lists every user. alice's id is still hers among ordinary accounts.
        gateway, site, roots = env
        _with_admin(roots)
        site.routes[("GET", f"{BASE}/api/members")] = (200, {"ids": [USER_ID["alice"]]})
        _walk_me(gateway, "alice", "bob")
        gateway.send("acme", "GET", f"{BASE}/api/members", identity="carol", probe="user_walk")
        result = _run(gateway, [RECEIPT], owners=_alice_owns(RECEIPT), require_marker_for=[RECEIPT])
        verdict = result["verdicts"][RECEIPT]
        assert verdict["verdict"] == "broken_access" and verdict["exposed_to"] == ["bob"]

    def test_privileged_routes_through_the_workbench_are_queued_and_re_proven(self, env) -> None:
        gateway, site, roots = env
        _admin_routes(site)
        _with_admin(roots)
        wb = Workbench(gateway, None, lambda engagement: engagement)
        try:
            reached = {
                "alice": [CATALOG],
                "bob": [CATALOG],
                "carol": [ADMIN_USERS, ADMIN_AUDIT, NEWS],
            }
            inferred = wb.owners_infer("acme", json.dumps(reached))
            assert inferred["privileged"] == dict.fromkeys(
                [ADMIN_AUDIT, ADMIN_USERS, NEWS], "carol"
            )
            result = wb.authz_matrix_run(
                "acme", "[]", functions_json=json.dumps(inferred["privileged"])
            )
            assert [c["endpoint"] for c in result["candidates"]] == [ADMIN_USERS]
            (finding,) = result["queue"]["ids"]
            assert wb.finding_verify("acme", finding)["finding"]["status"] == "exploit_verified"
            bad = wb.authz_matrix_run("acme", "[]", functions_json="[1]")
            assert bad["code"] == "BAD_ARGUMENT"
        finally:
            wb.close()
