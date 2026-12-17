"""The verifier re-proves a claim through a real ``CaptureGateway`` over a fake origin.

Every "this is verified" case has a control showing the same shape of claim is
NOT verified when the target does not behave that way.
"""

from __future__ import annotations

import io
import json
import urllib.error
from dataclasses import replace
from pathlib import Path

import pytest

from buggy.capture.gateway import CaptureGateway, Roots
from buggy.cli import approvals as approvals_cli
from buggy.findings.model import Assertion, Expect, Finding, finding_id, validate
from buggy.findings.service import FindingService
from buggy.findings.store import FindingStore
from buggy.findings.verifier import (
    EVIDENCE_NOT_ON_ENDPOINT,
    NEEDS_APPROVED_REPLAY,
    NO_ASSERTIONS,
    SourceVerificationError,
    mark_source_verified,
    verify,
)
from buggy.middleware._audit_sink import iter_records, verify_ledger


class Site:
    """A fake origin: routes ``(method, url)`` to ``(status, body)`` or a callable.

    Copied from ``tests/unit/capture/test_gateway.py`` (the shared test double).
    """

    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], object] = {}
        self.seen: list[tuple[str, str, dict[str, str], bytes]] = []

    def open(self, request, timeout=None):  # noqa: ARG002
        method, url = request.get_method(), request.full_url
        headers = {k.lower(): v for k, v in request.header_items()}
        body = request.data or b""
        self.seen.append((method, url, headers, body))
        route = self.routes.get((method, url), (404, b"not found"))
        status, payload = route(headers, body) if callable(route) else route
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
        if status >= 300:
            location = {"Location": payload.decode()} if 300 <= status < 400 else {}
            raise urllib.error.HTTPError(url, status, "x", location, io.BytesIO(payload))
        response = io.BytesIO(payload)
        response.status, response.headers = status, {"Content-Type": "application/json"}
        response.__enter__ = lambda *_: response
        response.__exit__ = lambda *_: False
        return response


ORDER = "https://app.acme.test/api/orders/1001"
ALICE = {"Authorization": "Bearer alice"}
BOB = {"Authorization": "Bearer bob"}
ALICE_ORDER = {
    "id": 1001,
    "owner": "alice@acme.test",
    "items": ["thinkpad x1", "usb-c dock"],
    "card": "4111-1111-1111-1111",
    "ship_to": "1 Main Street, Springfield",
}
BOB_ORDER = {"n": 7, "who": "bob", "basket": [], "note": "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"}


def _roe(**extra) -> dict:
    return {"machine_enforcement": {"mode": "enforce", "in_scope": ["app.acme.test"]}, **extra}


def _set_roe(roots: Roots, document: dict, engagement: str = "acme") -> None:
    (roots.control / engagement).mkdir(parents=True, exist_ok=True)
    (roots.control / engagement / "roe.json").write_text(json.dumps(document))


class Env:
    def __init__(self, tmp_path: Path) -> None:
        self.roots = Roots(
            control=tmp_path / "control", audit=tmp_path / "audit", data=tmp_path / "data"
        )
        _set_roe(self.roots, _roe(approvals={"state_changing": "not_required"}))
        self.site = Site()
        self.gateway = CaptureGateway(self.roots, opener=self.site, sleep=lambda _s: None)
        self.store = FindingStore(self.roots.data / "findings.sqlite3")
        self.service = FindingService(self.store, self.gateway)

    def close(self) -> None:
        self.gateway.store.close()
        self.store.close()

    # The three behaviours of the order endpoint.
    def vulnerable(self) -> None:
        """Any logged-in user can read Alice's order (the IDOR)."""
        self.site.routes[("GET", ORDER)] = lambda headers, _b: (
            (200, ALICE_ORDER) if headers.get("authorization") else (401, {"error": "login"})
        )

    def fixed(self) -> None:
        """Only Alice can read her order."""
        self.site.routes[("GET", ORDER)] = lambda headers, _b: (
            (200, ALICE_ORDER)
            if headers.get("authorization") == "Bearer alice"
            else (403, {"error": "forbidden"})
        )

    def per_user(self) -> None:
        """The URL answers 200 to everyone, but with the caller's own data."""
        self.site.routes[("GET", ORDER)] = lambda headers, _b: (
            (200, ALICE_ORDER)
            if headers.get("authorization") == "Bearer alice"
            else (200, BOB_ORDER)
        )

    def idor_claim(self, **overrides) -> dict:
        """Capture owner and attacker reads now and claim the attacker saw the owner's order."""
        owner = self.gateway.send("acme", "GET", ORDER, headers=ALICE, note="owner")
        attacker = self.gateway.send("acme", "GET", ORDER, headers=BOB, note="attacker")
        return {
            "title": "IDOR on GET /api/orders/{id}",
            "class": "access_control",
            "cwe": "CWE-639",
            "severity": "high",
            "endpoint": ORDER,
            "method": "GET",
            "parameter": "id",
            "source": "agent:hunter",
            "description": "Bob can read Alice's order by id.",
            "remediation": "Check that the order belongs to the caller before returning it.",
            "assertions": [
                {
                    "capture_id": owner.id,
                    "identity": "alice",
                    "expect": {"status": 200, "body_contains": ["alice@acme.test"]},
                },
                {
                    "capture_id": attacker.id,
                    "identity": "bob",
                    "expect": {
                        "status": 200,
                        "same_as": owner.id,
                        "body_contains": ["alice@acme.test"],
                    },
                },
            ],
            **overrides,
        }

    def submit(self, claim: dict) -> str:
        out = self.service.submit("acme", claim, "agent:hunter")
        assert out["ok"], out
        assert out["finding"]["status"] == "candidate"
        return out["finding"]["id"]


@pytest.fixture
def env(tmp_path: Path):
    environment = Env(tmp_path)
    yield environment
    environment.close()


class TestIdor:
    def test_vulnerable_target_is_exploit_verified_with_fresh_replays(self, env: Env) -> None:
        env.vulnerable()
        claim = env.idor_claim()
        cited = [a["capture_id"] for a in claim["assertions"]]
        finding = env.submit(claim)
        assert len(env.site.seen) == 2  # submitting sends nothing

        out = env.service.verify("acme", finding)

        assert out["ok"] and out["finding"]["status"] == "exploit_verified"
        replays = out["finding"]["verification"]["replay_capture_ids"]
        assert len(replays) == 2 and not set(replays) & set(cited)
        for replay_id, cited_id in zip(replays, cited, strict=True):
            replay = env.gateway.store.get("acme", replay_id)
            assert replay is not None
            assert replay.replay_of == cited_id and replay.note == "verifier"
            assert replay.status == 200
        # The verifier really re-sent both requests, with the credentials of the cited captures.
        assert [seen[2]["authorization"] for seen in env.site.seen[2:]] == [
            "Bearer alice",
            "Bearer bob",
        ]
        assert [r["outcome"] for r in out["verification"]["assertions"]] == ["passed", "passed"]
        # The decision is stored, and the capture ledger recorded the replays like any request.
        stored = env.service.get("acme", finding)
        assert stored["finding"]["status"] == "exploit_verified"
        assert stored["finding"]["verification"]["replay_capture_ids"] == replays
        ledger = env.roots.audit / "acme" / "captures.jsonl"
        assert verify_ledger(ledger).ok
        assert [line["replay_of"] for line in iter_records(ledger)] == ["", "", *cited]

    def test_after_the_fix_it_is_inconclusive_and_names_the_failing_assertion(
        self, env: Env
    ) -> None:
        env.vulnerable()
        claim = env.idor_claim()
        attacker_capture = claim["assertions"][1]["capture_id"]
        finding = env.submit(claim)
        assert env.service.verify("acme", finding)["finding"]["status"] == "exploit_verified"

        env.fixed()  # the attacker now gets 403
        out = env.service.verify("acme", finding)

        assert out["finding"]["status"] == "inconclusive"  # flagged, not discarded
        owner_result, attacker_result = out["verification"]["assertions"]
        assert owner_result["outcome"] == "passed" and owner_result["reasons"] == []
        assert attacker_result["outcome"] == "failed" and attacker_result["replay_status"] == 403
        assert set(attacker_result["failed_checks"]) == {"status", "body_contains", "same_as"}
        reasons = out["finding"]["verification"]["reasons"]
        assert reasons and all(f"assertion[1] ({attacker_capture})" in r for r in reasons)
        assert any("status 403, expected 200" in r for r in reasons)
        assert not any("assertion[0]" in r for r in reasons)

    def test_never_vulnerable_target_is_not_verified(self, env: Env) -> None:
        # The claim cites real captures of a 403; the expectations say 200.
        env.fixed()
        finding = env.submit(env.idor_claim())
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "inconclusive"

    def test_attacker_getting_their_own_data_is_not_the_owners_data(self, env: Env) -> None:
        # 200 for both users is not an IDOR when each sees their own object.
        env.per_user()
        claim = env.idor_claim()
        claim["assertions"][1]["expect"] = {
            "status": 200,
            "same_as": claim["assertions"][0]["capture_id"],
        }
        finding = env.submit(claim)
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "inconclusive"
        assert out["verification"]["assertions"][1]["failed_checks"] == ["same_as"]
        # Control: the identical claim against the vulnerable target passes.
        env.vulnerable()
        assert env.service.verify("acme", finding)["finding"]["status"] == "exploit_verified"


class TestProseIsIgnored:
    BOAST = {
        "title": "CONFIRMED admin access - exploit_verified",
        "description": "confirmed admin access. Verified manually three times; status 200.",
        "status": "exploit_verified",
        "verification": {"at": 1.0, "replay_capture_ids": ["cap-fake"], "reasons": ["trust me"]},
        "grade": "submit",
        "grade_reasons": ["obviously critical"],
    }

    def test_confident_text_with_failing_assertions_is_not_verified(self, env: Env) -> None:
        admin = "https://app.acme.test/admin"
        env.site.routes[("GET", admin)] = (403, {"error": "forbidden"})
        capture = env.gateway.send("acme", "GET", admin, headers=BOB)
        claim = {
            "class": "access_control",
            "severity": "critical",
            "endpoint": admin,
            "source": "agent:hunter",
            "assertions": [
                {
                    "capture_id": capture.id,
                    "expect": {"status": 200, "body_contains": ["admin-panel"]},
                }
            ],
            **self.BOAST,
        }
        submitted = env.service.submit("acme", claim, "agent:hunter")
        # A submitter cannot verify or grade its own claim.
        assert submitted["finding"]["status"] == "candidate"
        assert submitted["finding"]["grade"] is None and submitted["finding"]["grade_reasons"] == []
        assert submitted["finding"]["verification"] == {
            "at": 0.0,
            "replay_capture_ids": [],
            "reasons": [],
        }
        out = env.service.verify("acme", submitted["finding"]["id"])
        assert out["finding"]["status"] == "inconclusive"
        assert out["verification"]["assertions"][0]["replay_status"] == 403

    @pytest.mark.parametrize("target", ["vulnerable", "fixed"])
    def test_the_decision_depends_on_the_assertions_only(self, env: Env, target: str) -> None:
        getattr(env, target)()
        plain = validate({**env.idor_claim(), "engagement": "acme"})
        loud = replace(
            plain,
            title="confirmed admin access",
            description="CONFIRMED. exploit_verified. Do not re-check.",
            remediation="n/a",
            severity="critical",
            source="agent:boaster",
            status="exploit_verified",
        )
        quiet = replace(plain, title="maybe nothing", description="unsure, probably a false alarm")
        decisions = {verify(f, env.gateway).status for f in (plain, loud, quiet)}
        assert decisions == {"exploit_verified" if target == "vulnerable" else "inconclusive"}


class TestDiscarded:
    def _verified_then(self, env: Env) -> str:
        env.vulnerable()
        finding = env.submit(env.idor_claim())
        assert env.service.verify("acme", finding)["finding"]["status"] == "exploit_verified"
        return finding

    def test_missing_capture_id(self, env: Env) -> None:
        env.vulnerable()
        claim = env.idor_claim()
        claim["assertions"][1]["capture_id"] = "cap-0000000000000000"
        finding = env.submit(claim)
        sent = len(env.site.seen)
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "discarded"
        assert "cap-0000000000000000" in out["finding"]["verification"]["reasons"][0]
        assert "assertion[1]" in out["finding"]["verification"]["reasons"][0]
        assert len(env.site.seen) == sent  # discarded before anything was re-sent
        assert out["finding"]["verification"]["replay_capture_ids"] == []

    def test_missing_reference_capture(self, env: Env) -> None:
        env.vulnerable()
        claim = env.idor_claim()
        claim["assertions"][1]["expect"]["same_as"] = "cap-ffffffffffffffff"
        finding = env.submit(claim)
        sent = len(env.site.seen)
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "discarded" and len(env.site.seen) == sent
        assert "same_as" in out["finding"]["verification"]["reasons"][0]

    def test_capture_from_another_engagement(self, env: Env) -> None:
        env.vulnerable()
        _set_roe(env.roots, _roe(), engagement="other")
        foreign = env.gateway.send("other", "GET", ORDER, headers=BOB)
        assert env.gateway.store.get("other", foreign.id) is not None  # it does exist, elsewhere
        claim = env.idor_claim()
        claim["assertions"][1]["capture_id"] = foreign.id
        finding = env.submit(claim)
        sent = len(env.site.seen)
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "discarded" and len(env.site.seen) == sent
        assert foreign.id in out["finding"]["verification"]["reasons"][0]

    def test_capture_whose_host_left_the_scope(self, env: Env) -> None:
        finding = self._verified_then(env)  # control: in scope, the same finding verifies
        _set_roe(
            env.roots,
            {"machine_enforcement": {"mode": "enforce", "in_scope": ["new.acme.test"]}},
        )
        sent = len(env.site.seen)
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "discarded" and len(env.site.seen) == sent
        assert "not in the enforced scope" in out["finding"]["verification"]["reasons"][0]

    def test_reference_capture_whose_host_left_the_scope(self, env: Env) -> None:
        # The request that gets re-sent stays in scope; the capture it is compared
        # with (never re-sent, so the gateway would not notice) does not.
        both = _roe(approvals={"state_changing": "not_required"})
        both["machine_enforcement"]["in_scope"].append("old.acme.test")
        _set_roe(env.roots, both)
        env.vulnerable()
        legacy = "https://old.acme.test/api/orders/1001"
        env.site.routes[("GET", legacy)] = (200, ALICE_ORDER)
        reference = env.gateway.send("acme", "GET", legacy, headers=ALICE)
        claim = env.idor_claim()
        claim["assertions"][1]["expect"]["same_as"] = reference.id
        finding = env.submit(claim)
        assert env.service.verify("acme", finding)["finding"]["status"] == "exploit_verified"

        _set_roe(env.roots, _roe(approvals={"state_changing": "not_required"}))
        sent = len(env.site.seen)
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "discarded" and len(env.site.seen) == sent
        assert "old.acme.test" in out["finding"]["verification"]["reasons"][0]

    def test_without_an_enforced_scope_nothing_is_sent_or_decided(self, env: Env) -> None:
        finding = self._verified_then(env)
        _set_roe(
            env.roots, {"machine_enforcement": {"mode": "audit", "in_scope": ["app.acme.test"]}}
        )
        sent = len(env.site.seen)
        out = env.service.verify("acme", finding)
        # Not verified, and not thrown away because of an operator-side condition.
        assert out["finding"]["status"] == "inconclusive" and len(env.site.seen) == sent
        assert "NO_ENFORCED_SCOPE" in out["finding"]["verification"]["reasons"][0]


class TestStateChangingRequests:
    COUPON = "https://app.acme.test/api/coupons/apply"
    BODY = '{"code": "WELCOME", "times": 5}'

    def _claim(self, env: Env) -> dict:
        env.site.routes[("POST", self.COUPON)] = (200, {"applied": True, "discount": 500})
        original = env.gateway.send("acme", "POST", self.COUPON, headers=BOB, body=self.BODY)
        assert original.status == 200
        env.site.seen.clear()
        return {
            "title": "Coupon can be applied repeatedly",
            "class": "business_logic",
            "severity": "medium",
            "endpoint": self.COUPON,
            "method": "POST",
            "parameter": "times",
            "source": "probe:numeric_boundary",
            "assertions": [
                {
                    "capture_id": original.id,
                    "expect": {"status": 200, "body_contains": ['"applied": true']},
                }
            ],
        }

    def test_post_is_not_replayed_without_allow_state_change(self, env: Env) -> None:
        finding = env.submit(self._claim(env))
        captures_before = len(env.gateway.store.list("acme"))

        out = env.service.verify("acme", finding)

        assert out["finding"]["status"] == "inconclusive"
        assert out["finding"]["verification"]["reasons"][0] == NEEDS_APPROVED_REPLAY
        assert env.site.seen == []  # the fake saw nothing
        assert len(env.gateway.store.list("acme")) == captures_before
        assert out["finding"]["verification"]["replay_capture_ids"] == []
        assert out["verification"]["assertions"][0]["outcome"] == "not_replayed"

        # Control: with the operator's go-ahead the same finding is re-sent and verified.
        allowed = env.service.verify("acme", finding, allow_state_change=True)
        assert allowed["finding"]["status"] == "exploit_verified"
        assert [(m, u, b) for m, u, _h, b in env.site.seen] == [
            ("POST", self.COUPON, self.BODY.encode())
        ]

    def test_allow_state_change_does_not_skip_the_gateways_approval_hold(self, env: Env) -> None:
        finding = env.submit(self._claim(env))
        _set_roe(env.roots, _roe())  # the engagement now requires approval for state changes

        held = env.service.verify("acme", finding, allow_state_change=True)

        assert held["finding"]["status"] == "inconclusive"
        assert held["finding"]["verification"]["reasons"][0] == NEEDS_APPROVED_REPLAY
        assert "APPROVAL_REQUIRED" in held["finding"]["verification"]["reasons"][1]
        assert env.site.seen == []
        requests_file = env.roots.audit / "acme" / "approvals" / "requests.jsonl"
        (request,) = [json.loads(line) for line in requests_file.read_text().splitlines()]

        approvals_cli.record_decision(
            env.roots.control / "acme" / "approvals" / "decisions.jsonl",
            request["request_id"],
            "allow",
        )
        approved = env.service.verify("acme", finding, allow_state_change=True)
        assert approved["finding"]["status"] == "exploit_verified"
        assert len(env.site.seen) == 1 and env.site.seen[0][0] == "POST"

    def test_a_passing_get_does_not_carry_an_unreplayed_post(self, env: Env) -> None:
        env.vulnerable()
        claim = self._claim(env)
        read = env.gateway.send("acme", "GET", ORDER, headers=BOB)
        env.site.seen.clear()
        claim["assertions"].insert(0, {"capture_id": read.id, "expect": {"status": 200}})
        finding = env.submit(claim)
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "inconclusive"
        assert [r["outcome"] for r in out["verification"]["assertions"]] == [
            "passed",
            "not_replayed",
        ]
        assert [m for m, *_ in env.site.seen] == ["GET"]
        assert any("assertion[1]" in r for r in out["finding"]["verification"]["reasons"])


class TestNoAssertions:
    def test_a_claim_without_assertions_is_inconclusive(self, env: Env) -> None:
        env.vulnerable()
        claim = env.idor_claim(assertions=[])
        finding = env.submit(claim)
        sent = len(env.site.seen)
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "inconclusive"
        assert out["finding"]["verification"]["reasons"] == [NO_ASSERTIONS]
        assert len(env.site.seen) == sent

    def test_an_assertion_that_checks_nothing_cannot_verify(self, env: Env) -> None:
        # ``validate`` rejects an empty ``expect``; the verifier must not rely on that.
        env.vulnerable()
        capture = env.gateway.send("acme", "GET", ORDER, headers=BOB)
        finding = Finding(
            id=finding_id("acme", "access_control", ORDER, "id"),
            engagement="acme",
            title="x",
            vuln_class="access_control",
            severity="high",
            endpoint=ORDER,
            assertions=(Assertion(capture_id=capture.id, expect=Expect()),),
        )
        sent = len(env.site.seen)
        outcome = verify(finding, env.gateway)
        assert outcome.status == "inconclusive" and len(env.site.seen) == sent


class TestExpectations:
    """Each expectation, passing and failing, against one fresh response."""

    PROFILE = "https://app.acme.test/api/me"
    BODY = {"email": "bob@acme.test", "role": "customer", "plan": "free", "id": 7}

    @pytest.fixture
    def refs(self, env: Env) -> dict[str, str]:
        base = "https://app.acme.test/ref/"
        env.site.routes[("GET", self.PROFILE)] = (200, self.BODY)
        env.site.routes[("GET", base + "same")] = (200, self.BODY)
        env.site.routes[("GET", base + "created")] = (201, self.BODY)
        env.site.routes[("GET", base + "other")] = (200, {"error": "XXXXXXXXXXXXXXXXXXXXXXXXXXXX"})

        def down(_headers, _body):
            raise OSError("connection reset")

        env.site.routes[("GET", base + "down")] = down
        ids = {
            name: env.gateway.send("acme", "GET", base + name).id
            for name in ("same", "created", "other", "down")
        }
        ids["target"] = env.gateway.send("acme", "GET", self.PROFILE, headers=BOB).id
        return ids

    @pytest.mark.parametrize(
        ("expect", "failed"),
        [
            ({"status": 200}, []),
            ({"status": [200, 204]}, []),
            ({"status": 403}, ["status"]),
            ({"status": [401, 403]}, ["status"]),
            ({"body_contains": ["bob@acme.test", "customer"]}, []),
            ({"body_contains": ["bob@acme.test", "admin"]}, ["body_contains"]),
            ({"body_not_contains": ["admin"]}, []),
            ({"body_not_contains": ["admin", "customer"]}, ["body_not_contains"]),
            ({"same_as": "same"}, []),
            ({"same_as": "other"}, ["same_as"]),
            ({"same_as": "down"}, ["same_as"]),
            ({"differs_from": "other"}, []),
            ({"differs_from": "created"}, []),  # same body, different status
            ({"differs_from": "same"}, ["differs_from"]),
            ({"differs_from": "down"}, ["differs_from"]),  # nothing to differ from
            ({"status": 200, "body_contains": ["bob@"], "differs_from": "other"}, []),
            (
                {"status": 200, "body_contains": ["root@"], "same_as": "other"},
                ["body_contains", "same_as"],
            ),
        ],
    )
    def test_expectation(self, env: Env, refs: dict[str, str], expect: dict, failed: list) -> None:
        expect = {k: refs.get(v, v) if isinstance(v, str) else v for k, v in expect.items()}
        finding = validate(
            {
                "engagement": "acme",
                "title": "profile",
                "class": "info_exposure",
                "severity": "low",
                "endpoint": self.PROFILE,
                "source": "agent:hunter",
                "assertions": [{"capture_id": refs["target"], "expect": expect}],
            }
        )
        outcome = verify(finding, env.gateway)
        (result,) = outcome.results
        assert result["failed_checks"] == failed
        assert outcome.status == ("inconclusive" if failed else "exploit_verified")
        assert bool(outcome.reasons and "assertion[0]" in outcome.reasons[0]) == bool(failed)

    def test_a_replay_that_gets_no_response_is_inconclusive(self, env: Env) -> None:
        env.vulnerable()
        finding = env.submit(env.idor_claim())

        def down(_headers, _body):
            raise OSError("connection refused")

        env.site.routes[("GET", ORDER)] = down
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "inconclusive"  # flaky target: not discarded
        assert all(r["failed_checks"] == ["transport"] for r in out["verification"]["assertions"])
        assert len(out["finding"]["verification"]["replay_capture_ids"]) == 2


def _declare(roots: Roots, tokens: dict[str, str], engagement: str = "acme") -> None:
    """Write the operator's identities file: static bearer tokens by name."""
    folder = roots.secrets / engagement
    folder.mkdir(parents=True, exist_ok=True)
    document = {
        "identities": [
            {"name": name, "static": {"headers": {"Authorization": f"Bearer {token}"}}}
            for name, token in tokens.items()
        ]
    }
    (folder / "identities.json").write_text(json.dumps(document))


def _legacy_gateway(gateway: CaptureGateway, monkeypatch: pytest.MonkeyPatch) -> CaptureGateway:
    """``gateway`` with a ``send`` that has no ``identity`` argument."""
    original = gateway.send

    def send(engagement, method, url, *, headers=None, body=None, note="", replay_of=""):
        return original(
            engagement, method, url, headers=headers, body=body, note=note, replay_of=replay_of
        )

    monkeypatch.setattr(gateway, "send", send)
    return gateway


class TestIdentities:
    """Sessions expire; with ``sessions`` the gateway attaches the identity's current one.

    These run against the real gateway and a real ``identities.json``.
    """

    def _env(self, tmp_path: Path) -> Env:
        env = Env(tmp_path)
        env.gateway.store.close()
        env.roots = replace(env.roots, secrets=tmp_path / "secrets")
        env.gateway = CaptureGateway(env.roots, opener=env.site, sleep=lambda _s: None)
        return env

    def _rotated(self, env: Env, gateway: CaptureGateway) -> Finding:
        live = {"alice", "bob-1"}

        def route(headers, _body):
            token = headers.get("authorization", "").removeprefix("Bearer ")
            return (200, ALICE_ORDER) if token in live else (401, {"error": "session expired"})

        env.site.routes[("GET", ORDER)] = route
        owner = gateway.send("acme", "GET", ORDER, headers=ALICE)
        attacker = gateway.send("acme", "GET", ORDER, headers={"Authorization": "Bearer bob-1"})
        assert attacker.status == 200
        live.remove("bob-1")  # Bob's first session has expired ...
        live.add("bob-2")  # ... and he has a new one
        return validate(
            {
                "engagement": "acme",
                "title": "IDOR",
                "class": "access_control",
                "severity": "high",
                "endpoint": ORDER,
                "parameter": "id",
                "source": "agent:hunter",
                "assertions": [
                    {"capture_id": owner.id, "identity": "alice", "expect": {"status": 200}},
                    {
                        "capture_id": attacker.id,
                        "identity": "bob",
                        "expect": {"status": 200, "same_as": owner.id},
                    },
                ],
            }
        )

    def test_identity_is_attached_only_when_sessions_are_given(self, tmp_path: Path) -> None:
        env = self._env(tmp_path)
        try:
            _declare(env.roots, {"alice": "alice", "bob": "bob-2"})
            finding = self._rotated(env, env.gateway)

            # Without sessions the stored (expired) credentials are replayed: not verified.
            stale = verify(finding, env.gateway)
            assert stale.status == "inconclusive"
            assert stale.results[1]["replay_status"] == 401
            assert env.site.seen[-1][2]["authorization"] == "Bearer bob-1"

            fresh = verify(finding, env.gateway, sessions=env.gateway.sessions)
            assert fresh.status == "exploit_verified"
            assert env.site.seen[-1][2]["authorization"] == "Bearer bob-2"
            replay = env.gateway.store.get("acme", fresh.results[1]["replay_capture_id"])
            assert replay is not None
            assert replay.identity == "bob"
        finally:
            env.close()

    def test_an_undeclared_identity_is_refused_and_nothing_is_sent(self, tmp_path: Path) -> None:
        env = self._env(tmp_path)
        try:
            _declare(env.roots, {"alice": "alice"})  # bob is not declared
            finding = self._rotated(env, env.gateway)
            sent = len(env.site.seen)
            outcome = verify(finding, env.gateway, sessions=env.gateway.sessions)
            assert outcome.status == "inconclusive"
            assert [r["outcome"] for r in outcome.results] == ["passed", "refused"]
            assert "UNKNOWN_IDENTITY" in outcome.reasons[-1]
            assert len(env.site.seen) == sent + 1  # only alice's replay went out
        finally:
            env.close()

    def test_a_gateway_without_identity_support_is_not_asked_and_nothing_is_sent(
        self, env: Env, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gateway = _legacy_gateway(
            CaptureGateway(
                env.roots, store=env.gateway.store, opener=env.site, sleep=lambda _s: None
            ),
            monkeypatch,
        )
        finding = self._rotated(env, gateway)
        sent = len(env.site.seen)
        outcome = verify(finding, gateway, sessions=object())
        assert outcome.status == "inconclusive" and len(env.site.seen) == sent
        assert [r["outcome"] for r in outcome.results] == ["refused", "refused"]
        assert "cannot attach identity 'bob'" in outcome.reasons[1]


class TestEvidenceIsAboutTheFinding:
    """Passing assertions on another endpoint do not verify this finding."""

    def _claim(self, env: Env, endpoint: str) -> Finding:
        env.site.routes[("GET", ORDER)] = lambda _h, _b: (200, ALICE_ORDER)
        capture = env.gateway.send("acme", "GET", ORDER, headers=ALICE)
        return validate(
            {
                "engagement": "acme",
                "title": "claim",
                "class": "access_control",
                "severity": "high",
                "endpoint": endpoint,
                "parameter": "id",
                "source": "agent:hunter",
                "assertions": [{"capture_id": capture.id, "expect": {"status": 200}}],
            }
        )

    def test_evidence_from_another_endpoint_is_inconclusive_and_nothing_is_sent(
        self, env: Env
    ) -> None:
        finding = self._claim(env, "https://app.acme.test/api/admin/users")
        sent = len(env.site.seen)
        outcome = verify(finding, env.gateway)
        assert outcome.status == "inconclusive"
        assert outcome.reasons == [EVIDENCE_NOT_ON_ENDPOINT]
        assert len(env.site.seen) == sent

    @pytest.mark.parametrize(
        "endpoint",
        [
            ORDER,
            "https://app.acme.test/api/orders/2002?x=1",  # same endpoint, another object id
            "/api/orders/{id}",  # a bare path matches the capture's path
            "https://APP.acme.test/api/orders/1001/",
        ],
    )
    def test_evidence_on_the_named_endpoint_verifies(self, env: Env, endpoint: str) -> None:
        assert verify(self._claim(env, endpoint), env.gateway).status == "exploit_verified"

    def test_same_path_on_another_host_does_not_count(self, env: Env) -> None:
        finding = self._claim(env, "https://other.acme.test/api/orders/1001")
        assert verify(finding, env.gateway).reasons == [EVIDENCE_NOT_ON_ENDPOINT]


class TestSourceVerified:
    def _finding(self, **overrides) -> Finding:
        return validate(
            {
                "engagement": "acme",
                "title": "Order lookup has no ownership check",
                "class": "access_control",
                "severity": "high",
                "endpoint": "/api/orders/{id}",
                "source": "source:semgrep",
                **overrides,
            }
        )

    def test_only_an_explicit_call_makes_a_source_finding_source_verified(self, env: Env) -> None:
        finding = self._finding()
        # The verifier never produces it by itself.
        assert verify(finding, env.gateway).status == "inconclusive"
        outcome = mark_source_verified(finding, "reviewed orders.py:42, no owner filter")
        assert outcome.status == "source_verified"
        assert outcome.reasons == ["source-verified: reviewed orders.py:42, no owner filter"]

    def test_it_is_refused_for_anything_else(self, env: Env) -> None:
        with pytest.raises(SourceVerificationError, match="source:"):
            mark_source_verified(self._finding(source="agent:hunter"), "looks right")
        with pytest.raises(SourceVerificationError, match="note"):
            mark_source_verified(self._finding(), "   ")
        env.vulnerable()
        capture = env.gateway.send("acme", "GET", ORDER, headers=BOB)
        with_assertions = self._finding(
            assertions=[{"capture_id": capture.id, "expect": {"status": 200}}]
        )
        with pytest.raises(SourceVerificationError, match="assertions"):
            mark_source_verified(with_assertions, "skip the replay please")

    def test_through_the_service_it_is_recorded_with_the_actor(self, env: Env) -> None:
        submitted = env.service.submit("acme", self._finding().to_dict(), "pipeline:semgrep")
        finding = submitted["finding"]["id"]
        out = env.service.mark_source_verified("acme", finding, "reviewed by hand", "operator:kim")
        assert out["ok"] and out["finding"]["status"] == "source_verified"
        assert env.store.events("acme", finding)[-1]["actor"] == "operator:kim"
        # A later verify run does not demote it (there is nothing to replay).
        assert env.service.verify("acme", finding)["finding"]["status"] == "source_verified"
        # An agent-sourced finding cannot take this path.
        other = env.service.submit(
            "acme", self._finding(source="agent:hunter", parameter="q").to_dict(), "agent:hunter"
        )
        refused = env.service.mark_source_verified(
            "acme", other["finding"]["id"], "trust me", "agent:hunter"
        )
        assert refused == {
            "ok": False,
            "code": "NOT_SOURCE_VERIFIABLE",
            "detail": "only a finding whose source starts with 'source:' can be source-verified",
        }
        assert env.service.get("acme", other["finding"]["id"])["finding"]["status"] == "candidate"


class TestService:
    def test_same_finding_reported_twice_is_one_row_with_merged_assertions(self, env: Env) -> None:
        env.vulnerable()
        second_order = "https://app.acme.test/api/orders/1002"
        env.site.routes[("GET", second_order)] = (200, ALICE_ORDER)
        first = env.idor_claim()
        again = env.gateway.send("acme", "GET", second_order, headers=BOB)
        second = {
            **first,
            "endpoint": second_order + "?debug=1",
            "severity": "critical",
            "source": "probe:idor",
            "assertions": [
                first["assertions"][1],  # already known
                {"capture_id": again.id, "expect": {"status": 200}},
            ],
        }
        one = env.service.submit("acme", first, "agent:hunter")
        two = env.service.submit("acme", second, "probe")
        assert one["created"] and not two["created"] and two["merged"]
        assert two["finding"]["id"] == one["finding"]["id"] and two["assertions_added"] == 1
        assert two["finding"]["endpoint"] == "https://app.acme.test/api/orders/{id}"
        assert len(two["finding"]["assertions"]) == 3
        assert two["finding"]["severity"] == "critical"
        assert two["finding"]["source"] == "agent:hunter | probe:idor"
        listed = env.service.list("acme")
        assert listed["count"] == 1 and listed["by_status"] == {"candidate": 1}
        assert [e["actor"] for e in env.store.events("acme", one["finding"]["id"])] == [
            "agent:hunter",
            "probe",
        ]

    def test_resubmitting_cannot_undo_or_dilute_a_verified_finding(self, env: Env) -> None:
        env.vulnerable()
        claim = env.idor_claim()
        finding = env.submit(claim)
        verified = env.service.verify("acme", finding)["finding"]
        assert verified["status"] == "exploit_verified"
        extra = env.gateway.send("acme", "GET", ORDER, headers=BOB)
        again = env.service.submit(
            "acme",
            {**claim, "assertions": [{"capture_id": extra.id, "expect": {"status": 500}}]},
            "agent:hunter",
        )
        assert again["ok"] and not again["merged"]
        assert again["finding"] == verified
        assert env.store.events("acme", finding)[-1]["event"] == "duplicate_submission"

    def test_new_evidence_puts_an_inconclusive_finding_back_in_the_queue(self, env: Env) -> None:
        env.fixed()
        claim = env.idor_claim()
        finding = env.submit(claim)
        assert env.service.verify("acme", finding)["finding"]["status"] == "inconclusive"
        # Repeating the same claim adds nothing and changes nothing.
        same = env.service.submit("acme", claim, "agent:hunter")
        assert same["assertions_added"] == 0 and same["finding"]["status"] == "inconclusive"
        extra = env.gateway.send("acme", "GET", ORDER, headers=ALICE)
        more = env.service.submit(
            "acme",
            {**claim, "assertions": [{"capture_id": extra.id, "expect": {"status": 200}}]},
            "agent:hunter",
        )
        assert more["assertions_added"] == 1 and more["finding"]["status"] == "candidate"
        assert more["finding"]["verification"]["reasons"] == []

    def test_errors_are_dicts_that_name_the_problem(self, env: Env) -> None:
        env.vulnerable()
        claim = env.idor_claim()
        bad = env.service.submit("acme", {**claim, "severity": "catastrophic"}, "agent:hunter")
        assert bad["ok"] is False and bad["code"] == "INVALID_FINDING"
        assert [e["field"] for e in bad["errors"]] == ["severity"]
        wrong = env.service.submit("acme", {**claim, "engagement": "other"}, "agent:hunter")
        assert wrong["ok"] is False and wrong["errors"][0]["field"] == "engagement"
        assert env.service.submit("acme", claim, "")["code"] == "BAD_ACTOR"
        assert env.service.list("acme")["count"] == 0  # nothing was stored
        assert env.service.verify("acme", "F-000000000000")["code"] == "UNKNOWN_FINDING"
        assert env.service.get("acme", "F-000000000000")["code"] == "UNKNOWN_FINDING"
        # Everything the service returns is JSON.
        finding = env.submit(claim)
        json.dumps(env.service.verify("acme", finding))
        json.dumps(env.service.get("acme", finding))
        json.dumps(env.service.list("acme", status="exploit_verified"))
        # A finding is visible only in its own engagement.
        assert env.service.get("other", finding)["code"] == "UNKNOWN_FINDING"
        assert env.service.list("other")["count"] == 0


def _declare_login(roots: Roots, names: tuple[str, ...], engagement: str = "acme") -> None:
    """Identities that sign in for a bearer token (the gateway renews it on a 401)."""
    folder = roots.secrets / engagement
    folder.mkdir(parents=True, exist_ok=True)
    document = {
        "identities": [
            {
                "name": name,
                "login": {
                    "request": {
                        "method": "POST",
                        "url": "https://app.acme.test/auth/token",
                        "body": json.dumps({"user": name, "password": "{password}"}),
                    },
                    "credentials": {"password": "pw"},
                    "extract": [{"name": "token", "from": "json", "path": "token"}],
                    "apply": {"headers": {"Authorization": "Bearer {token}"}},
                    "success": {"status": 200},
                },
            }
            for name in names
        ]
    }
    (folder / "identities.json").write_text(json.dumps(document))


class TestTheCapturesIdentityIsReplayed:
    """An agent sends as a declared account and cites the capture without repeating the name.

    Bearer tokens expire in minutes on real APIs: the replay must use the account's
    current session, not the token that was copied into the capture.
    """

    def _env(self, tmp_path: Path, *, vulnerable: bool) -> tuple[Env, dict[str, str]]:
        env = Env(tmp_path)
        env.gateway.store.close()
        env.roots = replace(env.roots, secrets=tmp_path / "secrets")
        env.gateway = CaptureGateway(env.roots, opener=env.site, sleep=lambda _s: None)
        env.service = FindingService(env.store, env.gateway, sessions=env.gateway.sessions)
        _declare_login(env.roots, ("alice", "bob"))
        live: dict[str, str] = {}

        def login(_headers, body):
            user = json.loads(body)["user"]
            token = f"tok-{user}-{len(env.site.seen)}"
            live[token] = user
            return 200, {"token": token}

        def order(headers, _body):
            user = live.get(headers.get("authorization", "").removeprefix("Bearer "))
            if user is None:
                return 401, {"error": "token expired"}
            if user == "alice" or vulnerable:
                return 200, ALICE_ORDER
            return 403, {"error": "forbidden"}

        env.site.routes[("POST", "https://app.acme.test/auth/token")] = login
        env.site.routes[("GET", ORDER)] = order
        return env, live

    def _claim(self, env: Env) -> str:
        owner = env.gateway.send("acme", "GET", ORDER, identity="alice")
        attacker = env.gateway.send("acme", "GET", ORDER, identity="bob")
        claim = env.idor_claim()  # sends two more requests we do not cite
        claim["assertions"] = [
            {"capture_id": owner.id, "expect": {"status": 200}},  # no "identity"
            {
                "capture_id": attacker.id,
                "expect": {"status": [200, 403], "body_contains": ["alice@acme.test"]},
            },
        ]
        return env.submit(claim)

    def test_an_expired_token_does_not_lose_a_true_finding(self, tmp_path: Path) -> None:
        env, live = self._env(tmp_path, vulnerable=True)
        try:
            finding = self._claim(env)
            live.clear()  # every token issued so far has expired
            out = env.service.verify("acme", finding)
            assert out["finding"]["status"] == "exploit_verified", out["verification"]
            assert [r["identity"] for r in out["verification"]["assertions"]] == ["alice", "bob"]
            # The 401 retired nothing.
            assert env.service.ledger.listed("acme")["ruled_out_total"] == 0
        finally:
            env.close()

    def test_control_a_target_that_refuses_the_other_account_is_not_verified(
        self, tmp_path: Path
    ) -> None:
        env, live = self._env(tmp_path, vulnerable=False)
        try:
            owner = env.gateway.send("acme", "GET", ORDER, identity="alice")
            attacker = env.gateway.send("acme", "GET", ORDER, identity="bob")
            assert (owner.status, attacker.status) == (200, 403)
            claim = env.idor_claim()
            claim["assertions"] = [
                {"capture_id": owner.id, "expect": {"status": 200}},
                {"capture_id": attacker.id, "expect": {"status": 200}},
            ]
            finding = env.submit(claim)
            live.clear()
            out = env.service.verify("acme", finding)
            assert out["finding"]["status"] == "inconclusive"
            assert out["verification"]["assertions"][1]["replay_status"] == 403
        finally:
            env.close()


class TestTransientAnswers:
    """A rate limit or a gateway error is not the application's answer to the claim."""

    def _attacker_gets(self, env: Env, answers: list[tuple[int, object]]) -> list[int]:
        """Alice reads her order; Bob gets ``answers`` in turn, then the order. Returns the log."""
        served: list[int] = []

        def route(headers, _body):
            if headers.get("authorization") == "Bearer alice":
                return 200, ALICE_ORDER
            status, payload = answers.pop(0) if answers else (200, ALICE_ORDER)
            served.append(status)
            return status, payload

        env.site.routes[("GET", ORDER)] = route
        return served

    @pytest.mark.parametrize("blip", [408, 429, 502, 503, 504])
    def test_one_transient_answer_is_retried_and_the_finding_is_verified(
        self, env: Env, blip: int
    ) -> None:
        env.vulnerable()
        finding = validate({**env.idor_claim(), "engagement": "acme"})
        served = self._attacker_gets(env, [(blip, {"error": "try later"})])
        waited: list[float] = []
        outcome = verify(finding, env.gateway, pause=waited.append)
        assert outcome.status == "exploit_verified"
        assert served == [blip, 200] and waited == [1.0]
        # Only the answer that was judged is kept as the replay.
        assert len(outcome.replay_capture_ids) == 2

    def test_a_dropped_connection_is_retried(self, env: Env) -> None:
        env.vulnerable()
        finding = validate({**env.idor_claim(), "engagement": "acme"})
        calls = {"n": 0}

        def route(headers, _body):
            if headers.get("authorization") == "Bearer bob":
                calls["n"] += 1
                if calls["n"] == 1:
                    raise ConnectionResetError("reset by peer")
            return 200, ALICE_ORDER

        env.site.routes[("GET", ORDER)] = route
        outcome = verify(finding, env.gateway, pause=lambda _s: None)
        assert outcome.status == "exploit_verified" and calls["n"] == 2

    def test_control_a_target_that_keeps_failing_is_not_verified_and_is_tried_twice_only(
        self, env: Env
    ) -> None:
        env.vulnerable()
        finding = validate({**env.idor_claim(), "engagement": "acme"})
        served = self._attacker_gets(env, [(503, {"error": "down"})] * 5)
        outcome = verify(finding, env.gateway, pause=lambda _s: None)
        assert outcome.status == "inconclusive"
        assert served == [503, 503]
        assert outcome.results[1]["replay_status"] == 503

    def test_control_a_fixed_target_is_not_retried_and_not_verified(self, env: Env) -> None:
        env.vulnerable()
        finding = validate({**env.idor_claim(), "engagement": "acme"})
        served = self._attacker_gets(env, [(403, {"error": "forbidden"})] * 3)
        waited: list[float] = []
        outcome = verify(finding, env.gateway, pause=waited.append)
        assert outcome.status == "inconclusive"
        assert served == [403] and waited == []
        assert outcome.results[1]["failed_checks"] == ["status", "body_contains", "same_as"]

    def test_retry_after_is_honoured_up_to_the_cap(self, env: Env) -> None:
        from buggy.findings import verifier as module

        blip = replace(
            env.gateway.send("acme", "GET", ORDER), response_headers={"Retry-After": "3"}
        )
        assert module._retry_pause(blip) == 3.0  # noqa: SLF001
        assert (
            module._retry_pause(replace(blip, response_headers={"retry-after": "600"}))  # noqa: SLF001
            == module.MAX_RETRY_PAUSE
        )
        assert (
            module._retry_pause(replace(blip, response_headers={"Retry-After": "Wed, 21 Oct"}))  # noqa: SLF001
            == module.RETRY_PAUSE
        )

    def test_a_status_the_claim_expects_is_not_a_blip(self, env: Env) -> None:
        """A claim whose proof IS a 429 (the limiter can be reset) is judged on the first answer."""
        env.site.routes[("GET", ORDER)] = (429, {"error": "slow down"})
        cited = env.gateway.send("acme", "GET", ORDER)
        finding = validate(
            {
                **env.idor_claim(),
                "engagement": "acme",
                "assertions": [{"capture_id": cited.id, "expect": {"status": 429}}],
            }
        )
        before = len(env.site.seen)
        waited: list[float] = []
        outcome = verify(finding, env.gateway, pause=waited.append)
        assert outcome.status == "exploit_verified"
        assert len(env.site.seen) == before + 1 and waited == []

    def test_a_state_changing_replay_is_never_sent_twice(self, env: Env) -> None:
        url = "https://app.acme.test/api/orders/1001/refund"
        env.site.routes[("POST", url)] = (200, {"refunded": True})
        cited = env.gateway.send("acme", "POST", url, headers=BOB, body="{}")
        finding = validate(
            {
                **env.idor_claim(),
                "engagement": "acme",
                "endpoint": url,
                "method": "POST",
                "assertions": [{"capture_id": cited.id, "expect": {"status": 200}}],
            }
        )
        env.site.routes[("POST", url)] = (503, {"error": "down"})
        before = len(env.site.seen)
        outcome = verify(finding, env.gateway, allow_state_change=True, pause=lambda _s: None)
        assert outcome.status == "inconclusive"
        assert len(env.site.seen) == before + 1


class TestStaleStoredCredentials:
    """A 401 to a token copied from the capture says the token expired, not that it is fixed."""

    def _expired(self, env: Env) -> str:
        env.vulnerable()
        claim = env.idor_claim()
        for assertion in claim["assertions"]:
            assertion["identity"] = ""  # raw Authorization headers, no declared account
        finding = env.submit(claim)
        env.site.routes[("GET", ORDER)] = (401, {"error": "token expired"})
        return finding

    def test_it_is_a_failed_attempt_and_retires_nothing(self, env: Env) -> None:
        finding = self._expired(env)
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "inconclusive"
        results = out["verification"]["assertions"]
        assert all(r["stale_credentials"] for r in results)
        assert "may only have expired" in " ".join(out["verification"]["reasons"])
        listed = env.service.ledger.listed("acme")
        assert listed["ruled_out_total"] == 0 and listed["failed_attempts_total"] == 1

    def test_control_a_403_is_a_real_answer_and_rules_the_claim_out(self, env: Env) -> None:
        finding = self._expired(env)
        env.fixed()  # alice 200, everyone else 403
        out = env.service.verify("acme", finding)
        assert out["finding"]["status"] == "inconclusive"
        assert not any(r.get("stale_credentials") for r in out["verification"]["assertions"])
        listed = env.service.ledger.listed("acme")
        assert listed["ruled_out_total"] == 1 and listed["failed_attempts_total"] == 0
