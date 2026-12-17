"""idor_write and idor_read_body: one test account against another's object, on a fake origin."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path

import pytest

from buggy.capture.authz_matrix import plan_access_probes
from buggy.capture.gateway import CaptureGateway, Roots
from buggy.capture.mcp_server import CaptureTools
from buggy.capture.probes import REGISTRY, run_probe
from buggy.capture.workbench import Workbench
from buggy.cli import approvals as approvals_cli

BASE = "https://app.acme.test"
TOKENS = {name: f"session-of-{name}-0123456789abcdef" for name in ("alice", "bob")}
ORDER = {"alice": "ord_A1k9Zq7Lm2Xc", "bob": "ord_B7t3Wn5Rv8Ys"}
URL = {name: f"{BASE}/api/orders/{oid}" for name, oid in ORDER.items()}
SEARCH = f"{BASE}/api/orders/search"
GRAPHQL = f"{BASE}/graphql"
NOTE = {"alice": "leave at dock 4", "bob": "ring twice"}
WRITE = {"url": URL["alice"], "own_url": URL["bob"], "owner": "alice", "field": "note"}
READ = {"url": SEARCH, "body": {"orderId": ORDER["alice"], "expand": "lines"}, "field": "orderId"}
READ = {**READ, "own_value": ORDER["bob"], "owner": "alice", "identity": "bob"}


class Shop:
    """Orders with a note. ``write`` and ``search`` say what a caller who is not the owner gets."""

    def __init__(self, write: str = "open", search: str = "open") -> None:
        self.write, self.search = write, search
        self.notes = dict(NOTE)
        self.seen: list[tuple[str, str, str, bytes]] = []  # who, method, url, body

    def order(self, owner: str) -> dict:
        n = len(owner)
        return {
            "id": ORDER[owner],
            "buyer": f"{owner}@acme.test",
            "total": 1000 * n,
            "note": self.notes[owner],
            "lines": [{"sku": f"sku-{owner}-{i}", "qty": n + i} for i in range(3)],
        }

    def answer(self, who: str, method: str, url: str, body: bytes) -> tuple[int, object]:
        meta = {"request_id": f"req-{len(self.seen)}"}
        owner = next((name for name, u in URL.items() if u == url), "")
        if not who and not (self.write == "anybody" and owner and method != "GET"):
            if not (self.search == "public" and url == SEARCH):
                return 401, {"error": "login required"}
        if owner and method == "GET":
            return (200, {"data": self.order(owner), "meta": meta}) if who == owner else (404, {})
        if owner and method in ("PATCH", "PUT"):
            sent = json.loads(body)
            target = owner
            if who != owner:
                if self.write == "checked":
                    return 404, {"error": "not found"}
                if self.write == "noop":
                    return 200, {"ok": True}
                if self.write == "mine":
                    target = who
            if self.write != "frozen":
                mangled = self.write == "mangle" and who != owner
                self.notes[target] = sent["note"][::-1] if mangled else sent["note"]
            return 200, {"ok": True}
        if url in (SEARCH, GRAPHQL) and method == "POST":
            sent = json.loads(body)
            asked = sent.get("orderId") or (sent.get("variables") or {}).get("id")
            wanted = next((name for name, oid in ORDER.items() if oid == asked), "")
            if not wanted:
                return 404, {"error": "not found"}
            if url == GRAPHQL:
                return 200, {"data": {"order": self.order(wanted)}}
            if wanted != who and self.search != "public":
                if self.search == "checked":
                    return 404, {"error": "not found"}
                if self.search == "empty":
                    return 200, {"hits": [], "total": 0, "meta": meta}
                if self.search == "mine":
                    wanted = who
            if self.search == "echo":  # the caller's own figures, and what was asked for
                figures = {"total": 1000 * len(who), "open": len(who), "late": 0}
                return 200, {"query": {"orderId": asked}, "result": figures, "meta": meta}
            return 200, {"hits": [self.order(wanted)], "total": 1, "meta": meta}
        return 404, {"error": "not found"}

    def open(self, request, timeout=None):  # noqa: ARG002
        headers = {k.lower(): v for k, v in request.header_items()}
        token = headers.get("authorization", "").removeprefix("Bearer ")
        who = next((name for name, t in TOKENS.items() if t == token), "")
        method, url, body = request.get_method(), request.full_url, request.data or b""
        self.seen.append((who, method, url, body))
        status, payload = self.answer(who, method, url, body)
        raw = json.dumps(payload).encode()
        if status >= 300:
            raise urllib.error.HTTPError(url, status, "x", {}, io.BytesIO(raw))
        response = io.BytesIO(raw)
        response.status, response.headers = status, {"Content-Type": "application/json"}
        return response

    def writes(self) -> list[tuple[str, str, str]]:
        return [(who, method, url) for who, method, url, _b in self.seen if method != "GET"]


def _roots(tmp_path: Path, *, approvals: str = "not_required", bob_role: str = "user") -> Roots:
    roots = Roots(
        control=tmp_path / "control",
        audit=tmp_path / "audit",
        data=tmp_path / "data",
        secrets=tmp_path / "secrets",
    )
    (roots.control / "acme").mkdir(parents=True)
    scope = {"machine_enforcement": {"mode": "enforce", "in_scope": ["app.acme.test"]}}
    (roots.control / "acme" / "roe.json").write_text(
        json.dumps({**scope, "approvals": {"state_changing": approvals}})
    )
    identities = [
        {
            "name": name,
            "role": bob_role if name == "bob" else "user",
            "static": {"headers": {"Authorization": f"Bearer {TOKENS[name]}"}},
        }
        for name in TOKENS
    ]
    path = roots.secrets / "acme" / "identities.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"identities": identities}))
    return roots


def _gateway(tmp_path: Path, shop: Shop, **kwargs) -> CaptureGateway:
    return CaptureGateway(_roots(tmp_path, **kwargs), opener=shop, sleep=lambda _s: None)


def _write(tmp_path: Path, shop: Shop, **params) -> dict:
    gateway = _gateway(tmp_path, shop)
    try:
        return run_probe(gateway, "acme", "idor_write", {**WRITE, "identity": "bob", **params})
    finally:
        gateway.store.close()


def _read(tmp_path: Path, shop: Shop, **params) -> dict:
    gateway = _gateway(tmp_path, shop)
    try:
        return run_probe(gateway, "acme", "idor_read_body", {**READ, **params})
    finally:
        gateway.store.close()


class TestWrite:
    def test_a_change_the_owner_reads_back_is_vulnerable_and_is_undone(self, tmp_path) -> None:
        shop = Shop(write="open")
        result = _write(tmp_path, shop)
        assert result["vulnerable"] is True and result["cwe"] == "CWE-639"
        assert result["identity"] == "bob" and result["class"] == "access_control"
        details = result["details"]
        assert details["status_as_actor"] == 200 and details["status_without_credentials"] == 401
        assert details["restored"] is True and shop.notes == NOTE
        # The owner only reads; every write is bob's or carries no credentials.
        assert {who for who, _m, _u in shop.writes()} == {"bob", ""}
        assert {method for _w, method, _u in shop.writes()} == {"PATCH"}
        marks = [json.loads(b)["note"] for _w, m, _u, b in shop.seen if m == "PATCH"]
        assert all(m.startswith("buggy-") or m in NOTE.values() for m in marks)

    def test_a_refused_write_is_not_vulnerable(self, tmp_path) -> None:
        shop = Shop(write="checked")
        result = _write(tmp_path, shop)
        assert result["vulnerable"] is False and "refused (HTTP 404)" in result["summary"]
        assert shop.notes == NOTE

    def test_an_accepted_write_that_changes_nothing_is_not_vulnerable(self, tmp_path) -> None:
        shop = Shop(write="noop")
        result = _write(tmp_path, shop)
        assert result["vulnerable"] is False and result["details"]["status_as_actor"] == 200
        assert "did not change" in result["summary"] and shop.notes == NOTE

    def test_an_endpoint_that_edits_the_callers_own_object_is_not_vulnerable(
        self, tmp_path
    ) -> None:
        shop = Shop(write="mine")
        result = _write(tmp_path, shop)
        assert result["vulnerable"] is False
        assert shop.notes == NOTE  # bob's own note, which the server changed instead, is put back

    def test_a_change_that_is_not_the_value_sent_is_undecided_and_still_undone(
        self, tmp_path
    ) -> None:
        shop = Shop(write="mangle")  # another account's write is stored, but not as sent
        result = _write(tmp_path, shop)
        assert result["vulnerable"] is None and "cannot tell" in result["summary"]
        assert result["details"]["restored"] is False  # put back as bob, so mangled again
        assert shop.notes["bob"] == NOTE["bob"] and shop.notes["alice"] == NOTE["alice"][::-1]

    def test_without_a_working_control_nothing_is_concluded_or_tried(self, tmp_path) -> None:
        shop = Shop(write="frozen")  # not even the owner's own change is stored
        result = _write(tmp_path, shop)
        assert result["vulnerable"] is None and "own object" in result["summary"]
        assert [(who, url) for who, _m, url in shop.writes()] == [("bob", URL["bob"])]

    def test_a_write_without_credentials_is_missing_authentication(self, tmp_path) -> None:
        shop = Shop(write="anybody")
        result = _write(tmp_path, shop)
        assert result["vulnerable"] is True and result["cwe"] == "CWE-306"
        assert result["details"]["restored"] is True and shop.notes == NOTE

    def test_put_sends_the_whole_object_back(self, tmp_path) -> None:
        shop = Shop(write="open")
        result = _write(tmp_path, shop, method="PUT")
        assert result["vulnerable"] is True and shop.notes == NOTE
        sent = next(
            json.loads(b) for w, m, u, b in shop.seen if (w, m, u) == ("bob", "PUT", URL["alice"])
        )
        assert {k: v for k, v in sent.items() if k != "note"} == {
            k: v for k, v in shop.order("alice").items() if k != "note"
        }

    def test_delete_and_bad_input_send_nothing(self, tmp_path) -> None:
        shop = Shop()
        assert _write(tmp_path / "a", shop, method="DELETE")["status"] == "error"
        assert _write(tmp_path / "b", shop, owner="bob")["status"] == "error"
        assert _write(tmp_path / "c", shop, owner="mallory")["code"] == "UNKNOWN_IDENTITY"
        assert shop.seen == []
        missing = _write(tmp_path / "d", shop, field="nickname")
        assert missing["vulnerable"] is None and shop.writes() == []

    def test_a_privileged_actor_decides_nothing(self, tmp_path) -> None:
        shop = Shop(write="open")
        gateway = _gateway(tmp_path, shop, bob_role="admin")
        result = run_probe(gateway, "acme", "idor_write", {**WRITE, "identity": "bob"})
        gateway.store.close()
        assert result["vulnerable"] is None and "privileged" in result["summary"]
        assert shop.seen == []


class TestReadBody:
    def test_another_accounts_object_named_in_the_body_is_vulnerable(self, tmp_path) -> None:
        shop = Shop(search="open")
        result = _read(tmp_path, shop)
        assert result["vulnerable"] is True and result["cwe"] == "CWE-639"
        assert result["details"]["status_without_credentials"] == 401
        # Four POSTs, none of them the owner's; the rest of the body is sent as given.
        assert [(who, method) for who, method, _u, _b in shop.seen] == [
            ("bob", "POST"),
            ("bob", "POST"),
            ("bob", "POST"),
            ("", "POST"),
        ]
        assert all(json.loads(b)["expand"] == "lines" for _w, _m, _u, b in shop.seen)
        assert json.loads(shop.seen[0][3])["orderId"] == ORDER["bob"]

    @pytest.mark.parametrize(
        "search",
        [
            "checked",  # 404 for another account's object
            "empty",  # 200 and no hits
            "mine",  # the id is ignored: the caller's own object
            "echo",  # the caller's own figures; only the echoed id differs
        ],
    )
    def test_a_server_that_does_not_hand_it_over_is_not_vulnerable(self, tmp_path, search) -> None:
        result = _read(tmp_path, Shop(search=search))
        assert result["vulnerable"] is False

    def test_an_object_served_without_credentials_is_undecided(self, tmp_path) -> None:
        result = _read(tmp_path, Shop(search="public"))
        assert result["vulnerable"] is None and "without credentials" in result["summary"]

    def test_graphql_variables(self, tmp_path) -> None:
        query = "query Order($id: ID!) { order(id: $id) { id buyer total note } }"
        body = {"query": query, "variables": {"id": ORDER["alice"]}}
        shop = Shop()
        result = _read(tmp_path, shop, url=GRAPHQL, body=body, field="variables.id")
        assert result["vulnerable"] is True
        assert json.loads(shop.seen[0][3]) == {"query": query, "variables": {"id": ORDER["bob"]}}

    def test_bad_input_sends_nothing(self, tmp_path) -> None:
        shop = Shop()
        assert _read(tmp_path / "a", shop, own_value=ORDER["alice"])["status"] == "error"
        assert _read(tmp_path / "b", shop, field="invoiceId")["status"] == "error"
        assert _read(tmp_path / "c", shop, identity="")["status"] == "error"
        assert shop.seen == []


class TestApproval:
    """Where the engagement requires approval, a run is held, approved once, and re-proven once."""

    @pytest.fixture
    def tools(self, tmp_path):
        shop = Shop()
        roots = _roots(tmp_path, approvals="required")
        gateway = CaptureGateway(roots, opener=shop, sleep=lambda _s: None)
        tools = CaptureTools(gateway)
        tools.workbench = Workbench(gateway, None, lambda engagement: engagement)
        yield tools, shop, roots
        tools.workbench.close()

    @staticmethod
    def _allow(roots: Roots, request_id: str) -> None:
        path = roots.control / "acme" / "approvals" / "decisions.jsonl"
        approvals_cli.record_decision(path, request_id, "allow")

    @pytest.mark.parametrize(
        ("probe", "params"),
        [("idor_write", {**WRITE, "identity": "bob"}), ("idor_read_body", READ)],
    )
    def test_held_then_allowed_then_re_proven_under_the_same_approval(
        self, tools, probe, params
    ) -> None:
        tools, shop, roots = tools
        assert REGISTRY[probe].state_changing and REGISTRY[probe].requires_identity
        held = tools.probe_run("acme", probe, json.dumps(params))
        assert held["code"] == "APPROVAL_REQUIRED" and shop.seen == []  # not even a GET
        assert (
            tools.probe_run("acme", probe, json.dumps(params))["request_id"] == held["request_id"]
        )
        # Another owner, another actor or another field is another run: not covered.
        other = tools.probe_run("acme", probe, json.dumps({**params, "field": "label"}))
        assert other["code"] == "APPROVAL_REQUIRED" and other["request_id"] != held["request_id"]

        self._allow(roots, held["request_id"])
        result = tools.probe_run("acme", probe, json.dumps(params))
        assert result["vulnerable"] is True and result["finding_id"]
        sent = len(shop.seen)
        verified = tools.workbench.finding_verify("acme", result["finding_id"])
        assert verified["finding"]["status"] == "exploit_verified"
        assert len(shop.seen) == 2 * sent and shop.notes == NOTE  # the probe, run once more
        # The approval bought one run and one re-proof; a third run is held again.
        again = tools.probe_run("acme", probe, json.dumps(params))
        assert again["code"] == "APPROVAL_REQUIRED" and len(shop.seen) == 2 * sent


def _field(method: str, path: str, name: str, **attrs) -> dict:
    return {"url": BASE + path, "method": method, "name": name, "location": "body", **attrs}


class TestPlan:
    OWNERS = {
        URL["alice"]: "alice",
        URL["bob"]: "bob",
        f"{BASE}/api/orders/ord_D4f6Gh8Jk1Mn": "dana",
        f"{BASE}/api/invoices/view?invoiceId=inv_Aa11Bb22Cc33": "alice",
        f"{BASE}/api/invoices/view?invoiceId=inv_Dd44Ee55Ff66": "bob",
        f"{BASE}/api/tickets/tkt_Gg77Hh88Ii99": "alice",  # nobody else has a ticket
    }
    PARAMETERS = [
        _field("PUT", "/api/orders/{orderId}", "note"),
        _field("PATCH", "/api/orders/{orderId}", "note"),
        _field("PATCH", "/api/orders/{orderId}", "status"),  # not harmless
        _field("PATCH", "/api/orders/{orderId}", "label", kind="integer"),  # not text
        _field("DELETE", "/api/orders/{orderId}", "note"),  # never planned
        _field("PATCH", "/api/tickets/{id}", "comment"),  # one owner only: no control
        _field("POST", "/api/orders", "note"),  # creates an object: not on an object URL
        _field("POST", "/api/orders/search", "orderId", hints=["id-like"]),
        _field("POST", "/api/orders/search", "expand", example="lines"),
        _field("POST", "/api/invoices/export", "filter.invoice_id", hints=["id-like"]),
        _field("POST", "/api/orders/cancel", "orderId", hints=["id-like"]),  # not a read
        _field("POST", "/api/orders/search", "couponId", hints=["id-like"]),  # no such object
        {
            "url": f"{BASE}/api/orders/search",
            "method": "GET",
            "name": "orderId",
            "location": "query",
        },
    ]

    def test_writes_and_body_reads_are_planned_on_two_accounts_objects(self) -> None:
        plan = plan_access_probes(self.OWNERS, self.PARAMETERS, privileged=["dana"])
        assert plan["left_out"] == 0
        assert [(s["probe"], s["params"]) for s in plan["steps"]] == [
            (
                "idor_write",
                {
                    "url": URL["alice"],
                    "own_url": URL["bob"],
                    "owner": "alice",
                    "identity": "bob",
                    "method": "PATCH",  # the lighter of the two verbs the API offers
                    "field": "note",
                },
            ),
            (
                "idor_read_body",
                {
                    "url": f"{BASE}/api/invoices/export",
                    "method": "POST",
                    "body": {"filter": {"invoice_id": "inv_Aa11Bb22Cc33"}},
                    "field": "filter.invoice_id",
                    "own_value": "inv_Dd44Ee55Ff66",
                    "owner": "alice",
                    "identity": "bob",
                },
            ),
            (
                "idor_read_body",
                {
                    "url": SEARCH,
                    "method": "POST",
                    "body": {"expand": "lines", "orderId": ORDER["alice"]},
                    "field": "orderId",
                    "own_value": ORDER["bob"],
                    "owner": "alice",
                    "identity": "bob",
                },
            ),
        ]
        assert all(step["host"] == "app.acme.test" and step["why"] for step in plan["steps"])

    def test_a_privileged_account_is_never_the_one_that_tries(self) -> None:
        owners = {URL["alice"]: "alice", f"{BASE}/api/orders/ord_D4f6Gh8Jk1Mn": "dana"}
        plan = plan_access_probes(owners, self.PARAMETERS, privileged=["dana"])
        (step,) = [s for s in plan["steps"] if s["probe"] == "idor_write"]
        assert (step["params"]["owner"], step["params"]["identity"]) == ("dana", "alice")
        assert (
            plan_access_probes(owners, self.PARAMETERS, privileged=["dana", "alice"])["steps"] == []
        )

    def test_the_budget_is_kept_and_nothing_is_planned_without_two_owners(self) -> None:
        plan = plan_access_probes(self.OWNERS, self.PARAMETERS, budget=1)
        assert [s["probe"] for s in plan["steps"]] == ["idor_write"] and plan["left_out"] == 2
        assert plan_access_probes(self.OWNERS, self.PARAMETERS, budget=0)["steps"] == []
        assert plan_access_probes({URL["alice"]: "alice"}, self.PARAMETERS)["steps"] == []
        assert plan_access_probes(self.OWNERS, [])["steps"] == []


def test_owners_infer_names_the_identities_a_plan_must_not_send(tmp_path) -> None:
    gateway = _gateway(tmp_path, Shop(), bob_role="admin")
    workbench = Workbench(gateway, None, lambda engagement: engagement)
    try:
        inferred = workbench.owners_infer("acme", json.dumps({"alice": [], "bob": []}))
        assert inferred["privileged_identities"] == ["bob"]
    finally:
        workbench.close()
