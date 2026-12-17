"""hunt's access comparison hands query-parameter objects and privileged routes to the matrix."""

from __future__ import annotations

import json

from buggy.cli import hunt
from buggy.pipeline import sweep

APP = "https://app.acme.test"
ADMIN = f"{APP}/api/admin/users"


def _parameter(method: str, path: str, name: str, location: str, hints: list[str]) -> dict:
    attrs = {"url": APP + path, "method": method, "name": name, "location": location}
    return {"type": "parameter", "attrs": {**attrs, "hints": hints}}


def _empty() -> dict:
    return {"objects": 0, "owned": 0, "broken_access": 0, "enforced": 0, "inconclusive": 0,
            "verified": 0, "submit": 0, "findings": [], "without_markers": []}  # fmt: skip


def _server(calls: list, inferred: dict):
    def capture(tool: str, engagement: str, **a) -> dict:
        assert engagement == "acme"
        calls.append((tool, a))
        if tool == "owners_infer":
            return inferred
        if tool == "authz_matrix_run":
            keys = [*json.loads(a.get("functions_json") or "{}"), *json.loads(a["urls_json"])]
            return {
                "verdicts": {key: {"verdict": "broken_access"} for key in keys},
                "queue": {"ids": ["F-1"]},
            }
        if tool == "finding_verify":
            return {"finding": {"status": "exploit_verified"}}
        if tool == "finding_grade":
            return {"grade": {"decision": "submit"}}
        raise AssertionError(tool)

    return capture


def test_id_like_get_query_parameters_are_handed_to_owners_infer(monkeypatch) -> None:
    calls: list = []
    monkeypatch.setattr(hunt, "_capture", _server(calls, {"owners": {}}))
    parameters = [
        _parameter("GET", "/api/statements", "account_id", "query", ["id-like"]),
        _parameter("GET", "/api/search", "q", "query", []),  # not an identifier
        _parameter("POST", "/api/orders", "orderId", "body", ["id-like"]),  # not a read
        _parameter("GET", "/api/orders/{id}", "id", "path", ["id-like"]),  # the walk fills it
    ]
    out = _empty()
    hunt._inferred_access("acme", {"alice": [], "bob": []}, "[]", out, {}, parameters)
    ((tool, sent),) = calls  # nothing to compare: the matrix is not run
    assert tool == "owners_infer"
    assert json.loads(sent["parameters_json"]) == [
        {"url": f"{APP}/api/statements", "name": "account_id"}
    ]
    assert out["objects"] == 0


def test_privileged_routes_are_asked_for_even_without_objects(monkeypatch) -> None:
    calls: list = []
    inferred = {"owners": {}, "privileged": {ADMIN: "dana"}, "identities_without_markers": []}
    monkeypatch.setattr(hunt, "_capture", _server(calls, inferred))
    out = _empty()
    hunt._inferred_access("acme", {"alice": [], "dana": [ADMIN]}, "[]", out)
    assert "parameters_json" not in calls[0][1]
    matrix = next(a for tool, a in calls if tool == "authz_matrix_run")
    assert json.loads(matrix["functions_json"]) == {ADMIN: "dana"}
    assert json.loads(matrix["urls_json"]) == []
    assert (out["objects"], out["broken_access"], out["verified"], out["submit"]) == (1, 1, 1, 1)


ORDERS = {
    f"{APP}/api/orders/ord_A1k9Zq7Lm2Xc": "alice",
    f"{APP}/api/orders/ord_B7t3Wn5Rv8Ys": "bob",
}
NOTE = {"type": "parameter", "attrs": {"url": f"{APP}/api/orders/{{id}}", "method": "PATCH",
                                       "name": "note", "location": "body"}}  # fmt: skip


def test_writes_on_the_compared_objects_are_planned_only_when_asked_for(monkeypatch) -> None:
    inferred = {"owners": ORDERS, "privileged_identities": []}
    reached = {who: [url] for url, who in ORDERS.items()}
    for access, budget in ([], 3), ([], 0), (None, 3):
        calls: list = []
        monkeypatch.setattr(hunt, "_capture", _server(calls, inferred))
        hunt._inferred_access("acme", reached, "[]", _empty(), {}, [NOTE], access, budget)
        # Planning sends nothing: the same tool calls as without it, and no probe run.
        assert [tool for tool, _a in calls][:2] == ["owners_infer", "authz_matrix_run"]
        assert "probe_run" not in [tool for tool, _a in calls]
        if access is None:
            continue
        ((plan),) = access
        steps = [(s["probe"], s["params"]["owner"], s["params"]["identity"]) for s in plan["steps"]]
        assert steps == ([("idor_write", "alice", "bob")] if budget else [])
        assert plan["left_out"] == (0 if budget else 1)


def test_a_privileged_account_is_not_sent_to_write(monkeypatch) -> None:
    inferred = {"owners": ORDERS, "privileged_identities": ["bob"]}
    monkeypatch.setattr(hunt, "_capture", _server([], inferred))
    access: list = []
    reached = {who: [url] for url, who in ORDERS.items()}
    hunt._inferred_access("acme", reached, "[]", _empty(), {}, [NOTE], access, 3)
    ((plan),) = access
    assert [(s["params"]["owner"], s["params"]["identity"]) for s in plan["steps"]] == [
        ("bob", "alice")
    ]


def _signed_in(calls: list):
    """Two accounts that each reached their own order; every probe run is held."""
    plain = _server(calls, {"owners": ORDERS, "privileged_identities": []})

    def capture(tool: str, engagement: str, **a) -> dict:
        if tool == "identities_list":
            return {"ok": True, "identities": [{"name": "alice"}, {"name": "bob"}]}
        if tool in ("surface_crawl", "user_walk"):
            mine = [url for url, who in ORDERS.items() if who == a["identity"]]
            return {"identity": a["identity"], "urls": mine, "forms": []}
        if tool == "browser_walk":
            return {"error": "no scoped browser is configured"}
        if tool == "probe_run":
            calls.append((tool, a))
            return {"status": "refused", "code": "APPROVAL_REQUIRED", "request_id": "apr-1"}
        return plain(tool, engagement, **a)

    return capture


def test_the_planned_writes_wait_for_approval_like_every_state_changing_run(monkeypatch) -> None:
    records = {"http_service": [{"value": APP}], "parameter": [NOTE]}
    calls: list = []
    monkeypatch.setattr(hunt, "_capture", _signed_in(calls))
    out = hunt.run_signed_in("acme", records)
    ((probe, params),) = [
        (a["probe"], json.loads(a["params_json"])) for t, a in calls if t == "probe_run"
    ]
    assert probe == "idor_write" and (params["owner"], params["identity"]) == ("alice", "bob")
    assert out["state"]["held_for_approval"] == 1 and out["state"]["vulnerable"] == 0

    calls.clear()  # planned, and left to the class-by-class run
    out = hunt.run_signed_in("acme", records, defer=True)
    assert "probe_run" not in [tool for tool, _a in calls]
    (plan,) = [p for kind, p in out["deferred"] if kind == "state" and p["steps"]]
    assert [step["probe"] for step in plan["steps"]] == ["idor_write"]

    calls.clear()  # no state-changing budget: nothing is planned
    out = hunt.run_signed_in("acme", records, state_budget=0, defer=True)
    assert not [p for _kind, p in out["deferred"] if p["steps"]]


def test_the_walks_own_writes_leave_runs_for_another_accounts_object(monkeypatch) -> None:
    records = {"http_service": [{"value": APP}], "parameter": [NOTE]}
    given: list[int] = []

    def greedy(_records, *, budget, **_known):  # a walk with more write inputs than the budget
        given.append(budget)
        step = {"probe": "sqli", "host": "app.acme.test", "params": {"url": APP}}
        return {"steps": [step] * budget, "considered": 99, "left_out": 99 - budget}

    monkeypatch.setattr(sweep, "plan_state_changing", greedy)
    monkeypatch.setattr(hunt, "_capture", _signed_in([]))
    out = hunt.run_signed_in("acme", records, state_budget=6, defer=True)
    assert given == [4, 0]  # two of the six are kept back; alice's walk takes the rest
    plans = [plan for kind, plan in out["deferred"] if kind == "state"]
    assert [step["probe"] for step in plans[-1]["steps"]] == ["idor_write"]
    assert sum(len(plan["steps"]) for plan in plans) <= 6
