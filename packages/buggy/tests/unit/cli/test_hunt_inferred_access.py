"""hunt's access comparison hands query-parameter objects and privileged routes to the matrix."""

from __future__ import annotations

import json

from buggy.cli import hunt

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
