"""Planning the probe runs the queued leads ask for: fixed rules, nothing sent, nothing twice."""

from __future__ import annotations

from buggy.capture.probes import REGISTRY
from buggy.capture.probes.registry import needs_run_approval
from buggy.pipeline import sweep

BASE = "https://billing.test"
INVOICE = f"{BASE}/app/invoices/1042/pdf"
QUOTE = f"{BASE}/app/quotes/377/pdf"
QUOTES = f"{BASE}/app/quotes/{{id}}/pdf"
ORDERS = f"{BASE}/api/orders"


def parameter(url: str, name: str, *, hints=(), example="", location="query", method="GET"):
    attrs = {"name": name, "location": location, "method": method, "url": url}
    return {"type": "parameter", "attrs": {**attrs, "example": example, "hints": list(hints)}}


def lead(lead_id: str, cls: str, endpoint: str, probe: str, *, name: str = "", method="GET"):
    return {
        "id": lead_id,
        "class": cls,
        "endpoint": endpoint,
        "method": method,
        "parameter": name,
        "probe": probe,
    }


#: Recon saw the invoice link with its ``template`` parameter and the quote link bare.
RECORDS = {
    "parameter": [parameter(INVOICE, "template", hints=["file-like"], example="standard.html")],
    "url": [{"type": "url", "value": f"{INVOICE}?template=standard.html"}, {"value": QUOTE}],
}
SIBLING = lead("F-quote", "file_handling", QUOTES, "path_traversal", name="template")


def test_a_sibling_lead_gets_a_run_on_the_parameter_recon_never_saw_there() -> None:
    assert not [s for s in sweep.plan(RECORDS)["steps"] if "/quotes/" in s["params"]["url"]]
    planned = sweep.plan_leads(RECORDS, [SIBLING])
    (step,) = planned["steps"]
    assert (step["probe"], step["leads"]) == ("path_traversal", ["F-quote"])
    assert step["params"] == {
        "url": f"{QUOTE}?template=index.html",  # the object id recon saw, a file name to start from
        "parameter": "template",
        "method": "GET",
        "location": "query",
    }
    assert (planned["covered"], planned["skipped"], planned["left_out"]) == ([], {}, 0)


def test_a_run_the_sweep_made_is_not_planned_again() -> None:
    mine = lead("F-invoice", "file_handling", f"{BASE}/app/invoices/{{id}}/pdf", "path_traversal")
    done = {sweep.step_key(step) for step in sweep.plan(RECORDS)["steps"]}
    planned = sweep.plan_leads(RECORDS, [mine], done=done)
    assert (planned["steps"], planned["covered"]) == ([], ["F-invoice"])
    # Whatever object id the sweep sent it to, and however the template names the id.
    assert ("path_traversal", f"{BASE}/app/invoices/{{id}}/pdf", "template") in done
    templated = {"probe": "sqli", "params": {"url": f"{BASE}/o/{{orderId}}?x=1", "parameter": "x"}}
    assert sweep.step_key(templated) == ("sqli", f"{BASE}/o/{{id}}", "x")


def test_a_lead_reaches_the_run_the_budget_left_out() -> None:
    records = {"parameter": [parameter(f"{BASE}/p{n}", "q") for n in range(4)]}
    sent = sweep.plan(records, budget=3)
    assert sent["left_out"] == 9
    done = {sweep.step_key(step) for step in sent["steps"]}
    planned = sweep.plan_leads(records, [lead("F-3", "injection", f"{BASE}/p3", "sqli")], done=done)
    assert [sweep.step_key(s) for s in planned["steps"]] == [("sqli", f"{BASE}/p3", "q")]
    assert planned["steps"][0]["leads"] == ["F-3"]


def test_a_lead_without_a_planned_probe_gets_the_probes_of_its_class() -> None:
    records = {"parameter": [parameter(f"{BASE}/fetch", "url", hints=["url-like"])]}
    by_rank = lead("F-ssrf", "ssrf", f"{BASE}/fetch", "ssrf_canary")  # as the recon report says it
    scanner = lead("F-scan", "open_redirect", f"{BASE}/fetch", "")  # a scanner hit names no probe
    planned = sweep.plan_leads(records, [by_rank, scanner])
    assert {s["probe"]: s["leads"] for s in planned["steps"]} == {
        "ssrf": ["F-ssrf"],
        "open_redirect": ["F-scan"],
    }


def test_a_lead_on_a_write_is_planned_as_the_write_the_gateway_holds() -> None:
    records = {
        "parameter": [
            parameter(ORDERS, "note", location="body", method="POST"),
            parameter(ORDERS, "quantity", location="body", method="POST"),
        ]
    }
    mine = lead("F-api", "api", ORDERS, "mass_assignment", method="POST")
    (step,) = sweep.plan_leads(records, [mine], identity="alice")["steps"]
    assert step["params"]["method"] == "POST" and step["params"]["identity"] == "alice"
    assert step["params"]["body"] == {"note": "test", "quantity": 1}
    assert needs_run_approval(REGISTRY["mass_assignment"], step["params"])
    # With the writes switched off (--state-probe-budget 0) the lead is left, with the reason.
    off = sweep.plan_leads(records, [mine], writes=False)
    assert (off["steps"], off["skipped"]) == ([], {"F-api": sweep.LEAD_OFF})


def test_two_leads_on_one_input_are_one_run_and_every_lead_gets_its_first_run_first() -> None:
    records = {
        "parameter": [
            parameter(f"{BASE}/a", "q"),
            parameter(f"{BASE}/a", "r"),
            parameter(f"{BASE}/b", "q"),
        ]
    }
    leads = [
        lead("F-a", "injection", f"{BASE}/a", "sqli"),
        lead("F-a-q", "injection", f"{BASE}/a", "sqli", name="q"),
        lead("F-b", "injection", f"{BASE}/b", "sqli"),
    ]
    planned = sweep.plan_leads(records, leads, budget=2)
    assert [(sweep.step_key(s)[1:], s["leads"]) for s in planned["steps"]] == [
        ((f"{BASE}/a", "q"), ["F-a", "F-a-q"]),
        ((f"{BASE}/b", "q"), ["F-b"]),
    ]
    assert planned["left_out"] == 1


class TestNotPlanned:
    """A lead no run can honestly be made for is left out with the reason, never guessed at."""

    def skipped(self, mine: dict, records: dict | None = None) -> str:
        planned = sweep.plan_leads(RECORDS if records is None else records, [mine])
        assert planned["steps"] == []
        return planned["skipped"][mine["id"]]

    def test_a_lead_for_a_person(self) -> None:
        manual = lead("F-1", "auth_session", f"{BASE}/reset", sweep.LEAD_MANUAL)
        assert self.skipped(manual) == sweep.LEAD_NO_CHECK

    def test_a_class_no_planned_probe_tests(self) -> None:
        assert (
            self.skipped(lead("F-1", "auth_session", QUOTES, "jwt_alg_none")) == sweep.LEAD_NO_CHECK
        )

    def test_an_access_control_lead_is_the_account_matrix_s_job(self) -> None:
        # The idor probe compares two accounts on one object: what the matrix already does.
        mine = lead("F-1", "access_control", QUOTES, "idor")
        assert self.skipped(mine) == sweep.LEAD_BY_MATRIX

    def test_an_endpoint_without_a_known_input(self) -> None:
        bare = lead("F-1", "file_handling", QUOTES, "path_traversal")
        assert self.skipped(bare) == sweep.LEAD_NO_INPUT

    def test_a_credential_is_never_given_a_payload(self) -> None:
        for name in ("token", "session_id", "api_key"):
            mine = lead("F-1", "injection", QUOTES, "sqli", name=name)
            assert self.skipped(mine) == sweep.LEAD_NO_INPUT

    def test_a_parameter_nobody_saw_is_not_added_to_a_write(self) -> None:
        post = lead("F-1", "injection", QUOTES, "sqli", name="note", method="POST")
        assert self.skipped(post) == sweep.LEAD_NO_INPUT

    def test_a_parameter_recon_knows_as_a_body_field_is_not_moved_to_the_query(self) -> None:
        records = {"parameter": [parameter(QUOTE, "note", location="body", method="POST")]}
        mine = lead("F-1", "injection", QUOTES, "sqli", name="note")
        (step,) = sweep.plan_leads({**records, "url": RECORDS["url"]}, [mine])["steps"]
        assert (step["params"]["method"], step["params"]["location"]) == ("POST", "json")
        assert needs_run_approval(REGISTRY["sqli"], step["params"])
        # Without the writes the field is still not sent as a query parameter.
        off = sweep.plan_leads({**records, "url": RECORDS["url"]}, [mine], writes=False)
        assert (off["steps"], off["skipped"]) == ([], {"F-1": sweep.LEAD_NO_INPUT})

    def test_an_object_id_nobody_has_a_value_for(self) -> None:
        mine = lead(
            "F-1",
            "file_handling",
            f"{BASE}/app/drafts/{{id}}/pdf",
            "path_traversal",
            name="template",
        )
        assert self.skipped(mine) == sweep.LEAD_NO_IDENTIFIER

    def test_a_probe_that_does_not_take_a_query_parameter(self) -> None:
        mine = lead("F-1", "business_logic", QUOTES, "numeric_boundary", name="template")
        assert self.skipped(mine) == sweep.LEAD_NO_INPUT
