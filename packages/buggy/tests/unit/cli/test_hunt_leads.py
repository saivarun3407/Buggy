"""hunt turns the queued leads into probe runs itself: no agent stage is needed for that."""

from __future__ import annotations

import argparse
import json

import pytest

from buggy.cli import hunt

BASE = "https://billing.test"
INVOICE = f"{BASE}/app/invoices/1042/pdf"
QUOTE = f"{BASE}/app/quotes/377/pdf"
QUOTES = f"{BASE}/app/quotes/{{id}}/pdf"
ORDERS = f"{BASE}/api/orders"


def parameter(url: str, name: str, *, hints=(), example="", location="query", method="GET"):
    attrs = {"name": name, "location": location, "method": method, "url": url}
    return {"type": "parameter", "attrs": {**attrs, "example": example, "hints": list(hints)}}


def queued(lead_id: str, cls: str, endpoint: str, probe: str, **more) -> dict:
    """A lead as the queue holds it (``findings.candidates.from_ranked``)."""
    why = more.pop("why", "names a file or path")
    return {
        "id": lead_id,
        "class": cls,
        "endpoint": endpoint,
        "method": "GET",
        "parameter": "",
        "source": "pipeline:surface",
        "assertions": [],
        "status": "candidate",
        "description": f"Recon lead, not an observed weakness: {why}. Suggested check: {probe}.",
        **more,
    }


#: Recon saw the invoice link with its ``template`` parameter and the quote link bare.
RECORDS = {
    "parameter": [parameter(INVOICE, "template", hints=["file-like"], example="standard.html")],
    "url": [{"type": "url", "value": f"{INVOICE}?template=standard.html"}, {"value": QUOTE}],
}
SIBLING = queued(
    "F-quote",
    "file_handling",
    QUOTES,
    "path_traversal",
    parameter="template",
    why=f"same route pattern ({BASE}/app/invoices/{{id}}/pdf) as proven finding F-invoice (x)",
)
ARGS = argparse.Namespace(
    no_probes=False, probe_budget=None, state_probe_budget=None, non_interactive=False
)


class Queue:
    """The capture server: its lead queue, and probes that answer by endpoint."""

    def __init__(self, leads: list[dict], *, vulnerable=("/invoices/", "/quotes/")) -> None:
        self.leads = leads
        self.vulnerable = vulnerable
        self.runs: list[tuple[str, dict]] = []
        self.added: list[list[dict]] = []
        self.status = 200  # of a baseline request
        self.held = False  # whether the gateway holds state-changing runs

    def __call__(self, tool: str, engagement: str, **arguments) -> dict:
        assert engagement == "acme"
        if tool == "findings_list":
            assert arguments == {"status": "candidate"}
            return {"ok": True, "findings": self.leads}
        if tool == "http_send":
            return {"status": self.status}
        if tool == "probe_run":
            params = json.loads(arguments["params_json"])
            self.runs.append((arguments["probe"], params))
            if self.held and params.get("method", "GET") != "GET":
                return {"status": "refused", "code": "APPROVAL_REQUIRED", "request_id": "apr-1"}
            hit = arguments["probe"] in ("path_traversal", "mass_assignment") and any(
                part in params["url"] for part in self.vulnerable
            )
            result = {"status": "completed", "probe": arguments["probe"], "vulnerable": hit}
            if hit:
                where = "quote" if "/quotes/" in params["url"] else "invoice"
                result["finding_id"] = f"F-{where}"
                # The queue's own rule: a positive run on a lead's parameter becomes the lead.
                self.leads = [lead for lead in self.leads if lead["id"] != result["finding_id"]]
            return result
        if tool == "finding_verify":
            return {
                "ok": True,
                "finding": {"id": arguments["finding_id"], "status": "exploit_verified"},
            }
        if tool == "finding_grade":
            return {"ok": True, "grade": {"decision": "submit"}}
        if tool == "finding_get":
            found = {
                "id": arguments["finding_id"],
                "status": "exploit_verified",
                "parameter": "template",
            }
            return {"ok": True, "finding": {**found, "class": "file_handling", "endpoint": INVOICE}}
        if tool == "candidates_add":
            self.added.append(json.loads(arguments["items_json"])["ranked"])
            return {"ok": True, "created": len(self.added[-1])}
        raise AssertionError(tool)

    def lead_runs(self) -> list[tuple[str, str]]:
        return [
            (probe, params["url"]) for probe, params in self.runs if "/quotes/" in params["url"]
        ]


def stage(monkeypatch, queue: Queue, records: dict | None = None, **overrides) -> dict:
    monkeypatch.setattr(hunt, "_capture", queue)
    leads: dict = {}
    args = argparse.Namespace(**{**vars(ARGS), **overrides})
    probes, state = hunt._class_stage(args, "acme", records or RECORDS, None, leads)  # noqa: SLF001
    return {"probes": probes, "state": state, "leads": leads}


def test_a_lead_the_sweep_has_no_rule_for_is_run_reproven_and_reported(monkeypatch, capsys) -> None:
    queue = Queue([SIBLING])
    out = stage(monkeypatch, queue)
    # The sweep's own rules never reach the quote route: recon saw no parameter on it.
    assert queue.lead_runs() == [("path_traversal", f"{QUOTE}?template=index.html")]
    assert out["leads"]["rows"] == [
        {
            "id": "F-quote",
            "class": "file_handling",
            "endpoint": QUOTES,
            "parameter": "template",
            "probe": "path_traversal",
            "outcome": "proven",
            "finding": "F-quote",
        }
    ]
    assert (out["leads"]["open"], out["leads"]["tested"], out["leads"]["proven"]) == (1, 1, 1)
    # Counted with the read-only runs, per class, and listed like any proven finding.
    found = {entry["id"]: entry for entry in out["probes"]["findings"]}
    assert (
        found["F-quote"]["status"] == "exploit_verified" and found["F-quote"]["grade"] == "submit"
    )
    assert out["probes"]["by_class"]["file_handling"]["proven"] == 2
    err = capsys.readouterr().err
    assert "queued leads     1 open: 1 tested now in 1 runs (1 proven)" in err
    assert f"F-quote  path_traversal  exploit_verified/submit  {QUOTE}?template=index.html" in err
    # What the lead proved seeds its own siblings, with the parameter to ask them about.
    assert all(row["parameter"] == "template" for rows in queue.added for row in rows)
    assert len(queue.added) == 2


def test_a_lead_on_a_clean_endpoint_is_run_once_and_proves_nothing(monkeypatch) -> None:
    queue = Queue([SIBLING], vulnerable=("/invoices/",))
    out = stage(monkeypatch, queue)
    assert queue.lead_runs() == [("path_traversal", f"{QUOTE}?template=index.html")]
    (row,) = out["leads"]["rows"]
    assert row["outcome"] == "not vulnerable" and "finding" not in row
    assert [entry["id"] for entry in out["probes"]["findings"]] == ["F-invoice"]
    assert out["leads"]["proven"] == 0


def test_a_lead_the_sweep_already_tested_is_not_run_again(monkeypatch, capsys) -> None:
    mine = queued("F-lead", "file_handling", f"{BASE}/app/invoices/{{id}}/pdf", "path_traversal")
    queue = Queue([mine], vulnerable=())
    out = stage(monkeypatch, queue)
    assert [probe for probe, _p in queue.runs].count("path_traversal") == 1
    assert out["leads"]["rows"][0]["outcome"] == "tested by the sweep"
    assert (out["leads"]["runs"], out["leads"]["covered"]) == (0, 1)
    assert "1 already tested by the sweep" in capsys.readouterr().err


def test_what_cannot_be_dispatched_is_reported_with_the_reason(monkeypatch, capsys) -> None:
    leads = [
        queued("F-reset", "auth_session", f"{BASE}/reset", "http_send"),
        queued("F-bare", "file_handling", f"{BASE}/app/drafts/{{id}}/pdf", "path_traversal"),
    ]
    queue = Queue(leads, vulnerable=())
    out = stage(monkeypatch, queue)
    assert [(row["id"], row["outcome"]) for row in out["leads"]["rows"]] == [
        ("F-reset", "not tested"),
        ("F-bare", "not tested"),
    ]
    err = capsys.readouterr().err
    assert "NOT TESTED       1 leads: it names no automatic check" in err
    assert "NOT TESTED       1 leads: no input that the check could be aimed at" in err


class TestWrites:
    RECORDS = {
        "parameter": [
            parameter(ORDERS, "note", location="body", method="POST"),
            parameter(f"{BASE}/api/quotes", "note", location="body", method="POST"),
        ]
    }
    LEAD = queued("F-api", "api", f"{BASE}/api/quotes", "mass_assignment", method="POST")

    def test_a_state_changing_lead_run_waits_for_approval_like_any_write(self, monkeypatch) -> None:
        queue = Queue([self.LEAD])
        queue.held = True
        # The state budget of 1 goes to the first operation; the lead reaches the second.
        out = stage(monkeypatch, queue, self.RECORDS, state_probe_budget=1)
        assert [(p, a["url"]) for p, a in queue.runs if p == "mass_assignment"] == [
            ("mass_assignment", ORDERS),
            ("mass_assignment", f"{BASE}/api/quotes"),
        ]
        assert out["leads"]["rows"][0]["outcome"] == "waiting for approval"
        assert out["state"]["held_for_approval"] == 2

    def test_no_write_is_sent_for_a_lead_when_the_writes_are_off(self, monkeypatch) -> None:
        queue = Queue([self.LEAD])
        out = stage(monkeypatch, queue, self.RECORDS, state_probe_budget=0)
        assert not [p for p, a in queue.runs if a.get("method") == "POST"]
        assert out["leads"]["rows"][0]["outcome"] == "not tested"


def test_a_rate_limit_stops_the_lead_runs_too(monkeypatch, capsys) -> None:
    queue = Queue([SIBLING])
    queue.status = 429
    out = stage(monkeypatch, queue)
    assert queue.lead_runs() == []
    assert out["leads"]["rows"][0]["outcome"] == "not sent"
    assert out["leads"]["tested"] == 0
    assert "the target answered HTTP 429 (rate limit); stopped there" in capsys.readouterr().err


def test_an_endpoint_that_asks_for_a_login_is_tested_as_an_account(monkeypatch) -> None:
    queue = Queue([SIBLING])
    monkeypatch.setattr(hunt, "_capture", queue)
    statuses = {"": 401, "alice": 200}
    sent: list[str] = []

    def capture(tool: str, engagement: str, **arguments) -> dict:
        if tool == "http_send":
            sent.append(arguments["identity"])
            return {"status": statuses[arguments["identity"]]}
        return queue(tool, engagement, **arguments)

    monkeypatch.setattr(hunt, "_capture", capture)
    out = hunt.run_leads(
        "acme", RECORDS, "[]", done=set(), reads=hunt._empty_counts(), writes=None,  # noqa: SLF001
        accounts=("alice",),
    )  # fmt: skip
    assert sent == ["", "alice"]
    assert queue.runs[0][1]["identity"] == "alice"
    assert out["rows"][0]["outcome"] == "proven"


@pytest.mark.parametrize(
    "row",
    [
        {**SIBLING, "source": "agent:hunter"},  # an agent's own claim
        {**SIBLING, "assertions": [{"capture_id": "cap-1"}]},  # has evidence: the verifier's job
        {**SIBLING, "source": "pipeline:surface|agent:hunter"},
    ],
)
def test_only_leads_filed_by_code_and_without_evidence_are_dispatched(monkeypatch, row) -> None:
    monkeypatch.setattr(hunt, "_capture", Queue([row]))
    assert hunt.open_leads("acme") == []


def test_siblings_of_proven_findings_come_first_and_keep_their_parameter(monkeypatch) -> None:
    plain = queued("F-plain", "xss", f"{BASE}/search", "xss_reflected")
    monkeypatch.setattr(hunt, "_capture", Queue([plain, SIBLING]))
    leads = hunt.open_leads("acme")
    assert [(lead["id"], lead["probe"], lead["parameter"]) for lead in leads] == [
        ("F-quote", "path_traversal", "template"),
        ("F-plain", "xss_reflected", ""),
    ]


def test_the_lead_budget_bounds_the_runs_and_says_what_it_left(monkeypatch) -> None:
    records = {"parameter": [parameter(f"{BASE}/p{n}", "q") for n in range(3)]}
    leads = [queued(f"F-{n}", "injection", f"{BASE}/p{n}", "sqli") for n in range(3)]
    queue = Queue(leads, vulnerable=())
    monkeypatch.setattr(hunt, "_capture", queue)
    out = hunt.run_leads(
        "acme", records, "[]", done=set(), reads=hunt._empty_counts(), writes=None, budget=2  # noqa: SLF001
    )  # fmt: skip
    assert len(queue.runs) == 2
    assert out["not_tested"] == {"left out by the lead budget": 1}


def test_the_result_file_says_what_became_of_the_leads() -> None:
    outcome = {
        "recon": {"state": "completed"},
        "issues": {},
        "agent": {"ran": False, "error": None},
        "leads": {"open": 1, "tested": 1, "rows": [{"id": "F-quote", "outcome": "proven"}]},
    }
    result = hunt.build_result("acme", outcome, {}, now=1.0)
    assert result["leads"]["rows"] == [{"id": "F-quote", "outcome": "proven"}]
    assert "leads" not in hunt.build_result("acme", {**outcome, "leads": {}}, {}, now=1.0)
