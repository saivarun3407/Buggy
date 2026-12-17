"""hunt runs the planned read-only probes, re-proves and grades what they find."""

from __future__ import annotations

import argparse
import json

import pytest

from buggy.cli import hunt

SEARCH = "https://app.test/search"
RECORDS = {
    "parameter": [
        {
            "type": "parameter",
            "attrs": {
                "name": "id",
                "location": "query",
                "method": "GET",
                "url": SEARCH,
                "example": "7",
                "hints": ["id-like", "numeric"],
            },
        }
    ],
    "http_service": [{"type": "http_service", "value": "https://app.test"}],
    "vulnerability": [
        {
            "type": "vulnerability",
            "value": "exposed-panel https://app.test/admin",
            "attrs": {
                "template_id": "exposed-panel",
                "severity": "info",
                "description": "x" * 5000,
            },
        }
    ],
}


class Server:
    """The capture server's tools as the sweep uses them."""

    def __init__(self, *, vulnerable: dict | None = None, verify: str = "exploit_verified") -> None:
        self.calls: list[tuple[str, dict]] = []
        self.baselines: list[dict] = []
        self.baseline: dict[str, int] = {}  # HTTP status of the baseline, by identity
        self.vulnerable = vulnerable or {"sqli": True}
        self.verify = verify
        self.leads: list[dict] = []  # the queue's open leads (findings_list)

    def __call__(self, tool: str, engagement: str, **arguments) -> dict:
        assert engagement == "acme"
        if tool == "http_send":  # the baseline before an input's probes: it answers
            self.baselines.append(arguments)
            return {"status": self.baseline.get(arguments["identity"], 200)}
        if tool == "findings_list":  # the lead queue, read after the sweeps (hunt.run_leads)
            return {"ok": True, "findings": self.leads}
        self.calls.append((tool, arguments))
        if tool == "probe_run":
            outcome = self.vulnerable.get(arguments["probe"], False)
            if isinstance(outcome, dict):
                return outcome
            result = {"status": "completed", "probe": arguments["probe"], "vulnerable": outcome}
            if outcome is True:
                result["finding_id"] = f"F-{arguments['probe']}"
            return result
        if tool == "finding_verify":
            return {"ok": True, "finding": {"id": arguments["finding_id"], "status": self.verify}}
        if tool == "finding_grade":
            return {"ok": True, "grade": {"decision": "submit"}}
        if tool == "finding_get":  # sibling leads of a proven finding (hunt.queue_siblings)
            finding = {"id": arguments["finding_id"], "status": self.verify, "class": "injection"}
            return {"ok": True, "finding": {**finding, "endpoint": SEARCH, "parameter": "id"}}
        if tool == "candidates_add":
            return {"ok": True, "created": len(json.loads(arguments["items_json"])["ranked"])}
        raise AssertionError(tool)

    def tools(self) -> list[str]:
        return [tool for tool, _arguments in self.calls]


@pytest.fixture
def server(monkeypatch) -> Server:
    fake = Server()
    monkeypatch.setattr(hunt, "_capture", fake)
    return fake


def test_a_positive_probe_is_verified_and_graded(server: Server) -> None:
    out = hunt.run_probe_sweep("acme", RECORDS)
    # sqli and xss_reflected on the id parameter, cors on the service.
    assert server.tools() == [
        "probe_run", "finding_verify", "finding_grade", "probe_run", "probe_run",
    ]  # fmt: skip
    first = server.calls[0][1]
    assert first["probe"] == "sqli"
    assert [a["probe"] for _tool, a in server.calls[3:]] == ["xss_reflected", "cors"]
    assert json.loads(first["params_json"]) == {
        "url": f"{SEARCH}?id=7",
        "parameter": "id",
        "method": "GET",
        "location": "query",
    }
    assert out == {
        "planned": 3,
        "left_out": 0,
        "ran": 3,
        "vulnerable": 1,
        "not_vulnerable": 2,
        "undecided": 0,
        "refused": 0,
        "held_for_approval": 0,
        "verified": 1,
        "submit": 1,
        "ruled_out": 0,
        "failed_attempts": 0,
        "blocked": 0,
        "blocked_reasons": {},
        "findings": [
            {
                "id": "F-sqli",
                "probe": "sqli",
                "url": f"{SEARCH}?id=7",
                "status": "exploit_verified",
                "grade": "submit",
            }
        ],
        "error": None,
        "by_class": {
            "injection": {"checks": 1, "held": 0, "positive": 1, "proven": 1},
            "xss": {"checks": 1, "held": 0, "positive": 0, "proven": 0},
            "misconfiguration": {"checks": 1, "held": 0, "positive": 0, "proven": 0},
        },
    }


def test_the_grader_gets_the_scanner_records_slimmed(server: Server) -> None:
    hunt.run_probe_sweep("acme", RECORDS)
    (graded,) = [arguments for tool, arguments in server.calls if tool == "finding_grade"]
    assert json.loads(graded["known_issues_json"]) == [
        {
            "type": "vulnerability",
            "value": "exposed-panel https://app.test/admin",
            "attrs": {"template_id": "exposed-panel"},
        }
    ]


def test_a_positive_that_is_not_reproduced_is_not_graded(monkeypatch) -> None:
    fake = Server(verify="inconclusive")
    monkeypatch.setattr(hunt, "_capture", fake)
    out = hunt.run_probe_sweep("acme", RECORDS)
    assert "finding_grade" not in fake.tools()
    assert (out["vulnerable"], out["verified"], out["submit"]) == (1, 0, 0)
    assert out["findings"][0]["status"] == "inconclusive" and out["findings"][0]["grade"] == ""


def test_refusals_and_undecided_runs_are_counted_not_followed(monkeypatch) -> None:
    fake = Server(
        vulnerable={
            "sqli": {"status": "refused", "code": "OUT_OF_SCOPE", "probe": "sqli"},
            "cors": None,
        }
    )
    monkeypatch.setattr(hunt, "_capture", fake)
    out = hunt.run_probe_sweep("acme", RECORDS)
    assert fake.tools() == ["probe_run", "probe_run", "probe_run"]
    assert (out["ran"], out["refused"], out["undecided"], out["vulnerable"]) == (3, 1, 1, 0)
    assert out["held_for_approval"] == 0


def test_what_the_server_ruled_out_is_counted(monkeypatch) -> None:
    ruled = {"kind": "ruled_out", "reason": "not_vulnerable", "id": "L-1"}
    attempt = {"kind": "attempt", "reason": "delivery_failed", "id": "L-2"}
    fake = Server(
        vulnerable={
            "sqli": {"status": "completed", "vulnerable": False, "ledger": ruled},
            "cors": {"status": "completed", "vulnerable": None, "ledger": attempt},
        }
    )
    monkeypatch.setattr(hunt, "_capture", fake)
    out = hunt.run_probe_sweep("acme", RECORDS)
    assert (out["ruled_out"], out["failed_attempts"]) == (1, 1)


def test_a_read_only_check_sent_with_post_is_reported_as_waiting(monkeypatch, capsys) -> None:
    held = {"status": "refused", "code": "APPROVAL_REQUIRED", "request_id": "apr-1"}
    fake = Server(vulnerable={"sqli": False, "cors": held})
    monkeypatch.setattr(hunt, "_capture", fake)
    args = argparse.Namespace(
        no_probes=False, probe_budget=None, state_probe_budget=0, non_interactive=False
    )
    probes, _state = hunt._class_stage(args, "acme", RECORDS, None)  # noqa: SLF001
    assert probes is not None
    assert (probes["refused"], probes["held_for_approval"]) == (1, 1)
    assert "1 waiting for your approval (buggy-cli approvals list acme)" in capsys.readouterr().err


def test_the_sweep_stops_when_the_server_is_gone(monkeypatch) -> None:
    calls: list[str] = []

    def down(tool: str, _engagement: str, **_arguments) -> dict:
        calls.append(tool)
        return {"error": "capture server call failed: ConnectError"}

    monkeypatch.setattr(hunt, "_capture", down)
    records = {
        "parameter": [
            {
                "attrs": {
                    "name": f"p{n}",
                    "location": "query",
                    "method": "GET",
                    "url": SEARCH,
                    "example": "1",
                    "hints": ["id-like"],
                }
            }
            for n in range(10)
        ]
    }
    out = hunt.run_probe_sweep("acme", records)
    assert calls.count("probe_run") == hunt.SWEEP_MAX_FAILURES and out["ran"] == 0
    assert "ConnectError" in out["error"]


def test_budget_is_passed_to_the_plan(server: Server) -> None:
    out = hunt.run_probe_sweep("acme", RECORDS, budget=1)
    assert (out["planned"], out["left_out"], out["ran"]) == (1, 2, 1)


class TestStage:
    def args(self, **overrides) -> argparse.Namespace:
        values = {
            "no_probes": False,
            "probe_budget": None,
            "state_probe_budget": 0,
            "non_interactive": False,
        }
        return argparse.Namespace(**{**values, **overrides})

    def test_prints_one_summary_and_each_finding(self, server: Server, capsys) -> None:
        probes, _state = hunt._class_stage(self.args(), "acme", RECORDS, None)  # noqa: SLF001
        assert probes is not None and probes["verified"] == 1
        err = capsys.readouterr().err
        assert "logged out       3 of 3 run, 1 positive, 1 re-proven, 1 graded submit" in err
        assert "F-sqli  sqli  exploit_verified/submit" in err

    @pytest.mark.parametrize("overrides", [{"no_probes": True}, {"probe_budget": 0}])
    def test_can_be_turned_off(self, server: Server, capsys, overrides: dict) -> None:
        probes, _state = hunt._class_stage(self.args(**overrides), "acme", RECORDS, None)  # noqa: SLF001
        assert probes is None
        assert server.calls == [] and "skipped" in capsys.readouterr().err

    def test_non_interactive_emits_one_event(self, server: Server, capsys) -> None:
        hunt._class_stage(self.args(non_interactive=True), "acme", RECORDS, None)  # noqa: SLF001
        events = [json.loads(line) for line in capsys.readouterr().out.strip().splitlines()]
        (event,) = [e for e in events if e["type"] == "probe_sweep"]
        assert event["type"] == "probe_sweep" and event["submit"] == 1


def test_result_file_section() -> None:
    assert hunt._probes_result(None) == {"ran_sweep": False}  # noqa: SLF001
    section = hunt._probes_result(  # noqa: SLF001
        {"planned": 3, "ran": 3, "vulnerable": 1, "verified": 1, "submit": 1, "findings": [1]}
    )
    assert section["ran_sweep"] is True and section["submit"] == 1 and "findings" not in section
    assert section["left_out"] == 0 and section["error"] is None


def test_agents_are_told_what_the_sweep_already_covered() -> None:
    scope = {"targets": ["https://app.test"], "enforcement_extra": {"sandbox_egress": "blocked"}}
    plain = hunt.kickoff_text("acme", scope, recon_done=True, instruction="")
    assert "probe sweep" not in plain
    told = hunt.kickoff_text(
        "acme", scope, recon_done=True, instruction="", probes={"ran": 12, "verified": 2}
    )
    assert "A read-only probe sweep already ran (12 runs" in told and "2 findings re-proven" in told
    skipped = hunt.kickoff_text(
        "acme", scope, recon_done=True, instruction="", probes={"ran": 0, "verified": 0}
    )
    assert skipped == plain


class TestByClass:
    """Every planned run is sent one bug class at a time, in the owner's order."""

    def test_classes_run_in_order_across_logged_out_signed_in_and_writes(self, monkeypatch) -> None:
        sent: list[tuple[str, str]] = []

        def server(tool: str, _engagement: str, **arguments) -> dict:
            if tool == "probe_run":
                params = json.loads(arguments["params_json"])
                sent.append((arguments["probe"], params.get("identity", "")))
                return {"status": "ok", "vulnerable": False}
            return {}

        monkeypatch.setattr(hunt, "_capture", server)

        def plan(*steps: tuple[str, str]) -> dict:
            return {
                "steps": [
                    {"probe": probe, "params": {"url": "https://a.test/x", "identity": who}}
                    for probe, who in steps
                ],
                "left_out": 0,
            }

        logged_out, as_alice, writes = (
            hunt._empty_counts(),
            hunt._empty_counts(),
            hunt._empty_counts(),
        )  # noqa: SLF001
        rows = hunt.run_by_class(
            "acme",
            [
                ("logged out", plan(("xss_reflected", ""), ("sqli", ""), ("cors", "")), logged_out),
                ("as alice", plan(("sqli", "alice"), ("idor", "alice")), as_alice),
                ("writes", plan(("csrf", "alice"), ("xss_stored", "alice")), writes),
            ],
            "[]",
        )
        assert [probe for probe, _who in sent] == [
            "idor", "sqli", "sqli", "xss_reflected", "xss_stored", "cors", "csrf",
        ]  # fmt: skip
        assert [row["class"] for row in rows] == [
            "access_control", "injection", "xss", "misconfiguration", "csrf",
        ]  # fmt: skip
        assert (logged_out["ran"], as_alice["ran"], writes["ran"]) == (3, 2, 2)

    def test_it_stops_when_the_server_is_gone(self, monkeypatch) -> None:
        monkeypatch.setattr(
            hunt, "_capture", lambda *_a, **_k: {"error": "capture server call failed"}
        )
        steps = [{"probe": "sqli", "params": {"url": f"https://a.test/{i}"}} for i in range(6)]
        steps += [{"probe": "xss_reflected", "params": {"url": "https://a.test/x"}}]
        counts = hunt._empty_counts()  # noqa: SLF001
        rows = hunt.run_by_class(
            "acme", [("logged out", {"steps": steps, "left_out": 0}, counts)], "[]"
        )
        assert [row["class"] for row in rows] == ["injection"] and counts["error"]


def test_proven_findings_seed_sibling_leads(monkeypatch) -> None:
    calls: list[tuple[str, dict]] = []
    finding = {
        "id": "F-idor",
        "status": "exploit_verified",
        "class": "access_control",
        "title": "IDOR on /api/Users/{id}",
        "endpoint": "https://app.test/api/Users/{id}",
        "parameter": "",
        "source": "probe:idor",
    }

    def fake(tool: str, engagement: str, **arguments) -> dict:
        assert engagement == "acme"
        calls.append((tool, arguments))
        if tool == "finding_get":
            return {"ok": True, "finding": finding}
        if tool == "candidates_add":
            return {"ok": True, "created": len(json.loads(arguments["items_json"])["ranked"])}
        raise AssertionError(tool)

    monkeypatch.setattr(hunt, "_capture", fake)
    records = {"endpoint": [{"value": "https://app.test/api/Cards/{id}", "attrs": {}}]}
    out = hunt.queue_siblings("acme", records, [{"id": "F-idor", "status": "exploit_verified"}])
    assert out == {"ok": True, "created": 1, "rows": 1}
    ranked = json.loads(calls[-1][1]["items_json"])["ranked"]
    assert ranked[0]["where"] == "https://app.test/api/Cards/{id}" and "F-idor" in ranked[0]["why"]
    assert calls[-1][1]["actor"] == "siblings"
    calls.clear()
    assert hunt.queue_siblings("acme", {}, [{"id": "F-idor"}]) == {"rows": 0}
    assert [tool for tool, _a in calls] == ["finding_get"]


class TestBaseline:
    """A probe is sent only where the unchanged request is answered, as whoever is let in."""

    PLAN = {
        "steps": [
            {
                "probe": "sqli",
                "params": {
                    "url": f"{SEARCH}?id=7",
                    "parameter": "id",
                    "method": "GET",
                    "location": "query",
                },
            }
        ],
        "left_out": 0,
    }

    def run(self, server: Server, **kwargs) -> dict:
        plan = json.loads(json.dumps(self.PLAN))
        return hunt._run_steps("acme", plan, "[]", **kwargs)  # noqa: SLF001

    def test_an_endpoint_that_asks_for_a_login_is_probed_as_the_account_let_in(
        self, server: Server
    ) -> None:
        server.baseline = {"": 401, "alice": 403, "bob": 200}
        out = self.run(server, accounts=("alice", "bob"))
        assert [b["identity"] for b in server.baselines] == ["", "alice", "bob"]
        assert json.loads(server.calls[0][1]["params_json"])["identity"] == "bob"
        assert (out["ran"], out["vulnerable"], out["blocked"]) == (1, 1, 0)

    def test_an_endpoint_that_answers_logged_out_is_probed_logged_out(self, server: Server) -> None:
        out = self.run(server, accounts=("alice",))
        assert [b["identity"] for b in server.baselines] == [""]
        assert "identity" not in json.loads(server.calls[0][1]["params_json"])
        assert out["ran"] == 1

    def test_a_login_nobody_has_is_not_tested_rather_than_clean(self, server: Server) -> None:
        server.baseline = {"": 401, "alice": 401}
        out = self.run(server, accounts=("alice",))
        assert server.tools() == []
        assert (out["ran"], out["not_vulnerable"], out["blocked"]) == (0, 0, 1)
        assert out["blocked_reasons"] == {
            "it asks for a login that no declared test account has": 1
        }
        assert out["by_class"]["injection"]["blocked"] == 1

    def test_without_accounts_the_reason_says_none_is_declared(self, server: Server) -> None:
        server.baseline = {"": 401}
        out = self.run(server)
        assert out["blocked_reasons"] == {"it asks for a login and no test account is declared": 1}

    def test_an_endpoint_that_is_not_there_is_not_tested(self, server: Server) -> None:
        server.baseline = {"": 404}
        out = self.run(server)
        assert server.tools() == []
        assert out["blocked_reasons"] == {"the endpoint answered HTTP 404": 1}
        # Asked with its input and without: the second answer is what says "not there".
        assert [b["url"] for b in server.baselines] == [f"{SEARCH}?id=7", SEARCH]

    def test_a_404_about_the_guessed_value_does_not_stop_the_probe(self, monkeypatch) -> None:
        sent: list[str] = []

        def server(tool: str, _engagement: str, **arguments) -> dict:
            if tool == "http_send":
                return {"status": 404 if "?" in arguments["url"] else 200}
            sent.append(tool)
            return {"status": "completed", "vulnerable": False}

        monkeypatch.setattr(hunt, "_capture", server)
        out = hunt._run_steps("acme", json.loads(json.dumps(self.PLAN)), "[]")  # noqa: SLF001
        assert sent == ["probe_run"] and out["blocked"] == 0

    def test_a_rate_limit_stops_the_runs_that_follow(self, server: Server) -> None:
        server.baseline = {"": 429}
        plan = json.loads(json.dumps(self.PLAN))
        other = json.loads(json.dumps(plan["steps"][0]))
        other["params"]["url"] = "https://app.test/other?id=7"
        plan["steps"].append(other)
        # A run that writes is not sent into a rate limit either.
        plan["steps"].append({"probe": "sqli", "params": {"url": SEARCH, "method": "POST"}})
        out = hunt._run_steps("acme", plan, "[]")  # noqa: SLF001
        assert server.tools() == [] and len(server.baselines) == 1
        assert out["blocked_reasons"] == {
            "the target answered HTTP 429 (rate limit); stopped there": 3
        }

    def test_one_baseline_per_endpoint_whatever_the_number_of_probes(self, server: Server) -> None:
        plan = json.loads(json.dumps(self.PLAN))
        plan["steps"].append({**plan["steps"][0], "probe": "xss_reflected"})
        reach: dict = {}
        hunt._run_steps("acme", plan, "[]", reach=reach)  # noqa: SLF001
        assert len(server.baselines) == 1 and server.tools().count("probe_run") == 2

    @pytest.mark.parametrize(
        "params",
        [
            {"url": SEARCH, "method": "POST", "location": "body", "parameter": "q"},
            {"url": SEARCH, "method": "GET", "location": "query", "state_changing": True},
            {"url": f"{SEARCH}/{{id}}", "method": "GET", "location": "path", "parameter": "id"},
        ],
    )
    def test_a_run_that_writes_or_fills_a_path_is_never_sent_twice(
        self, server: Server, params: dict
    ) -> None:
        hunt._run_steps(  # noqa: SLF001
            "acme", {"steps": [{"probe": "sqli", "params": params}], "left_out": 0}, "[]"
        )
        assert server.baselines == [] and server.tools()[0] == "probe_run"

    def test_a_refused_baseline_leaves_the_refusal_to_the_probe_run(self, monkeypatch) -> None:
        sent: list[str] = []

        def server(tool: str, _engagement: str, **_arguments) -> dict:
            sent.append(tool)
            return {"status": "refused", "code": "OUT_OF_SCOPE"}

        monkeypatch.setattr(hunt, "_capture", server)
        out = hunt._run_steps("acme", json.loads(json.dumps(self.PLAN)), "[]")  # noqa: SLF001
        assert sent == ["http_send", "probe_run"]
        assert (out["refused"], out["blocked"]) == (1, 0)


def test_requests_that_did_not_get_through_are_not_counted_clean(monkeypatch) -> None:
    attempt = {"kind": "attempt", "reason": "delivery_failed", "id": "L-2"}
    fake = Server(
        vulnerable={
            "sqli": {"status": "completed", "vulnerable": False, "ledger": attempt},
            "cors": {"status": "completed", "vulnerable": False},
        }
    )
    monkeypatch.setattr(hunt, "_capture", fake)
    out = hunt.run_probe_sweep("acme", RECORDS)
    # sqli did not get through; xss_reflected on the same parameter and cors did.
    assert (out["not_vulnerable"], out["undecided"], out["failed_attempts"]) == (2, 1, 1)


def test_the_sweep_stops_when_the_target_stops_answering(monkeypatch) -> None:
    attempt = {"kind": "attempt", "reason": "delivery_failed", "id": "L-2"}
    fake = Server(
        vulnerable={"sqli": {"status": "completed", "vulnerable": False, "ledger": attempt}}
    )
    monkeypatch.setattr(hunt, "_capture", fake)
    step = TestBaseline.PLAN["steps"][0]
    steps = [
        {"probe": "sqli", "params": {**step["params"], "url": f"https://app.test/p{n}?id=7"}}
        for n in range(6)
    ]
    out = hunt._run_steps("acme", {"steps": steps, "left_out": 0}, "[]")  # noqa: SLF001
    assert fake.tools().count("probe_run") == hunt.SWEEP_MAX_FAILURES
    assert (out["not_vulnerable"], out["undecided"], out["blocked"]) == (0, 3, 3)
    assert list(out["blocked_reasons"]) == [
        "the target stopped answering (rate limit or timeouts); stopped there"
    ]


def test_a_class_whose_checks_were_all_blocked_is_not_tested_and_says_why() -> None:
    blocked = {"checks": 0, "positive": 0, "proven": 0, "held": 0, "blocked": 4}
    rows = hunt.class_coverage({"probes": {"by_class": {"injection": blocked}}}, "acme")
    row = next(r for r in rows if r["class"] == "injection")
    assert row["tested"] is False and row["reason"].startswith("4 checks were not sent")


class TestStageBehindTheLogin:
    """The class stage plans with what the accounts' walk learned and says what it left."""

    ORDERS = "https://app.test/api/orders/{orderId}/invoice"
    FILES = "https://app.test/api/files/{fileId}/download"

    def records(self) -> dict:
        def parameter(url: str) -> dict:
            attrs = {"name": "template", "location": "query", "method": "GET", "url": url}
            return {"type": "parameter", "attrs": {**attrs, "hints": ["file-like"]}}

        return {"parameter": [parameter(self.ORDERS), parameter(self.FILES)]}

    def signed_in(self) -> dict:
        filled = [
            {
                "template": self.ORDERS.rpartition("/")[0],
                "url": "https://app.test/api/orders/ord_9f3",
                "status": 200,
            }
        ]
        walked = {"accounts": ["alice"], "reached": [], "filled": filled}
        return {"walked": walked, "probes": hunt._empty_counts(), "state": hunt._empty_counts()}  # noqa: SLF001

    def test_a_templated_endpoint_is_probed_at_the_object_an_account_opened(
        self, server: Server, capsys
    ) -> None:
        server.baseline = {"": 401}
        server.vulnerable = {"path_traversal": True}
        args = TestStage().args()
        probes, _state = hunt._class_stage(args, "acme", self.records(), self.signed_in())  # noqa: SLF001
        sent = [json.loads(a["params_json"]) for tool, a in server.calls if tool == "probe_run"]
        assert sent and {p["url"].split("?")[0] for p in sent} == {
            "https://app.test/api/orders/ord_9f3/invoice"
        }
        assert all(p["identity"] == "alice" for p in sent)
        assert probes is not None and probes["verified"] == 1
        err = capsys.readouterr().err
        assert f"1 templated endpoints have no known identifier (e.g. {self.FILES})" in err

    def test_without_a_walk_the_template_is_reported_not_probed(
        self, server: Server, capsys
    ) -> None:
        probes, _state = hunt._class_stage(TestStage().args(), "acme", self.records(), None)  # noqa: SLF001
        assert server.tools() == [] and probes is not None and probes["ran"] == 0
        assert "2 templated endpoints have no known identifier" in capsys.readouterr().err

    def test_runs_that_were_not_sent_are_listed_with_the_reason(
        self, server: Server, capsys
    ) -> None:
        server.baseline = {"": 401}
        hunt._class_stage(TestStage().args(), "acme", RECORDS, None)  # noqa: SLF001
        err = capsys.readouterr().err
        assert "NOT TESTED       2 runs not sent: it asks for a login and no test account" in err
