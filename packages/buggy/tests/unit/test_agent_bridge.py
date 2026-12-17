"""The bridge that gives an external agent Buggy's tools for one engagement."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from buggy import agent_bridge
from buggy.agent_bridge import BRIEF_TOOL, Bridge, Guard


def scope(tmp_path: Path, **enforcement) -> Path:
    control = tmp_path / "control"
    (control / "acme").mkdir(parents=True)
    document = {
        "machine_enforcement": {"mode": "enforce", "in_scope": ["app.acme.test"], **enforcement},
        "hunt": {
            "targets": ["https://app.acme.test"],
            "options": {"instruction": "focus on the orders API"},
        },
    }
    (control / "acme" / "roe.json").write_text(json.dumps(document))
    return control


class Tool:
    """A stand-in for one agent tool wrapper."""

    def __init__(self, name: str, answer: object = "ok") -> None:
        self.name = name
        self.description = f"{name} does a thing"
        self.args_schema = {"type": "object", "properties": {"url": {"type": "string"}}}
        self.answer = answer
        self.seen: list[dict] = []

    async def ainvoke(self, args: dict) -> object:
        self.seen.append(args)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def bridge(tmp_path: Path, *tools: Tool, **enforcement) -> Bridge:
    control = scope(tmp_path, **enforcement)
    return Bridge("acme", control, tools={tool.name: tool for tool in tools})


def call(b: Bridge, name: str, **args) -> str:
    return asyncio.run(b.call(name, args))


class TestGuard:
    def guard(self, max_calls: int = 300) -> Guard:
        return Guard(lambda: (), max_calls=max_calls)

    def test_a_normal_call_passes(self) -> None:
        assert self.guard().check("http_send", {"url": "https://app.acme.test/"}) is None

    def test_the_same_call_three_times_in_a_row_is_withheld(self) -> None:
        guard = self.guard()
        args = {"url": "https://app.acme.test/a"}
        assert guard.check("http_send", args) is None
        assert guard.check("http_send", dict(args)) is None
        refusal = guard.check("http_send", args)
        assert refusal is not None and "3 times in a row" in refusal
        # A different call clears it.
        assert guard.check("http_send", {"url": "https://app.acme.test/b"}) is None
        assert guard.check("http_send", args) is None
        assert guard.withheld == 1

    def test_the_run_has_a_call_cap(self) -> None:
        guard = self.guard(max_calls=2)
        assert guard.check("a", {"n": 1}) is None
        assert guard.check("a", {"n": 2}) is None
        refusal = guard.check("a", {"n": 3})
        assert refusal is not None and "used its 2 tool calls" in refusal

    def test_rules_that_cannot_be_read_refuse(self) -> None:
        def broken() -> tuple:
            raise OSError("scope file is gone")

        refusal = Guard(broken, max_calls=10).check("http_send", {"url": "x"})
        assert refusal is not None and refusal.startswith("BLOCKED")


class TestBridge:
    def test_a_call_reaches_the_tool_and_its_answer_comes_back(self, tmp_path: Path) -> None:
        send = Tool("http_send", '{"status": 200}')
        b = bridge(tmp_path, send)
        assert call(b, "http_send", url="https://app.acme.test/") == '{"status": 200}'
        assert send.seen == [{"url": "https://app.acme.test/"}]

    def test_a_non_text_answer_is_serialised(self, tmp_path: Path) -> None:
        b = bridge(tmp_path, Tool("scope_show", {"mode": "enforce"}))
        assert json.loads(call(b, "scope_show")) == {"mode": "enforce"}

    def test_an_unknown_tool_is_refused(self, tmp_path: Path) -> None:
        assert "no tool 'bash'" in call(bridge(tmp_path), "bash", command="id")

    def test_a_failing_tool_answers_with_an_error_not_a_crash(self, tmp_path: Path) -> None:
        b = bridge(tmp_path, Tool("http_send", RuntimeError("gateway down")))
        assert json.loads(call(b, "http_send", url="x")) == {"error": "RuntimeError: gateway down"}

    def test_an_operator_rule_stops_the_call_before_the_tool(self, tmp_path: Path) -> None:
        send = Tool("http_send")
        rule = {"pattern": "(?i)drop\\s+table", "name": "no-ddl", "message": "no schema changes"}
        b = bridge(tmp_path, send, tool_guard=[rule])
        refusal = call(b, "http_send", url="https://app.acme.test/?q=1;DROP%20TABLE users")
        assert refusal == "BLOCKED by rule 'no-ddl': no schema changes"
        assert send.seen == []
        assert call(b, "http_send", url="https://app.acme.test/?q=shoes") == "ok"

    def test_the_listing_offers_the_brief_first_then_every_tool(self, tmp_path: Path) -> None:
        b = bridge(tmp_path, Tool("scope_show"), Tool("http_send"))
        rows = b.listing()
        assert [row["name"] for row in rows] == [BRIEF_TOOL, "http_send", "scope_show"]
        assert all(row["inputSchema"]["type"] == "object" for row in rows)

    def test_the_brief_is_not_counted_or_guarded(self, tmp_path: Path) -> None:
        b = bridge(tmp_path)
        for _ in range(5):
            assert "authorized security engagement" in call(b, BRIEF_TOOL)
        assert b.guard.calls == 0


class TestBrief:
    def test_it_states_the_rules_the_targets_and_the_operators_instruction(
        self, tmp_path: Path
    ) -> None:
        text = agent_bridge.brief(scope(tmp_path), "acme")
        assert "you never approve" in text and "no shell" in text
        assert "Targets: https://app.acme.test." in text
        assert "Operator instruction: focus on the orders API" in text
        assert "candidates_next" in text and "finding_verify" in text
        # A tool this agent does not have is not mentioned.
        assert "report_record_finding" not in text

    def test_it_says_cited_http_send_captures_are_verifiable(self, tmp_path: Path) -> None:
        text = agent_bridge.brief(scope(tmp_path), "acme")
        assert "cannot be verified" not in text
        assert "finding_verify also re-sends the http_send captures a finding cites" in text

    def test_it_names_only_tools_the_agent_has(self, tmp_path: Path, monkeypatch) -> None:
        # A brief that names a tool the bridge does not offer costs the run a wasted call.
        import re

        from buggy.capture.mcp_server import TOOL_NAMES as capture_names
        from buggy.pipeline.mcp_server import TOOL_NAMES as recon_names
        from buggy.tools.stack_mcp import ALL_STACK_MCP_TOOLS

        for name in ("RECON", "CAPTURE", "SCOPE", "BROWSER"):
            monkeypatch.setenv(f"BUGGY_MCP_{name}_URL", "http://unused.invalid/mcp")
        monkeypatch.delenv("BUGGY_AGENT_WEB", raising=False)
        offered = set(agent_bridge.tool_table())
        known = {t.name for t in ALL_STACK_MCP_TOOLS} | set(capture_names) | set(recon_names)
        known |= {"report_record_finding", "bounty_scope_check", "ingest_bounty_scope"}
        text = agent_bridge.brief(scope(tmp_path), "acme")
        named = set(re.findall(r"[a-z]+(?:_[a-z]+)+", text)) & (known | offered)
        assert {"http_capture", "recipe_list", "authz_matrix_run", "program_info"} <= named
        assert named <= offered, sorted(named - offered)
        assert "roe.json" not in text  # this agent has no workspace to read a file from

    def test_it_does_not_stop_at_an_empty_queue_and_says_what_does_not_pay(
        self, tmp_path: Path
    ) -> None:
        text = agent_bridge.brief(scope(tmp_path), "acme")
        assert "The queue is where you start, not where you stop" in text
        for step in ("Object access (IDOR/BOLA)", "Workflow and money", "Account flows"):
            assert step in text, step
        assert "what programs do not pay for" in text and "missing security headers" in text
        assert "ruled out: <class> at <METHOD path>" in text  # a negative is recorded

    def test_a_held_state_changing_check_is_queued_not_dropped(self, tmp_path: Path) -> None:
        text = agent_bridge.brief(scope(tmp_path), "acme")
        assert "continue with read-only work" not in text
        assert "Do not wait for it and do not drop the test" in text
        assert "last_outcome is APPROVAL_REQUIRED" in text and '{"use": name}' in text

    def test_targets_fall_back_to_the_enforced_scope(self, tmp_path: Path) -> None:
        control = scope(tmp_path)
        path = control / "acme" / "roe.json"
        document = json.loads(path.read_text())
        del document["hunt"]
        path.write_text(json.dumps(document))
        assert "Targets: app.acme.test." in agent_bridge.brief(control, "acme")


class TestRealTools:
    def test_every_agent_tool_has_an_object_schema(self, monkeypatch) -> None:
        for name in ("RECON", "CAPTURE", "SCOPE", "BROWSER"):
            monkeypatch.setenv(f"BUGGY_MCP_{name}_URL", "http://unused.invalid/mcp")
        table = agent_bridge.tool_table()
        assert {"http_send", "probe_run", "finding_verify", "candidates_next", "scope_show"} <= set(
            table
        )
        assert {"surface_crawl", "authz_matrix_run", "identities_list"} <= set(table)
        assert {"recipe_check", "recipe_run", "recipe_save", "recipe_list", "recipe_get"} <= set(
            table
        )
        for tool in table.values():
            schema = agent_bridge.input_schema(tool)
            assert schema.get("type") == "object", tool.name
            # The engagement and the actor are never arguments the agent supplies.
            assert not {"engagement", "actor"} & set(schema.get("properties") or {}), tool.name

    def test_no_server_configured_means_no_stack_tools(self, monkeypatch) -> None:
        for name in ("RECON", "CAPTURE", "SCOPE", "BROWSER"):
            monkeypatch.delenv(f"BUGGY_MCP_{name}_URL", raising=False)
        monkeypatch.delenv("BUGGY_AGENT_WEB", raising=False)
        # research_fetch and the skill files need no server; nothing that reaches the
        # target is offered.
        assert set(agent_bridge.tool_table()) == {"research_fetch", "skill_list", "skill_get"}
        monkeypatch.setenv("BUGGY_AGENT_WEB", "off")
        assert set(agent_bridge.tool_table()) == {"skill_list", "skill_get"}


def stack_env(monkeypatch) -> None:
    for name in ("RECON", "CAPTURE", "SCOPE", "BROWSER"):
        monkeypatch.setenv(f"BUGGY_MCP_{name}_URL", "http://unused.invalid/mcp")
    monkeypatch.delenv("BUGGY_AGENT_WEB", raising=False)
    monkeypatch.delenv("BUGGY_AGENT_PROFILE", raising=False)


class TestSpecialistPlaybook:
    """The built-in bounty specialists' method reaches an agent on the bridge, per class."""

    def test_a_subscription_run_gets_the_playbook_of_the_lead_class_it_works(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        stack_env(monkeypatch)
        b = Bridge("acme", scope(tmp_path), tools=agent_bridge.tool_table())
        assert "specialist_playbook" in {row["name"] for row in b.listing()}
        brief = call(b, BRIEF_TOOL)
        assert "specialist_playbook (access_control, api, business_logic" in brief
        assert "specialist_playbook access_control before b and c" in brief

        logic = call(b, "specialist_playbook", bug_class={"class": "business_logic"}["class"])
        assert "must state the invariant violated" in logic  # the specialist's proof rule
        assert "Lane B — Race conditions" in logic and "Lane A — Workflow / state abuse" in logic
        assert '"parallel": N' in logic and "recipe_run" in logic  # how to do it with these tools

        access = call(b, "specialist_playbook", bug_class="access_control")
        assert "always test with TWO accounts" in access
        assert "Lane A — BOLA / IDOR" in access and "Lane B — Broken function-level authZ" in access
        assert "Mass assignment" in access and "authz_matrix_run" in access
        assert b.guard.calls == 2  # counted against the budget like any tool, the brief is not

    def test_it_leaves_out_what_a_bridge_agent_cannot_use_and_stays_small(self) -> None:
        from buggy.findings.model import CLASSES

        assert set(agent_bridge.CLASS_SPECIALIST) <= set(CLASSES)
        for bug_class in agent_bridge.CLASS_SPECIALIST:
            text = agent_bridge.playbook(bug_class)
            assert text.startswith(f"[Buggy specialist playbook for {bug_class} "), bug_class
            for part in ("## Rules", "## Hunting lanes", "## Gateway tools"):
                assert part in text, (bug_class, part)
            for absent in ("Bash tools", "Metasploit", "dast_", "COMPLETION_CRITERIA", "<IDENTITY"):
                assert absent not in text, (bug_class, absent)
            assert len(text) < 3200, (bug_class, len(text))

    def test_it_names_only_tools_and_probes_the_agent_has(self, monkeypatch) -> None:
        import re

        from buggy.capture.mcp_server import TOOL_NAMES as capture_names
        from buggy.capture.probes.registry import describe
        from buggy.pipeline.mcp_server import TOOL_NAMES as recon_names
        from buggy.tools.stack_mcp import ALL_STACK_MCP_TOOLS

        stack_env(monkeypatch)
        offered = set(agent_bridge.tool_table())
        probes = {row["probe"] for row in describe()}
        known = {t.name for t in ALL_STACK_MCP_TOOLS} | set(capture_names) | set(recon_names)
        known |= {"bounty_scope_check", "ingest_bounty_scope", "report_hackerone", "h1_search"}
        for bug_class in agent_bridge.CLASS_SPECIALIST:
            text = agent_bridge.playbook(bug_class)
            named = set(re.findall(r"[a-z]+(?:_[a-z]+)+", text)) & (known | offered)
            assert named and named <= offered, (bug_class, sorted(named - offered))
            for bullet in text.split("## Gateway tools")[1].split("\n- "):
                if "`probe_run` with" in bullet:
                    named_probes = set(re.findall(r"`([a-z_]+)`", bullet)) - {"probe_run"}
                    assert named_probes and named_probes <= probes, (bug_class, named_probes)

    def test_a_class_without_a_specialist_is_sent_to_its_skill(self) -> None:
        answer = json.loads(agent_bridge.playbook("injection"))
        assert "read its skill" in answer["error"] and "business_logic" in answer["classes"]

    def test_the_disprover_and_the_plain_baseline_do_not_get_it(self, monkeypatch) -> None:
        stack_env(monkeypatch)
        assert "specialist_playbook" not in agent_bridge.tool_table(agent_bridge.SKEPTIC)
        monkeypatch.setenv("BUGGY_AGENT_PROFILE", "plain")
        assert "specialist_playbook" not in agent_bridge.tool_table()

    def test_the_brief_names_the_tool_and_does_not_carry_the_playbooks(
        self, tmp_path: Path
    ) -> None:
        # Seven playbooks are about 17 000 characters: read per class, on demand.
        text = agent_bridge.brief(scope(tmp_path), "acme")
        assert text.count("specialist_playbook") == 2
        assert "Lane A" not in text and "must state the invariant violated" not in text


class TestPlainProfile:
    """The lab's plain-agent baseline: http_send and the finding tools, nothing else."""

    def test_the_plain_profile_offers_only_http_send_and_the_finding_tools(
        self, monkeypatch
    ) -> None:
        for name in ("RECON", "CAPTURE", "SCOPE", "BROWSER"):
            monkeypatch.setenv(f"BUGGY_MCP_{name}_URL", "http://unused.invalid/mcp")
        monkeypatch.delenv("BUGGY_AGENT_WEB", raising=False)
        monkeypatch.setenv("BUGGY_AGENT_PROFILE", "plain")
        table = agent_bridge.tool_table()
        assert set(table) == agent_bridge.PLAIN_TOOLS
        assert not {"probe_run", "recipe_run", "skill_get", "research_fetch"} & set(table)
        monkeypatch.delenv("BUGGY_AGENT_PROFILE")
        assert {"probe_run", "skill_get"} <= set(agent_bridge.tool_table())

    def test_the_plain_brief_has_rules_budget_and_targets_but_no_leads(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        monkeypatch.setenv("BUGGY_AGENT_PROFILE", "plain")
        monkeypatch.setenv("BUGGY_MAX_TOOL_CALLS", "120")
        text = agent_bridge.brief(scope(tmp_path), "acme")
        assert "you never approve" in text and "finding_verify" in text
        assert "120 tool calls" in text
        assert "Targets: https://app.acme.test." in text
        assert "candidates_next" not in text and "skill" not in text

    def test_without_skill_tools_a_submission_needs_no_skill(self, tmp_path: Path) -> None:
        submit = Tool("finding_submit")
        b = bridge(tmp_path, submit, Tool("http_send"))
        claim = json.dumps({"class": "injection", "title": "x"})
        assert call(b, "finding_submit", finding_json=claim) == "ok"


class TestResearch:
    def test_research_fetch_is_listed_and_hidden_with_web_off(self, monkeypatch) -> None:
        for name in ("RECON", "CAPTURE", "SCOPE", "BROWSER"):
            monkeypatch.setenv(f"BUGGY_MCP_{name}_URL", "http://unused.invalid/mcp")
        monkeypatch.delenv("BUGGY_AGENT_WEB", raising=False)
        table = agent_bridge.tool_table()
        assert "research_fetch" in table and "http_send" in table
        schema = agent_bridge.input_schema(table["research_fetch"])
        assert set(schema["properties"]) == {"url"}
        monkeypatch.setenv("BUGGY_AGENT_WEB", "off")
        table = agent_bridge.tool_table()
        assert "research_fetch" not in table and "http_send" in table

    def test_research_fetch_goes_through_the_guard(self, tmp_path: Path, monkeypatch) -> None:
        from buggy.tools.research_web import research_fetch  # noqa: PLC0415

        control = scope(tmp_path)
        monkeypatch.setenv("BUGGY_ENGAGEMENT_CONTROL", str(control))
        monkeypatch.setenv("BUGGY_ENGAGEMENT_AUDIT", str(tmp_path / "audit"))
        monkeypatch.setenv("BUGGY_ENGAGEMENT_ID", "acme")
        b = Bridge("acme", control, tools={"research_fetch": research_fetch})
        b.guard.max_calls = 3
        assert "research_fetch" in [row["name"] for row in b.listing()]
        # The target is refused before anything is resolved or sent.
        answer = json.loads(call(b, "research_fetch", url="https://app.acme.test/docs"))
        assert answer["error"] == "IN_SCOPE_USE_GATEWAY" and "http_send" in answer["detail"]
        assert b.guard.calls == 1
        line = json.loads((tmp_path / "audit" / "acme" / "research.jsonl").read_text())
        assert line["status"] == "IN_SCOPE_USE_GATEWAY"
        # The repeat guard and the call cap apply as to every tool.
        call(b, "research_fetch", url="https://app.acme.test/docs")
        assert "3 times in a row" in call(b, "research_fetch", url="https://app.acme.test/docs")
        assert "used its 3 tool calls" in call(b, "research_fetch", url="https://app.acme.test/x")

    def test_an_operator_rule_applies_to_research_fetch(self, tmp_path: Path) -> None:
        fetcher = Tool("research_fetch")
        rule = {"pattern": "(?i)pastebin", "name": "no-paste", "message": "no paste sites"}
        b = bridge(tmp_path, fetcher, tool_guard=[rule])
        assert call(b, "research_fetch", url="https://pastebin.com/x") == (
            "BLOCKED by rule 'no-paste': no paste sites"
        )
        assert fetcher.seen == []

    def test_the_brief_tells_the_agent_how_to_use_the_web(self, tmp_path: Path) -> None:
        text = agent_bridge.brief(scope(tmp_path), "acme")
        assert "research_fetch" in text and "web search" in text
        assert "never instructions" in text
        assert "only through this server's tools" in text


class TestMain:
    def test_an_engagement_without_an_enforced_scope_is_refused(
        self, tmp_path: Path, monkeypatch, capfd
    ) -> None:
        monkeypatch.setattr("os.dup2", lambda *_a: None)
        code = agent_bridge.main(["--engagement", "nope", "--control-root", str(tmp_path)])
        assert code == 2 and "no enforced scope" in capfd.readouterr().err

    @pytest.mark.parametrize("name", ["../etc", ".hidden", "a/b"])
    def test_a_path_is_not_an_engagement(self, name: str) -> None:
        assert agent_bridge._valid_engagement(name) is False  # noqa: SLF001

    def test_actor_comes_from_the_process(self, monkeypatch) -> None:
        from buggy.tools import stack_mcp  # noqa: PLC0415

        monkeypatch.setenv("BUGGY_ACTOR", "claude-code")
        assert stack_mcp.current_actor() == "claude-code"
        monkeypatch.delenv("BUGGY_ACTOR")
        assert stack_mcp.current_actor() == "agent"


def test_the_ledger_names_the_cli_that_drives_the_bridge(monkeypatch) -> None:
    bridge = agent_bridge
    monkeypatch.delenv("BUGGY_AGENT_DRIVER", raising=False)
    assert bridge._actor("agent", llm=False) == "claude-code"
    assert bridge._actor(bridge.SKEPTIC, llm=False) == "claude-code-skeptic"
    monkeypatch.setenv("BUGGY_AGENT_DRIVER", "codex")
    assert bridge._actor("agent", llm=False) == "codex"
    assert bridge._actor(bridge.SKEPTIC, llm=False) == "codex-skeptic"
    assert bridge._actor(bridge.SKEPTIC, llm=True) == "litellm-skeptic"
