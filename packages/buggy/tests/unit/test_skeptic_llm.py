"""The LiteLLM disprover's tool loop: where it stops, and what it reports when the model fails."""

from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path

import pytest
from langchain_core.messages import AIMessage, BaseMessage, ToolMessage

from buggy import agent_bridge, skeptic_llm
from buggy.agent_bridge import SKEPTIC
from buggy.capture import halt

from .test_agent_bridge_control import Tool, make


class Scripted:
    """A chat model that gives its replies in order, repeats the last, and keeps what it saw."""

    def __init__(self, *replies: AIMessage | Exception) -> None:
        self.replies = list(replies)
        self.seen: list[list[BaseMessage]] = []

    def bind_tools(self, _tools: list[dict]) -> Scripted:
        return self

    async def ainvoke(self, messages: list[BaseMessage]) -> AIMessage:
        self.seen.append(list(messages))
        reply = self.replies[min(len(self.seen), len(self.replies)) - 1]
        if isinstance(reply, Exception):
            raise reply
        return reply


def calls(*names: str) -> AIMessage:
    return AIMessage(
        content="", tool_calls=[{"name": n, "id": f"c{i}", "args": {}} for i, n in enumerate(names)]
    )


class Halting(Tool):
    """A tool during whose call the operator halts the engagement."""

    def __init__(self, name: str, control: Path) -> None:
        super().__init__(name)
        self.control = control

    async def ainvoke(self, args: dict) -> object:
        halt.halt(self.control, "acme")
        return await super().ainvoke(args)


def run(bridge: agent_bridge.Bridge, model: Scripted) -> skeptic_llm.Outcome:
    outcome = skeptic_llm.Outcome()
    asyncio.run(skeptic_llm.run(bridge, model, outcome))
    return outcome


def test_an_operators_halt_ends_the_run_without_another_model_turn(tmp_path: Path) -> None:
    listing = Tool("findings_list")
    b, _ = make(tmp_path, Tool("finding_get"), listing, role=SKEPTIC)
    b.tools["finding_get"] = Halting("finding_get", b.control)
    model = Scripted(calls("finding_get", "findings_list"), AIMessage(content="done"))
    assert (run(b, model).reason, len(model.seen), listing.seen) == ("stopped", 1, [])


def test_a_model_that_never_stops_calling_tools_is_cut_off_after_its_budget(
    tmp_path: Path,
) -> None:
    b, _ = make(tmp_path, Tool("finding_get"), role=SKEPTIC, max_calls=3)
    model = Scripted(calls("finding_get"))
    assert (run(b, model).reason, len(model.seen)) == ("max_turns", 4)


def test_arguments_that_are_not_json_are_answered_and_the_run_goes_on(tmp_path: Path) -> None:
    b, _ = make(tmp_path, role=SKEPTIC)
    broken = AIMessage(
        content="",
        invalid_tool_calls=[
            {"name": "finding_get", "args": "{oops", "id": "c9", "error": "bad JSON"}
        ],
    )
    model = Scripted(broken, AIMessage(content="F-1: undetermined"))
    outcome = run(b, model)
    answer = model.seen[1][-1]
    assert isinstance(answer, ToolMessage) and answer.tool_call_id == "c9"
    assert (answer.content, outcome.reason) == (skeptic_llm.BAD_ARGUMENTS, "completed")


def test_a_failing_model_is_reported_to_the_launcher_as_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = Scripted(calls("finding_get"), RuntimeError("401 from the provider"))

    class Factory:
        def get_model(self, role: str) -> Scripted:
            assert role == skeptic_llm.MODEL_ROLE
            return model

    monkeypatch.setattr("buggy.llm.LLMFactory", Factory)
    monkeypatch.setenv(f"BUGGY_MODEL_{skeptic_llm.MODEL_ROLE.upper()}", "")
    b, _ = make(tmp_path, Tool("finding_get"), role=SKEPTIC)
    out = io.StringIO()
    code = skeptic_llm.drive(b, "openai/gpt-x", out)
    session = json.loads(out.getvalue())
    assert (code, session["is_error"], session["num_turns"]) == (1, True, 1)
    assert "401 from the provider" in session["result"]


def test_llm_runs_only_the_disprover(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        agent_bridge.main(["--engagement", "acme", "--llm"])
    assert "--llm runs the disprover only" in capsys.readouterr().err
