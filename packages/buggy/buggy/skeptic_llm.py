"""The disprover run by a LiteLLM model in a tool loop, where Claude Code is not the runner.

``python -m buggy.agent_bridge --role skeptic --llm [--model provider/model]``
runs this in the operator container. The launcher picks it when the ``claude``
command is not installed or ``--disprover-model`` names a LiteLLM model, so a
hunt on Buggy's own agents is still challenged and the skeptic can run on
another provider than the agents. The model gets what a Claude Code skeptic
gets through the bridge: the brief (the disprover's rules and the findings to
judge) and the same tools, each call passing the bridge's halt switch, guard
and call log, and its verdicts reach the capture server through
``finding_challenge``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from dataclasses import dataclass
from typing import IO, Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage

from buggy.agent_bridge import BRIEF_TOOL, Bridge

log = logging.getLogger("buggy.skeptic_llm")

#: Without ``--model`` the disprover runs on this role's model (``buggy.llm.LLMFactory``).
MODEL_ROLE = "analyst"
KICKOFF = (
    "Judge every finding listed above with finding_challenge, then give one line per "
    "finding: id and verdict."
)
BAD_ARGUMENTS = "BLOCKED: this call's arguments are not a JSON object."


@dataclass
class Outcome:
    """How the run ended, in the shape the launcher records a session in (Claude Code's JSON)."""

    text: str = ""
    turns: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    reason: str = ""

    def count(self, reply: AIMessage) -> None:
        usage = reply.usage_metadata or {}
        self.turns += 1
        self.input_tokens += int(usage.get("input_tokens") or 0)
        self.output_tokens += int(usage.get("output_tokens") or 0)

    def report(self, *, error: str = "") -> dict[str, Any]:
        return {
            "type": "result",
            "is_error": bool(error),
            "num_turns": self.turns,
            "terminal_reason": "error" if error else self.reason,
            "usage": {"input_tokens": self.input_tokens, "output_tokens": self.output_tokens},
            "result": error or self.text,
        }


def tool_spec(row: dict[str, Any]) -> dict[str, Any]:
    """A bridge listing row as an OpenAI function tool."""
    return {
        "type": "function",
        "function": {
            "name": row["name"],
            "description": row["description"],
            "parameters": row["inputSchema"],
        },
    }


async def run(bridge: Bridge, model: Any, outcome: Outcome) -> None:
    """Let ``model`` judge the findings through ``bridge`` until it answers without a tool call.

    The run also ends when the operator stops it, and after one turn per tool call
    the bridge allows plus one for the summary, so a model that never stops calling
    tools cannot loop past its budget. ``outcome`` is filled as the run goes, so a
    run that fails midway still reports what it spent.
    """
    brief = await bridge.call(BRIEF_TOOL, {})
    if bridge.stopped:
        outcome.text, outcome.reason = brief, "stopped"
        return
    bound = model.bind_tools([tool_spec(row) for row in bridge.listing()])
    messages: list[BaseMessage] = [SystemMessage(brief), HumanMessage(KICKOFF)]
    for _turn in range(bridge.guard.max_calls + 1):
        reply = await bound.ainvoke(messages)
        messages.append(reply)
        outcome.count(reply)
        if not reply.tool_calls and not reply.invalid_tool_calls:
            outcome.text, outcome.reason = reply.text, "completed"
            return
        for call in reply.tool_calls:
            answer = await bridge.call(call["name"], call["args"])
            messages.append(ToolMessage(answer, tool_call_id=call["id"]))
        for bad in reply.invalid_tool_calls:
            messages.append(ToolMessage(BAD_ARGUMENTS, tool_call_id=bad.get("id") or ""))
        if bridge.stopped:
            outcome.reason = "stopped"
            return
    outcome.reason = "max_turns"


def drive(bridge: Bridge, model_id: str, out: IO[str]) -> int:
    """Run the disprover on a LiteLLM model and write the session's result to ``out``.

    ``model_id`` is a LiteLLM model ID; empty runs on the :data:`MODEL_ROLE` model.
    Returns 1 when the model could not be made or reached, or failed midway: the
    findings it did not judge are graded as usual, and the launcher says the pass
    failed.
    """
    from buggy.llm import LLMFactory  # noqa: PLC0415

    if model_id:
        # The factory's per-role override, set for this one-off process only.
        os.environ[f"BUGGY_MODEL_{MODEL_ROLE.upper()}"] = model_id
    outcome = Outcome()
    try:
        asyncio.run(run(bridge, LLMFactory().get_model(MODEL_ROLE), outcome))
    except Exception as exc:  # noqa: BLE001 - reported to the launcher as a failed pass
        error = f"the disprover's model failed: {type(exc).__name__}: {str(exc)[:300]}"
        log.error("%s", error)
        out.write(json.dumps(outcome.report(error=error)) + "\n")
        return 1
    out.write(json.dumps(outcome.report()) + "\n")
    return 0
