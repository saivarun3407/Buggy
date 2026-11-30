"""The LiteLLM disprover against the real capture server: its verdicts hold or leave findings.

The capture server and a small target run in-process on loopback, as in
``test_stack_mcp``. Only the model is a stand-in, played by fixed rules
(:class:`Judge`): first as a chat model object, then as an OpenAI-compatible
endpoint behind the real ``LLMFactory`` and the bridge's entry point.
"""

from __future__ import annotations

import asyncio
import html
import json
import re
import threading
from collections.abc import Iterator
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import pytest

pytest.importorskip("mcp")
from langchain_core.messages import AIMessage, BaseMessage, ToolMessage  # noqa: E402

from buggy import agent_bridge, agent_records, skeptic_llm  # noqa: E402
from buggy.capture import mcp_server as capture_server  # noqa: E402
from buggy.capture.gateway import Roots  # noqa: E402
from buggy.findings.grade import HOLD, SUBMIT  # noqa: E402
from buggy.findings.model import validate  # noqa: E402
from buggy.findings.store import FindingStore  # noqa: E402
from buggy.tools import stack_mcp  # noqa: E402

from .test_stack_mcp import STACK_TOKEN, _free_port, _Server  # noqa: E402

FINDING_ID = re.compile(r"^- (F-[0-9a-f]{12}):", re.MULTILINE)
CAPTURE_ID = re.compile(r"cap-[0-9a-f]{16}")
PAYLOAD = "<script>alert(1)</script>"


class _Target(BaseHTTPRequestHandler):
    """A search page that HTML-encodes what it reflects, and an order of another user."""

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        url = urlsplit(self.path)
        if url.path == "/search":
            query = parse_qs(url.query).get("q", [""])[0]
            body, kind = f"<p>No results for {html.escape(query)}</p>", "text/html"
        else:
            body, kind = json.dumps({"id": 1002, "owner": "bob", "card": "4242"}), "text/json"
        payload = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def _sent(url: str) -> str:
    sent = json.loads(asyncio.run(stack_mcp.http_send.ainvoke({"method": "GET", "url": url})))
    return sent["capture_id"]


def _verified(data: Path, vuln_class: str, title: str, url: str, cited: tuple[str, str]) -> str:
    """An agent-made finding the verifier passed: ``cited`` is its capture and what it shows."""
    capture_id, shown = cited
    finding = validate(
        {
            "engagement": "acme",
            "title": title,
            "class": vuln_class,
            "severity": "high",
            "endpoint": url,
            "method": "GET",
            "source": "claude-code",
            "remediation": "Check that the caller may see this data before returning it.",
            "assertions": [{"capture_id": capture_id, "expect": {"body_contains": shown}}],
        }
    )
    store = FindingStore(data / "findings.sqlite3")
    try:
        store.upsert(replace(finding, status="exploit_verified"), "test")
    finally:
        store.close()
    return finding.id


@pytest.fixture
def stack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    control, audit, data = tmp_path / "control", tmp_path / "audit", tmp_path / "data"
    (control / "acme").mkdir(parents=True)
    (control / "acme" / "roe.json").write_text(
        json.dumps({"machine_enforcement": {"mode": "enforce", "in_scope": ["127.0.0.1"]}})
    )
    monkeypatch.setenv("BUGGY_STACK_MCP_TOKEN", STACK_TOKEN)
    target = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    port = _free_port()
    roots = Roots(control=control, audit=audit, data=data, secrets=tmp_path / "secrets")
    server = _Server(capture_server.build_server(roots=roots, port=port), port)
    for name in ("recon", "scope", "browser"):
        monkeypatch.delenv(stack_mcp.SERVER_ENV[name], raising=False)
    monkeypatch.setenv(stack_mcp.SERVER_ENV["capture"], f"http://127.0.0.1:{port}/mcp")
    monkeypatch.setenv("BUGGY_ENGAGEMENT_ID", "acme")
    monkeypatch.setenv("BUGGY_ACTOR", agent_bridge.LLM_SKEPTIC_ACTOR)
    base = f"http://127.0.0.1:{target.server_address[1]}"
    reflected = _sent(f"{base}/search?q={quote(PAYLOAD)}")
    leaked = _sent(f"{base}/api/orders/1002")
    yield {
        "control": control,
        "audit": audit,
        "xss": _verified(
            data, "xss", "Reflected XSS in q", f"{base}/search", (reflected, "alert(1)")
        ),
        "idor": _verified(
            data,
            "access_control",
            "Alice reads order 1002",
            f"{base}/api/orders/1002",
            (leaked, "bob"),
        ),
    }
    server.stop()
    target.shutdown()
    target.server_close()


Step = list[tuple[str, str, dict[str, str]]] | str


def judge(brief: str, answers: dict[str, str], turn: int) -> Step:
    """The model, played by rules: read each finding, open the capture it cites, call an
    HTML-encoded reflection a false positive (audit point 3) and let anything else stand.

    Returns this turn's tool calls ``(name, call id, args)`` or the final text.
    """
    found = FINDING_ID.findall(brief)
    if turn == 0:
        return [("finding_get", f"get-{f}", {"finding_id": f}) for f in found]
    cited = {f: CAPTURE_ID.findall(answers[f"get-{f}"])[0] for f in found}
    if turn == 1:
        return [("http_capture", f"cap-{f}", {"capture_id": cited[f]}) for f in found]
    if turn > 2:
        return "\n".join(f"{f}: judged" for f in found)
    calls = []
    for f in found:
        encoded = html.escape(PAYLOAD) in answers[f"cap-{f}"]
        verdict = "false_positive" if encoded else "stands"
        reason = f"{cited[f]} shows the payload HTML-encoded" if encoded else cited[f]
        calls.append(
            (
                "finding_challenge",
                f"judge-{f}",
                {"finding_id": f, "verdict": verdict, "reason": reason},
            )
        )
    return calls


class ChatJudge:
    """:func:`judge` as a LangChain chat model."""

    def bind_tools(self, _tools: list[dict]) -> ChatJudge:
        return self

    async def ainvoke(self, messages: list[BaseMessage]) -> AIMessage:
        answers = {m.tool_call_id: str(m.content) for m in messages if isinstance(m, ToolMessage)}
        turn = sum(isinstance(m, AIMessage) for m in messages)
        step = judge(str(messages[0].content), answers, turn)
        if isinstance(step, str):
            return AIMessage(content=step)
        calls = [{"name": name, "id": call_id, "args": args} for name, call_id, args in step]
        return AIMessage(content="", tool_calls=calls)


class _OpenAIJudge(BaseHTTPRequestHandler):
    """:func:`judge` behind an OpenAI-compatible chat completions endpoint, as LiteLLM serves."""

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        messages = request["messages"]
        answers = {m["tool_call_id"]: m["content"] for m in messages if m["role"] == "tool"}
        turn = sum(m["role"] == "assistant" for m in messages)
        step = judge(messages[0]["content"], answers, turn)
        message: dict[str, Any] = {"role": "assistant", "content": step}
        finish = "stop"
        if not isinstance(step, str):
            message["content"], finish = None, "tool_calls"
            message["tool_calls"] = [
                {
                    "index": index,
                    "id": call_id,
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(args)},
                }
                for index, (name, call_id, args) in enumerate(step)
            ]
        usage = {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110}
        head = {"id": "stub", "created": 0, "model": request["model"]}
        if request.get("stream"):
            chunks = [
                {"choices": [{"index": 0, "delta": message, "finish_reason": None}]},
                {"choices": [{"index": 0, "delta": {}, "finish_reason": finish}]},
                {"choices": [], "usage": usage},
            ]
            lines = [json.dumps({**head, "object": "chat.completion.chunk", **c}) for c in chunks]
            body, kind = (
                "".join(f"data: {line}\n\n" for line in [*lines, "[DONE]"]),
                "text/event-stream",
            )
        else:
            choice = {"index": 0, "message": message, "finish_reason": finish}
            reply = {**head, "object": "chat.completion", "choices": [choice], "usage": usage}
            body, kind = json.dumps(reply), "application/json"
        payload = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def _decisions(stack: dict[str, Any]) -> dict[str, str]:
    out = {}
    for name in ("xss", "idor"):
        graded = json.loads(
            asyncio.run(stack_mcp.finding_grade.ainvoke({"finding_id": stack[name]}))
        )
        out[name] = graded["grade"]["decision"]
    return out


def test_the_disprover_holds_the_false_positive_and_leaves_the_true_finding(stack) -> None:
    records = agent_records.RunRecords(
        stack["audit"], "acme", run_id="sk1", session="s1", role=agent_bridge.SKEPTIC
    )
    bridge = agent_bridge.Bridge(
        "acme", stack["control"], role=agent_bridge.SKEPTIC, records=records, max_calls=30
    )
    outcome = skeptic_llm.Outcome()
    asyncio.run(skeptic_llm.run(bridge, ChatJudge(), outcome))
    assert outcome.reason == "completed"
    assert _decisions(stack) == {"xss": HOLD, "idor": SUBMIT}


def test_the_bridge_entry_point_runs_the_disprover_on_a_litellm_model(
    stack, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    model = ThreadingHTTPServer(("127.0.0.1", 0), _OpenAIJudge)
    threading.Thread(target=model.serve_forever, daemon=True).start()
    monkeypatch.setenv("BUGGY_LLM__PROXY_URL", f"http://127.0.0.1:{model.server_address[1]}")
    monkeypatch.setenv(f"BUGGY_MODEL_{skeptic_llm.MODEL_ROLE.upper()}", "unset-by-test")
    monkeypatch.setattr("os.dup2", lambda *_a: None)
    try:
        code = agent_bridge.main(
            [
                "--engagement",
                "acme",
                "--control-root",
                str(stack["control"]),
                "--audit-root",
                str(stack["audit"]),
                "--role",
                "skeptic",
                "--llm",
                "--model",
                "openai/stub-judge",
            ]
        )
    finally:
        model.shutdown()
        model.server_close()
    session = json.loads(capfd.readouterr().out.strip().splitlines()[-1])
    assert code == 0 and session["terminal_reason"] == "completed"
    assert session["num_turns"] == 4 and session["usage"]["input_tokens"] == 400
    assert _decisions(stack) == {"xss": HOLD, "idor": SUBMIT}
