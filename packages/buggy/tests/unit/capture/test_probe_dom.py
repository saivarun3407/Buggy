"""``xss_dom``, with the scoped browser replaced at its network edge.

The stand-in page writes the ``q`` parameter into its DOM through a sink. Markup
only turns into elements through an HTML sink, and only an event-handler
attribute of a parsed element calls anything, so the probe is judged on what
the sink does with the characters, never on its own strings. A real Chromium
runs the same checks in ``tests/unit/scoped_browser/test_checks.py``.
"""

from __future__ import annotations

import base64
import html
import json
import re
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from buggy.capture import browser
from buggy.capture.gateway import CaptureGateway, Roots
from buggy.capture.mcp_server import CaptureTools
from buggy.capture.probes import run_probe
from buggy.capture.workbench import Workbench

PAGE = "https://app.acme.test/search"
SCOPE = {"machine_enforcement": {"mode": "enforce", "in_scope": ["app.acme.test"]}}
SHELL = "<!doctype html><html><body><div id=out></div><script src=/app.js></script></body></html>"
_INCLUDES = re.compile(r'^document\.documentElement\.outerHTML\.includes\((".*")\)$')
_CALL = re.compile(re.escape(browser.HOOK) + r"\('([^']*)'\)")


class _Elements(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.calls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name.startswith("on") and value:
                self.calls += _CALL.findall(value)


def innerhtml(value: str) -> str:
    return value


def textcontent(value: str) -> str:
    return html.escape(value)


class Page:
    """A page whose script writes ``q`` into the DOM through ``sink``."""

    def __init__(self, sink: Callable[[str], str], *, status: int = 200, echo: bool = False):
        self.sink, self.status, self.echo = sink, status, echo
        self.plans: list[dict] = []

    def __call__(self, tool: str, arguments: dict) -> dict:
        assert (tool, arguments["engagement"]) == ("browser_check", "acme")
        plan = json.loads(arguments["plan_json"])
        self.plans.append(plan)
        return {"runs": [self.load(run) for run in plan["runs"]]}

    def load(self, run: dict) -> dict:
        query = urlsplit(run["url"]).query
        value = parse_qs(query).get("q", [""])[0]
        served = SHELL.replace(
            "<div id=out>", f"<div id=out>{value}" if self.echo else "<div id=out>"
        )
        dom = served.replace("<div id=out>", f"<div id=out>{self.sink(value)}")
        parser = _Elements()
        parser.feed(dom)
        values = {}
        for expression in run["expressions"]:
            found = _INCLUDES.match(expression)
            assert found is not None
            needle = json.loads(found.group(1))
            values[expression] = {"value": needle in dom}
        return {
            "label": run["label"],
            "url": run["url"],
            "status": self.status,
            "error": "",
            "hits": parser.calls,
            "dialogs": [],
            "values": values,
            "exchanges": [
                {
                    "method": "GET",
                    "url": run["url"],
                    "resource": "document",
                    "request_headers": {},
                    "request_body": "",
                    "status": self.status,
                    "response_headers": {"content-type": "text/html"},
                    "response_body": base64.b64encode(served.encode()).decode(),
                    "error": "",
                }
            ],
        }


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    roots = Roots(tmp_path / "control", tmp_path / "audit", tmp_path / "data", tmp_path / "secrets")
    (roots.control / "acme").mkdir(parents=True)
    (roots.control / "acme" / "roe.json").write_text(json.dumps(SCOPE))
    gateway = CaptureGateway(roots, sleep=lambda _s: None)

    def use(page: Page) -> Page:
        monkeypatch.setattr(browser, "_over_mcp", page)
        return page

    yield SimpleNamespace(gateway=gateway, use=use)
    gateway.store.close()


def _run(env, **params) -> dict:
    return run_probe(env.gateway, "acme", "xss_dom", {"url": PAGE, "parameter": "q", **params})


def test_a_payload_written_through_an_html_sink_runs_and_is_reported(env) -> None:
    env.use(Page(innerhtml))
    result = _run(env)
    assert result["vulnerable"] is True, result
    assert result["details"]["ran"] == ["html", "attribute"]
    assert result["details"]["server_returned_payload"] is False
    assert len(result["evidence_capture_ids"]) == 3  # the control and the two that ran


def test_a_text_sink_shows_the_value_but_runs_nothing(env) -> None:
    env.use(Page(textcontent))
    result = _run(env)
    assert result["vulnerable"] is False, result
    assert result["details"]["reaches_page"] is True


def test_a_control_page_that_does_not_load_decides_nothing(env) -> None:
    env.use(Page(innerhtml, status=500))
    result = _run(env)
    assert result["vulnerable"] is None and "did not load" in result["summary"]


def test_a_payload_the_server_returns_is_reported_as_returned_by_the_server(env) -> None:
    env.use(Page(lambda _value: "", echo=True))
    result = _run(env)
    assert result["vulnerable"] is True and result["details"]["server_returned_payload"] is True


def test_a_browser_that_cannot_run_the_check_is_a_refusal_not_a_verdict(env) -> None:
    env.use(lambda _tool, _arguments: {"error": "browser server call failed: ConnectError"})
    result = _run(env)
    assert result["code"] == "BROWSER_FAILED" and "vulnerable" not in result


def test_a_dom_xss_finding_is_queued_and_re_proved_by_finding_verify(env) -> None:
    page = env.use(Page(innerhtml))
    tools = CaptureTools(env.gateway, None, "acme")
    bench = Workbench(env.gateway, None, tools._engagement)  # noqa: SLF001
    tools.workbench = bench
    try:
        result = tools.probe_run("acme", "xss_dom", json.dumps({"url": PAGE, "parameter": "q"}))
        finding_id = result["finding_id"]
        outcome = bench.finding_verify("acme", finding_id)
        assert outcome["finding"]["status"] == "exploit_verified", outcome
        assert len(page.plans) == 2  # the probe ran again, with fresh markers
        assert outcome["verification"]["assertions"][0]["method"] == "probe_rerun"
    finally:
        bench.close()


def test_a_fixed_page_leaves_the_finding_unverified(env) -> None:
    page = env.use(Page(innerhtml))
    tools = CaptureTools(env.gateway, None, "acme")
    bench = Workbench(env.gateway, None, tools._engagement)  # noqa: SLF001
    tools.workbench = bench
    try:
        result = tools.probe_run("acme", "xss_dom", json.dumps({"url": PAGE, "parameter": "q"}))
        page.sink = textcontent
        outcome = bench.finding_verify("acme", result["finding_id"])
        assert outcome["finding"]["status"] == "inconclusive", outcome
    finally:
        bench.close()


@pytest.mark.parametrize(
    ("params", "message"),
    [
        ({"location": "path"}, "location must be one of"),
        ({"parameter": ""}, "parameter is required"),
        ({"url": "file:///etc/passwd"}, "absolute http(s) URL"),
    ],
)
def test_bad_parameters_are_named_and_nothing_is_loaded(env, params, message) -> None:
    page = env.use(Page(innerhtml))
    result = _run(env, **params)
    assert result["status"] == "error" and message in result["detail"] and page.plans == []
