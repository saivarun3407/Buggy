"""Every stack MCP tool a built-in prompt names must exist in that role's toolset.

A prompt that tells an agent to call a tool its role does not receive (a reader
told to ``probe_run``, a tester told a renamed tool) wastes the agent's turn on
a call that cannot resolve. The real per-role toolset is ``stack_mcp_tools_for``;
this test holds every prompt to it so a tool rename or a role move fails here
instead of in a live engagement.

Findings live only in the capture gateway's finding store, so no prompt or skill
tells an agent, the orchestrator included, to write or read ``findings/FIND-*.md``.
"""

from __future__ import annotations

import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

import buggy
from buggy.agents.bounty._common import build_bounty_tools
from buggy.agents.build import build_tools
from buggy.agents.prompts import _OPERATIONAL_ROLES, load_prompt
from buggy.tools.stack_mcp import ALL_STACK_MCP_TOOLS, stack_mcp_tools_for

_MCP_TOOL_NAMES = {tool.name for tool in ALL_STACK_MCP_TOOLS}
_SKILLS_ROOT = Path(buggy.__file__).resolve().parent / "skills"
#: How a prompt or skill points an agent at findings kept as files.
_FINDING_FILES = ("FIND-", "findings/")

#: role -> the shared fragments the agent factory passes to load_prompt, so the
#: assembled prompt this test reads matches what the agent actually runs.
_ROLE_PROMPTS: dict[str, list[str]] = {
    "buggy": [],
    "recon": ["bash"],
    "exploit": ["bash"],
    "analyst": ["bash"],
    "api_security": ["bash", "bounty_workflow"],
    "authn_session": ["bash", "bounty_workflow"],
    "business_logic": ["bash", "bounty_workflow"],
    "clientside_security": ["bash", "bounty_workflow"],
    "graphql_security": ["bash", "bounty_workflow"],
    "llm_security": ["bash", "bounty_workflow"],
    "secrets_cicd": ["bash", "bounty_workflow"],
    "ssrf_cloud": ["bash", "bounty_workflow"],
    "asvs": ["bash", "bounty_workflow"],
    "scout": ["bash", "bounty_workflow"],
    "mitre_attack": ["bash", "bounty_workflow"],
}

_SPECIALISTS = sorted(set(_ROLE_PROMPTS) - {"buggy"})
_STANDARD_SPECIALISTS = {"recon", "exploit", "analyst"}

#: Tools the orchestrator names only for a specialist's dispatch prompt; it never calls them.
_HANDED_TO_SPECIALISTS = {"api_parse_openapi", "cve_lookup", "cve_poc_lookup", "sast_scan_all"}


def _names_tool(prompt: str, name: str) -> bool:
    """Whether the prompt refers to ``name`` as a tool (back-ticked or a call)."""
    return f"`{name}`" in prompt or f"{name}(" in prompt


@pytest.fixture
def _servers_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    # stack_mcp_tools_for returns a server's tools only when its URL is set; the
    # value is never dialed here, it just marks the server present.
    for var in (
        "BUGGY_MCP_RECON_URL",
        "BUGGY_MCP_CAPTURE_URL",
        "BUGGY_MCP_SCOPE_URL",
        "BUGGY_MCP_BROWSER_URL",
    ):
        monkeypatch.setenv(var, "http://stack.invalid:0")


def _toolset(role: str, monkeypatch: pytest.MonkeyPatch) -> set[str]:
    """The tool names ``role``'s factory builds, middleware tools aside."""
    # Keeps a first import of an agent module from compiling its module-level graph.
    monkeypatch.setenv("BUGGY_PLUGINS", "toolset-test-only")
    if role == "buggy":
        module = importlib.import_module("buggy.agents.standard.buggy")
        monkeypatch.setattr(
            module, "create_agent", lambda *_a, **kw: SimpleNamespace(with_config=lambda _c: kw)
        )
        built = module.create_buggy_agent(
            llm=object(), fallback_models=[], subagents=[], middleware=[], system_prompt="-"
        )
        return {tool.name for tool in built["tools"]}
    if role in _STANDARD_SPECIALISTS:
        module = importlib.import_module(f"buggy.agents.standard.{role}")
        return {tool.name for tool in build_tools(role=role, standard_tools=module._STANDARD_TOOLS)}
    module = importlib.import_module(f"buggy.agents.bounty.{role}")
    return {tool.name for tool in build_bounty_tools(role, module._DOMAIN_TOOLS)}


def test_orchestrator_prompt_names_only_tools_it_holds(
    _servers_configured: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    specialists = {role: _toolset(role, monkeypatch) for role in _SPECIALISTS}
    held = _toolset("buggy", monkeypatch)
    prompt = load_prompt("buggy")
    known = held.union(*specialists.values())
    named = {name for name in known if _names_tool(prompt, name)}
    unheld = named - held - _HANDED_TO_SPECIALISTS
    assert not unheld, f"buggy prompt names tools the orchestrator does not hold: {sorted(unheld)}"
    orphaned = {name for name in _HANDED_TO_SPECIALISTS if name not in known - held}
    assert not orphaned, f"no specialist holds the tools handed to it: {sorted(orphaned)}"


@pytest.mark.parametrize("role", sorted(_ROLE_PROMPTS))
def test_prompt_only_names_mcp_tools_the_role_receives(
    role: str, _servers_configured: None
) -> None:
    prompt = load_prompt(role, shared=_ROLE_PROMPTS[role])
    available = {tool.name for tool in stack_mcp_tools_for(role)}
    named = {name for name in _MCP_TOOL_NAMES if _names_tool(prompt, name)}
    missing = named - available
    assert not missing, (
        f"{role} prompt names MCP tools its role does not receive: {sorted(missing)}"
    )


@pytest.mark.parametrize("role", sorted(_ROLE_PROMPTS))
def test_prompt_never_records_findings_as_files(role: str) -> None:
    # A findings/FIND-*.md file never reaches the verifier, the grader or the report.
    prompt = load_prompt(role, shared=_ROLE_PROMPTS[role])
    named = [marker for marker in _FINDING_FILES if marker in prompt]
    assert not named, f"{role} prompt points the agent at findings files: {named}"


@pytest.mark.parametrize(
    "skill",
    sorted(_SKILLS_ROOT.rglob("SKILL.md")),
    ids=lambda path: str(path.parent.relative_to(_SKILLS_ROOT)),
)
def test_skill_never_records_findings_as_files(skill: Path) -> None:
    text = skill.read_text(encoding="utf-8")
    named = [marker for marker in _FINDING_FILES if marker in text]
    assert not named, f"{skill} points the agent at findings files: {named}"


@pytest.mark.parametrize("role", sorted(_OPERATIONAL_ROLES))
def test_operational_prompt_names_the_finding_path_its_toolset_supports(
    role: str, _servers_configured: None
) -> None:
    prompt = load_prompt(role, shared=_ROLE_PROMPTS[role])
    available = {tool.name for tool in stack_mcp_tools_for(role)}
    if "finding_submit" in available:
        path = {"finding_submit", "finding_verify", "finding_grade"}
    else:
        path = {"fact_add", "intent_open"}
    missing = {name for name in path if not _names_tool(prompt, name)}
    assert not missing, f"{role} prompt never names how its role records a finding: {missing}"


@pytest.mark.parametrize("role", _SPECIALISTS)
def test_specialist_prompt_says_when_bash_reaches_the_target(role: str) -> None:
    # Every specialist has bash; on a blocked sandbox the egress guard drops what it sends.
    prompt = load_prompt(role, shared=_ROLE_PROMPTS[role])
    assert "sandbox_network" in prompt, f"{role} prompt never says when bash reaches the target"
