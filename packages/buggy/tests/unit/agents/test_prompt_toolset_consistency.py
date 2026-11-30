"""Every stack MCP tool a built-in prompt names must exist in that role's toolset.

A prompt that tells an agent to call a tool its role does not receive (a reader
told to ``probe_run``, a tester told a renamed tool) wastes the agent's turn on
a call that cannot resolve. The real per-role toolset is ``stack_mcp_tools_for``;
this test holds every prompt to it so a tool rename or a role move fails here
instead of in a live engagement.
"""

from __future__ import annotations

import pytest

from buggy.agents.prompts import _OPERATIONAL_ROLES, load_prompt
from buggy.tools.stack_mcp import ALL_STACK_MCP_TOOLS, stack_mcp_tools_for

_MCP_TOOL_NAMES = {tool.name for tool in ALL_STACK_MCP_TOOLS}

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

#: The orchestrator writes its own report-tier findings files from the specialists'
#: results; every other role records findings only in the gateway's finding store.
_SPECIALISTS = sorted(set(_ROLE_PROMPTS) - {"buggy"})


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


@pytest.mark.parametrize("role", _SPECIALISTS)
def test_specialist_prompt_never_records_findings_as_files(role: str) -> None:
    # A specialist's findings/FIND-*.md file never reaches the verifier.
    prompt = load_prompt(role, shared=_ROLE_PROMPTS[role])
    assert "FIND-" not in prompt, f"{role} prompt tells the agent to write findings/FIND-*.md"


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
