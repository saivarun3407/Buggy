"""LangChain @tool wrappers for the reporting package.

The reporting tools read the engagement KG that ``KGMiddleware`` and
``kg_record`` / ``kg_ingest`` write to (the post-#545 backend) — they
no longer use the legacy ``tools/research/_state`` shim. The
engagement label is resolved from the ``EngagementContextMiddleware``
contextvar; if it is not set (e.g. agent invoked outside the standard
middleware stack), every report tool returns the structure for an
empty graph and the agent can recover.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from langchain_core.tools import tool

from buggy.program.gate import MIN_REMEDIATION_CHARS, Verifier, finding_errors, report_release
from buggy.program.record import load_program
from buggy.tools.proxy.tools import CaidoClient, CaidoError
from buggy.tools.reporting.bugcrowd import render_bugcrowd_csv
from buggy.tools.reporting.corroboration_gate import CorroborationProvider, corroboration_verdict
from buggy.tools.reporting.executive import render_executive_summary
from buggy.tools.reporting.hackerone import render_hackerone_markdown
from buggy.tools.reporting.kg_adapter import (
    canonical_finding_key,
    is_publishable_node,
    load_corroboration_inputs,
    load_engagement_graph,
    persist_candidate_node,
    persist_closure_state,
    publish_finding_node,
)
from buggy.tools.reporting.proof_gate import (
    LIVE_EVIDENCE_REQUIRED_ERROR,
    GateResult,
    proof_gate_strict,
    verify_finding,
)
from buggy.tools.reporting.sarif import render_sarif
from buggy.tools.reporting.timeline import extract_timeline
from buggy.tools.stack_mcp import call_mcp_sync
from buggy_core.types.kg import KnowledgeGraph, NodeKind
from buggy_core.utils.engagement_scope import get_active_engagement
from buggy_core.utils.env import env_flag


def _load() -> tuple[KnowledgeGraph, None]:
    """Load the engagement KG for reporting.

    Reads the engagement label from the contextvar
    (``EngagementContextMiddleware`` sets it for every tool dispatch).
    Returns an empty graph when no engagement is active so the renderer
    sees a well-formed (but empty) shape.

    Kept under this name so the existing ``mock.patch(
    "buggy.tools.reporting.tools._load", ...)`` test surface
    continues to work — only the implementation changed.
    """
    engagement = get_active_engagement()
    if not engagement:
        return KnowledgeGraph(), None
    return load_engagement_graph(engagement), None


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


# ── bounty-program rules (buggy.program) ─────────────────────────────


def _control_root() -> Path:
    return Path(os.environ.get("BUGGY_CONTROL_ROOT") or "/control")


def _audit_root() -> Path:
    return Path(os.environ.get("BUGGY_AUDIT_ROOT") or "/audit")


def _active_program() -> tuple[str, dict[str, Any] | None]:
    """``(engagement, program record)``; the record is ``None`` off-program."""
    engagement = get_active_engagement() or ""
    if not engagement:
        return "", None
    return engagement, load_program(_control_root(), engagement)


_SAFE_REPLAY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def gateway_verifier(engagement: str) -> Verifier:
    """Verify a cited capture against the evidence gateway.

    The capture must exist for this engagement, target the cited host, and be
    in the enforced scope. A request that cannot change state is also re-sent
    once and must give the same status. A state-changing request is not
    re-sent automatically: replaying it is the operator's decision.
    """

    def verify(capture_id: str, target: str) -> dict[str, Any]:
        checked = call_mcp_sync(
            "capture",
            "capture_verify",
            {"engagement": engagement, "capture_id": capture_id, "expect_host": target},
        )
        if checked.get("error"):
            return {"valid": False, "reason": f"evidence gateway unavailable: {checked['error']}"}
        if not checked.get("valid"):
            return {"valid": False, "reason": str(checked.get("reason") or "did not verify")}
        method = str((checked.get("capture") or {}).get("method") or "").upper()
        if method not in _SAFE_REPLAY_METHODS:
            return {"valid": True, "method": method, "reproduced": None}
        replay = call_mcp_sync(
            "capture", "http_replay", {"engagement": engagement, "capture_id": capture_id}
        )
        if replay.get("error") or replay.get("status") == "refused":
            detail = replay.get("error") or replay.get("detail") or replay.get("code")
            return {"valid": True, "method": method, "reproduced": False, "reason": str(detail)}
        return {
            "valid": True,
            "method": method,
            "reproduced": bool(replay.get("reproduced")),
            "reason": "" if replay.get("reproduced") else "status changed on replay",
        }

    return verify


def _verified_capture_ids(
    finding: dict[str, Any], engagement: str, verifier: Verifier | None = None
) -> list[str]:
    """The finding's cited capture ids that the evidence gateway confirms.

    A capture confirmed here is live proof on any engagement, program or not:
    capture-mcp recorded it against the target and, for a safe method, re-sent it
    to the same result (the independent re-check ``finding_verify`` runs). An id
    that does not verify is dropped, not fatal, so a finding may still rely on an
    ``http_exchange_ids`` proxy id instead.
    """
    verify = verifier or gateway_verifier(engagement)
    target = str(finding.get("target") or "")
    confirmed: list[str] = []
    for capture_id in finding.get("capture_ids") or []:
        cid = str(capture_id).strip()
        if not cid:
            continue
        result = verify(cid, target)
        if result.get("valid") and result.get("reproduced") is not False:
            confirmed.append(cid)
    return confirmed


def _unproven(node: Any) -> str | None:
    """Why a graph node may not be reported to a program, or ``None``.

    Only a finding recorded through ``report_record_finding`` carries verified
    capture ids and a remediation; a node written any other way does not, and
    is not reportable to a program however it is labelled.
    """
    props = getattr(node, "props", None) or {}
    if not [c for c in props.get("capture_ids") or [] if str(c).strip()]:
        return "no captured request (capture_ids)"
    if len(str(props.get("remediation") or "").strip()) < MIN_REMEDIATION_CHARS:
        return "no remediation"
    return None


def _release_gate(
    finding_id: str, report_text: str, *, kind: str, nodes: list[Any]
) -> dict[str, Any] | None:
    """``None`` when the report may be returned; otherwise the payload to return instead."""
    engagement, program = _active_program()
    if program is None:
        return None
    if program.get("_invalid"):
        return {"error": f"program record is unreadable: {program['_invalid']}"}
    missing = {
        str(getattr(node, "id", "?")): reason
        for node in nodes
        if (reason := _unproven(node)) is not None
    }
    if missing:
        return {
            "error": "not reportable to the program",
            "detail": (
                "Every reported finding needs a captured in-scope request and a remediation. "
                "Record it with report_record_finding(capture_ids=..., remediation=...)."
            ),
            "findings": dict(list(missing.items())[:20]),
        }
    release = report_release(
        _control_root(), _audit_root(), engagement, finding_id, report_text, kind=kind
    )
    if release.get("released"):
        return None
    return {"id": finding_id, **release}


@tool
def report_hackerone(finding_id: str) -> str:
    """Render a HackerOne-style markdown report for a finding or vulnerability node."""
    graph, _ = _load()
    node = graph.nodes.get(finding_id)
    if node is None:
        return _json({"error": f"no node {finding_id} in graph"})
    if not is_publishable_node(node):
        return _json({"error": f"node {finding_id} is not a confirmed, published finding"})
    md = render_hackerone_markdown(node, graph=graph)
    held = _release_gate(finding_id, md, kind="hackerone report", nodes=[node])
    if held is not None:
        return _json(held)
    return _json({"id": finding_id, "markdown": md})


@tool
def report_bugcrowd_csv(min_severity: str = "medium") -> str:
    """Render the current graph as a Bugcrowd CSV submission bundle."""
    graph, _ = _load()
    csv = render_bugcrowd_csv(graph, min_severity=min_severity)
    held = _release_gate(
        f"bugcrowd-csv-{min_severity}",
        csv,
        kind="bugcrowd submission bundle",
        nodes=[
            n
            for n in graph.nodes.values()
            if n.kind in (NodeKind.FINDING, NodeKind.VULNERABILITY) and is_publishable_node(n)
        ],
    )
    if held is not None:
        return _json(held)
    return _json({"rows": csv.count("\n") - 1, "csv": csv})


@tool
def report_executive(engagement_name: str = "Engagement") -> str:
    """Produce an engagement-level executive summary from the graph."""
    graph, _ = _load()
    md = render_executive_summary(graph, engagement_name=engagement_name)
    return _json({"markdown": md})


@tool
def report_timeline() -> str:
    """Extract a chronological timeline of graph events."""
    graph, _ = _load()
    events = extract_timeline(graph)
    return _json({"count": len(events), "events": [e.to_dict() for e in events]})


@tool
def report_sarif(engagement_id: str, output_path: str) -> str:
    """Render the engagement graph as SARIF v2.1.0 JSON for GitHub code scanning / DefectDojo / SARIF aggregators.

    Writes UTF-8 to ``output_path`` (parent directories are created) and
    returns a JSON summary with the engagement id, written path, byte
    count, and number of result entries emitted.
    """
    graph, _ = _load()
    sarif = render_sarif(graph, engagement_id=engagement_id)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(sarif, encoding="utf-8")
    payload = json.loads(sarif)
    results = payload["runs"][0]["results"]
    return _json(
        {
            "engagement_id": engagement_id,
            "path": str(path),
            "bytes": len(sarif.encode("utf-8")),
            "results": len(results),
        }
    )


def _new_caido_client() -> CaidoClient | None:
    """Build a proxy client for live-evidence verification.

    A construction failure is treated as "no client" — the proof gate then
    takes its fail-open path (keep cited ids with a warning) rather than
    rejecting, so a proxy that cannot even be constructed never silently
    deletes a real finding.
    """
    try:
        return CaidoClient()
    except Exception:  # noqa: BLE001 — degrade to fail-open
        return None


#: Env flag for the replay-artifact step (default on; ``=0`` disables).
FINDING_REPLAY_ENV = "BUGGY_FINDING_REPLAY"


def _mint_replays(
    client: CaidoClient | None,
    request_ids: list[str] | None,
    title: str,
) -> dict[str, Any] | None:
    """Replay each gate-verified evidence request once, as a review artifact.

    The human-in-the-loop lesson from fielded hackbots: verification lands
    hardest when the operator can open the *same proxy* and see the exact
    evidence request — not a re-keyed curl. ``caido requests repeat`` mints
    a Replay-tab entry per cited id; the resulting payload ids are stored
    on the finding so review is one click in the Caido UI.

    Best-effort in every dimension: a replay failure never touches the
    gate verdict (the finding was already proven against the *live*
    capture) — errors are recorded per entry and the finding still
    publishes. Disabled entirely via ``BUGGY_FINDING_REPLAY=0`` for
    deployments where re-firing evidence requests is undesirable; in that
    case the manual ``requests repeat <id>`` commands are still returned
    so the operator can mint the artifacts by hand.
    """
    ids = [rid for rid in (request_ids or []) if rid]
    if not ids:
        return None
    slug = re.sub(r"[^a-z0-9]+", "-", (title or "finding").lower()).strip("-") or "finding"
    replay: dict[str, Any] = {
        "name": f"finding::{slug}",
        "repeat_commands": [f"caido requests repeat {rid}" for rid in ids],
        "entries": [],
    }
    if client is None or not env_flag(FINDING_REPLAY_ENV, default=True):
        return replay
    for rid in ids:
        try:
            payload = client.repeat_request(rid)
        except CaidoError as exc:
            replay["entries"].append({"request_id": rid, "error": str(exc)[:200], "kind": exc.kind})
        except Exception as exc:  # noqa: BLE001 — artifact failure must not fail the finding
            replay["entries"].append({"request_id": rid, "error": str(exc)[:200]})
        else:
            replay["entries"].append({"request_id": rid, "replay": payload})
    return replay


#: Env flag for the corroboration gate (default on; ``=0`` disables it for the
#: source-only phase, where no independent validator runs).
CORROBORATION_REQUIRED_ENV = "BUGGY_CORROBORATION_REQUIRED"


def record_finding(
    finding: dict[str, Any],
    *,
    strict: bool,
    client: CaidoClient | None,
    corroboration_provider: CorroborationProvider = load_corroboration_inputs,
    created_by: str = "analyst",
    program_verifier: Verifier | None = None,
) -> dict[str, Any]:
    """Run a finding through the proof gate, then the corroboration gate, then publish it.

    Returns the agent-facing payload. Nothing reaches the KG unless both gates
    pass; a finding the corroboration gate holds or rules out comes back with
    its closure ``state`` and the ``reasons``.
    """
    # Bounty-program engagements: the evidence is a request captured by the
    # gateway against the in-scope target, and a remediation is mandatory.
    # This runs first and cannot be relaxed by the strictness flags below.
    program_engagement, program = _active_program()
    if program is not None:
        problems = finding_errors(
            finding, program, program_verifier or gateway_verifier(program_engagement)
        )
        if problems:
            return {"success": False, "error": "Program rules not met", "errors": problems}
        # finding_errors confirmed the cited captures against the in-scope target.
        captures_verified = True
    else:
        # Off-program a capture the evidence gateway confirms is the live proof;
        # Caido (http_exchange_ids) is not required when capture-mcp vouches for it.
        captures_verified = bool(
            _verified_capture_ids(finding, program_engagement, program_verifier)
        )

    result = verify_finding(finding, client=client, strict=strict)
    if not result.accepted and captures_verified:
        # The gateway capture is the live evidence; the proxy-id requirement is the
        # one check it replaces. Any other proof error still rejects the finding.
        remaining = [e for e in result.errors if e != LIVE_EVIDENCE_REQUIRED_ERROR]
        if not remaining:
            result = GateResult(accepted=True, http_exchange_ids=[], live_verified=True)
        else:
            return {"success": False, "error": "Validation failed", "errors": remaining}
    if not result.accepted:
        return {"success": False, "error": "Validation failed", "errors": result.errors}

    engagement = get_active_engagement() or ""
    candidate_id, candidate_persisted = persist_candidate_node(
        engagement,
        finding,
        created_by=created_by,
    )

    # On by default: the KG provider now reads real CORROBORATES / CONTRADICTS
    # edges, so a proven finding publishes only when independent sources
    # corroborate it and nothing contradicts it. BUGGY_CORROBORATION_REQUIRED=0
    # disables it for the source-only phase, where no independent validator runs.
    if env_flag(CORROBORATION_REQUIRED_ENV, default=True):
        corroborations, contradictions, evidence_resolves = corroboration_provider(
            canonical_finding_key(finding)
        )
        verdict = corroboration_verdict(
            proof_accepted=result.accepted,
            corroborations=corroborations,
            contradictions=contradictions,
            # A gateway-verified capture is capture-mcp's own independent re-check of
            # the live evidence against an immutable record, so it stands in for the
            # corroboration count and the evidence-resolves check. A contradiction
            # recorded against the finding still rules it out.
            evidence_resolves=evidence_resolves or captures_verified,
            min_independent=0 if captures_verified else 2,
        )
        if not verdict.published:
            persisted_state = persist_closure_state(
                engagement,
                canonical_finding_key(finding),
                state=verdict.state.value,
                reasons=verdict.reasons,
            )
            return {
                "success": False,
                "error": "Not published",
                "state": verdict.state.value,
                "reasons": verdict.reasons,
                "candidate_id": candidate_id,
                "persisted": candidate_persisted and persisted_state,
            }

    # Mint human-reviewable replay artifacts for live-verified evidence —
    # one Caido Replay entry per confirmed exchange id, so the operator
    # verifies in the same tool the agent worked in. Best-effort: replay
    # failures never affect the already-rendered gate verdict.
    replay = _mint_replays(client, result.http_exchange_ids, finding.get("title") or "")

    # Only the gate-approved, non-None fields are persisted. Verified ids
    # replace the raw input; the unverified-evidence flag rides along.
    node_fields = {k: v for k, v in finding.items() if v not in (None, "")}
    node_fields["http_exchange_ids"] = result.http_exchange_ids or []
    node_fields["evidence_unverified"] = result.evidence_unverified
    node_fields["live_verified"] = result.live_verified
    if replay:
        node_fields["replay"] = replay

    node_id, persisted = publish_finding_node(engagement, node_fields, created_by=created_by)

    payload: dict[str, Any] = {
        "success": True,
        "report_id": node_id,
        "severity": finding.get("severity"),
        "persisted": persisted,
        "evidence_unverified": result.evidence_unverified,
        "live_verified": result.live_verified,
    }
    if result.warning:
        payload["warning"] = result.warning
    if replay:
        payload["replay"] = replay
    if not persisted:
        payload.setdefault(
            "note", "finding accepted by the gate but not persisted (KG store unavailable)"
        )
    return payload


@tool
def report_record_finding(
    title: str,
    severity: str = "info",
    poc_script_code: str = "",
    poc_description: str = "",
    evidence: str = "",
    http_exchange_ids: list[str] | None = None,
    cvss_vector: str = "",
    target: str = "",
    summary: str = "",
    vuln_class: str = "",
    sink_demonstrated: str = "",
    analysis_only: bool = False,
    capture_ids: list[str] | None = None,
    remediation: str = "",
) -> str:
    """Record a vulnerability finding — gated by live-evidence proof, then independent corroboration.

    This is the proof gate: a finding is REJECTED (never written to the KG)
    unless it carries a working PoC (``poc_script_code``), a PoC description
    (``poc_description``), and concrete ``evidence``, AND cites live proof the
    gate confirms. Live proof is either a ``capture_ids`` entry the evidence
    gateway verifies (capture-mcp recorded it against ``target`` and re-sent a
    safe request to the same result) or an ``http_exchange_ids`` proxy id the
    live capture confirms. A capture the gateway vouches for needs no Caido
    proxy id. Fabricated findings whose evidence references requests that were
    never sent — or that cite no live request at all — are blocked here. An
    LLM / prompt-injection finding must also name the sink its injected
    instruction reached in ``sink_demonstrated``.

    Only a transport failure (CLI missing, timeout, connection refused) keeps
    the cited ids with an "unverified evidence" warning rather than rejecting —
    an unreachable proxy must never silently delete a real finding. An id the
    proxy reports absent, or answers for without confirming, is rejected.

    A proven finding is then published only when nothing contradicts it and an
    independent source backs it. A ``capture_ids`` entry the gateway verifies is
    that independent re-check (capture-mcp did not make the claim), so it
    publishes on its own; a finding proven only by a proxy id still needs two
    independent sources (distinct agent and tool family) to corroborate it.
    Otherwise it is held (``open_proof_gap``) or ruled out (``ruled_out``) and
    NOT published. ``BUGGY_CORROBORATION_REQUIRED=0`` disables this second gate.

    Strictness follows ``BUGGY_PROOF_GATE_STRICT`` (default strict → proof
    required). Set ``analysis_only=True`` to file a source/static finding
    without a live PoC; this is honoured only when the deployment has turned
    strict mode off (the source-only phase), otherwise proof is still required.

    Args:
        title: Specific finding title.
        severity: Qualitative severity band (info/low/medium/high/critical).
        poc_script_code: Working proof-of-concept exploit/payload.
        poc_description: Step-by-step reproduction (no code).
        evidence: Concrete proof (request/response excerpts, observed behavior).
        http_exchange_ids: Proxy request ids that prove this finding — copied
            from the live capture. Required unless ``analysis_only`` is honoured.
        cvss_vector: Optional CVSS 3.1 vector; validated by the spine scorer.
        target: Affected URL / domain / repository.
        summary: Optional short summary stored on the node.
        vuln_class: Vulnerability class (e.g. ``sqli``, ``xss``,
            ``prompt_injection``). LLM classes require ``sink_demonstrated``.
        sink_demonstrated: For an LLM / prompt-injection finding, the sink the
            injected instruction was shown to reach: ``email_send``,
            ``web_fetch``, ``markdown_image_load``, ``tool_call``, or
            ``file_access``.
        analysis_only: Request the proof-optional path (see strictness above).
        capture_ids: Evidence-gateway capture ids (from ``http_send`` /
            ``probe_run``) that demonstrate the issue. Required on a
            bounty-program engagement: each must verify against the in-scope
            ``target`` and, when it cannot change state, reproduce on replay.
        remediation: What the owner should change to fix the issue. Required
            on a bounty-program engagement.

    Returns:
        JSON. On publication: ``{success: true, report_id, severity,
        persisted, evidence_unverified, live_verified, warning?}``. On proof
        rejection: ``{success: false, error: "Validation failed", errors: [...]}``.
        When held or ruled out by corroboration: ``{success: false,
        error: "Not published", state, reasons: [...]}``.
    """
    env_strict = proof_gate_strict()
    # analysis-only is only permitted when the deployment is non-strict; in a
    # strict deployment the env flag wins and proof is still required.
    gate_strict = not (analysis_only and not env_strict)

    finding: dict[str, Any] = {
        "title": title,
        "severity": severity,
        "poc_script_code": poc_script_code,
        "poc_description": poc_description,
        "evidence": evidence,
        "http_exchange_ids": http_exchange_ids,
        "cvss_vector": cvss_vector,
        "target": target,
        "summary": summary,
        "vuln_class": vuln_class,
        "sink_demonstrated": sink_demonstrated,
        "capture_ids": capture_ids,
        "remediation": remediation,
    }
    return _json(record_finding(finding, strict=gate_strict, client=_new_caido_client()))


REPORTING_TOOLS = [
    report_hackerone,
    report_bugcrowd_csv,
    report_executive,
    report_timeline,
    report_sarif,
]

# The gated recording tool is exported separately rather than folded into
# REPORTING_TOOLS: that bundle is a render-only suite pinned by a wiring
# regression test (every member must reach the analyst agent). Agent wiring of
# the recorder is a follow-up outside the reporting path.
RECORDING_TOOLS = [report_record_finding]
