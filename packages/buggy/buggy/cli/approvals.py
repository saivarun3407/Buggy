"""``buggy-cli approvals`` — answer the agent's approval requests.

Requests are written by the langgraph process to
``<audit-root>/<engagement>/approvals/requests.jsonl``. Decisions are read
from ``<control-root>/<engagement>/approvals/decisions.jsonl``, a file only the
operator can write. An unanswered request times out to *deny*.

    buggy-cli approvals list  <engagement>
    buggy-cli approvals allow <engagement> <request-id> [--note "..."]
    buggy-cli approvals deny  <engagement> <request-id> [--note "..."]
    buggy-cli approvals allow-class  <engagement> <capability> [--identity NAME] [--note "..."]
    buggy-cli approvals revoke-class <engagement> <rule-id>

``allow-class`` writes a standing rule instead of answering one request. The
capability is a probe or recipe label prefix (``numeric_boundary``, ``xss_``,
``recipe:checkout``), which covers whole runs, or a state-changing method with
an optional URL prefix (``POST``, ``"POST https://app.test/api"``), which
covers single requests. A rule covers only actions sent as ``--identity``
(none when it is left out) and lasts until ``revoke-class``.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from buggy.capture.gateway import CapabilityError, CapabilityRule, capability_rules
from buggy.capture.probes import REGISTRY
from buggy.cli import _paths

EXIT_OK = 0
EXIT_CONFIG = 2


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="buggy-cli approvals", description=(__doc__ or "").split("\n\n")[0]
    )
    p.add_argument("--control-root", type=Path, default=None)
    p.add_argument("--audit-root", type=Path, default=None)
    sub = p.add_subparsers(dest="command", required=True)
    ls = sub.add_parser("list", help="Show requests that have no decision yet.")
    ls.add_argument("engagement")
    ls.add_argument("--all", action="store_true", help="Include decided requests.")
    ls.add_argument("--json", action="store_true")
    for name in ("allow", "deny"):
        s = sub.add_parser(name, help=f"Record a {name} decision.")
        s.add_argument("engagement")
        s.add_argument("request_id")
        s.add_argument("--note", default="")
    allow_class = sub.add_parser("allow-class", help="Allow a class of actions as one identity.")
    allow_class.add_argument("engagement")
    allow_class.add_argument("capability")
    allow_class.add_argument("--identity", default="")
    allow_class.add_argument("--note", default="")
    revoke = sub.add_parser("revoke-class", help="Withdraw a rule allow-class wrote.")
    revoke.add_argument("engagement")
    revoke.add_argument("rule_id")
    return p


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            for raw in handle:
                line = raw.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    rows.append(obj)
    except FileNotFoundError:
        pass
    return rows


def paths_for(control: Path, audit: Path, slug: str) -> tuple[Path, Path]:
    return (
        audit / slug / "approvals" / "requests.jsonl",
        control / slug / "approvals" / "decisions.jsonl",
    )


def pending(requests_path: Path, decisions_path: Path) -> list[dict[str, Any]]:
    decided = {str(d.get("request_id")) for d in _read_jsonl(decisions_path)}
    return [r for r in _read_jsonl(requests_path) if str(r.get("request_id")) not in decided]


def record_decision(
    decisions_path: Path, request_id: str, action: str, *, note: str = "", operator: str = ""
) -> dict[str, Any]:
    record = {
        "kind": "approval_decision",
        "request_id": request_id,
        "action": action,
        "operator": operator or getpass.getuser(),
        "operator_note": note,
        "decided_at": time.time(),
    }
    _append(decisions_path, record)
    return record


def record_capability(
    decisions_path: Path,
    capability: str,
    *,
    identity: str = "",
    note: str = "",
    operator: str = "",
) -> dict[str, Any]:
    """Write a standing rule, or raise :class:`CapabilityError` when it would match nothing."""
    rule = CapabilityRule.parse(f"cap-{uuid.uuid4().hex[:12]}", capability, identity)
    if not rule.method and not (
        rule.prefix.startswith("recipe:") or any(n.startswith(rule.prefix) for n in REGISTRY)
    ):
        raise CapabilityError(
            f"{rule.prefix!r} names no probe ({', '.join(sorted(REGISTRY))}) and no recipe "
            "(recipe:<name>)"
        )
    record = {
        "kind": "capability_rule",
        "rule_id": rule.rule_id,
        "capability": rule.capability,
        "identity": identity,
        "operator": operator or getpass.getuser(),
        "operator_note": note,
        "decided_at": time.time(),
    }
    _append(decisions_path, record)
    return record


def revoke_capability(decisions_path: Path, rule_id: str, *, operator: str = "") -> dict[str, Any]:
    record = {
        "kind": "capability_revoke",
        "rule_id": rule_id,
        "operator": operator or getpass.getuser(),
        "decided_at": time.time(),
    }
    _append(decisions_path, record)
    return record


def _append(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    control = _paths.control_root(args.control_root)
    audit = _paths.audit_root(args.audit_root)
    requests_path, decisions_path = paths_for(control, audit, args.engagement)

    if args.command == "list":
        rows = _read_jsonl(requests_path) if args.all else pending(requests_path, decisions_path)
        if args.json:
            print(json.dumps(rows, indent=2))
            return EXIT_OK
        if not rows:
            print("no pending approval requests")
        for row in rows:
            print(
                f"{row.get('request_id')}  tool={row.get('tool_name')}  agent={row.get('agent_name')}"
            )
            print(f"    reason: {row.get('reason')}")
            print(f"    args:   {json.dumps(row.get('tool_args_redacted'))[:400]}")
        for rule in capability_rules(decisions_path):
            who = rule.identity or "no identity"
            print(f"{rule.rule_id}  allow-class {rule.capability!r} as {who}")
        return EXIT_OK

    if args.command == "allow-class":
        try:
            record = record_capability(
                decisions_path, args.capability, identity=args.identity, note=args.note
            )
        except CapabilityError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_CONFIG
        print(f"rule {record['rule_id']} recorded in {decisions_path}")
        return EXIT_OK

    if args.command == "revoke-class":
        if args.rule_id not in {r.rule_id for r in capability_rules(decisions_path)}:
            print(f"error: no active rule {args.rule_id!r} in {decisions_path}", file=sys.stderr)
            return EXIT_CONFIG
        revoke_capability(decisions_path, args.rule_id)
        print(f"rule {args.rule_id} revoked in {decisions_path}")
        return EXIT_OK

    known = {str(r.get("request_id")) for r in _read_jsonl(requests_path)}
    if args.request_id not in known:
        print(f"error: no request {args.request_id!r} in {requests_path}", file=sys.stderr)
        return EXIT_CONFIG
    record = record_decision(decisions_path, args.request_id, args.command, note=args.note)
    print(f"{record['action']} recorded for {record['request_id']} in {decisions_path}")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
