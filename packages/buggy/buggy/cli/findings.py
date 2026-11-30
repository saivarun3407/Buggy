"""``buggy-cli findings`` — decisions that expire: what is due for review, and the operator's call.

    buggy-cli findings due <engagement> [--json]
    buggy-cli findings ruled-out <engagement> [--query WORDS] [--json]
    buggy-cli findings extend <engagement> <entry-id> [--days N] [--note TEXT]
    buggy-cli findings close <engagement> <entry-id> --note TEXT
    buggy-cli findings reopen <engagement> <entry-id> [--note TEXT]

A lead ruled out, and a finding graded ``hold`` or ``discard``, get a review
date (``BUGGY_REVIEW_DAYS``, default 30). Once it passes, the lead goes back to
the agents' queue and the decision is listed here and in the report. The
operator then extends it (a new review date), closes it (the decision stands
for good) or reopens it (the lead is back now).

Reaches the findings store through the capture MCP server
(``BUGGY_MCP_CAPTURE_URL``), the same source the Web UI and the launcher
read, so it works from the operator container, where the store itself is not
mounted. Nothing is sent to a target.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from typing import Any

from buggy.pipeline.mcp_client import call_mcp_sync

EXIT_OK = 0
EXIT_USAGE = 2


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="buggy-cli findings",
        description=(__doc__ or "").split("\n\n")[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = p.add_subparsers(dest="command", required=True)
    due = sub.add_parser("due", help="Decisions whose review date has passed.")
    due.add_argument("engagement")
    due.add_argument("--json", action="store_true", help="Print one JSON document.")
    ruled = sub.add_parser("ruled-out", help="Leads ruled out now, and recent failed attempts.")
    ruled.add_argument("engagement")
    ruled.add_argument("--query", default="", help="Words to look for (technique, URL, reason).")
    ruled.add_argument("--json", action="store_true", help="Print one JSON document.")
    for name, text in (
        ("extend", "Give a decision a new review date."),
        ("close", "Keep a decision for good: no more review."),
        ("reopen", "Lift a decision: the lead goes back to the queue now."),
    ):
        command = sub.add_parser(name, help=text)
        command.add_argument("engagement")
        command.add_argument("entry_id", help="The ledger entry, e.g. L-12.")
        command.add_argument("--note", default="", help="Why (kept with the entry).")
        if name == "extend":
            command.add_argument(
                "--days",
                type=float,
                default=None,
                help="Days from now (default: BUGGY_REVIEW_DAYS, else 30).",
            )
    return p


def _when(value: Any) -> str:
    if not value:
        return "-"
    return datetime.fromtimestamp(float(value), tz=UTC).strftime("%Y-%m-%d")


def _line(entry: dict[str, Any]) -> str:
    where = f"{entry['technique']} {entry['method']} {entry['endpoint']}".replace("  ", " ")
    if entry.get("parameter"):
        where += f" [{entry['parameter']}]"
    finding = f" {entry['finding_id']}" if entry.get("finding_id") else ""
    code = f" ({entry['code']})" if entry.get("code") else ""
    return (
        f"{entry['id']:<7} {entry['kind']:<9} {entry['reason']}{code}{finding}  {where}  "
        f"review {_when(entry.get('review_at'))}  — {entry.get('why') or ''}"
    )


def _failed(result: dict[str, Any]) -> bool:
    """A tool refusal (``status: refused``) or a transport error (``error``)."""
    return result.get("status") == "refused" or "error" in result


def _fail(result: dict[str, Any]) -> int:
    """Print a capture-server refusal or a transport error, and exit non-zero."""
    message = (
        result.get("detail")
        or result.get("error")
        or result.get("code")
        or "the capture server call failed"
    )
    print(f"findings: {message}", file=sys.stderr)
    return EXIT_USAGE


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code == 0 else EXIT_USAGE
    engagement = args.engagement
    if args.command == "due":
        result = call_mcp_sync("capture", "findings_due", {"engagement": engagement})
        if _failed(result):
            return _fail(result)
        rows = result.get("due") or []
        if args.json:
            print(json.dumps({"engagement": engagement, "due": rows}, indent=2))
        elif not rows:
            print(f"nothing is due for review in {engagement}")
        else:
            print(f"{len(rows)} decision(s) due for review in {engagement}:")
            for row in rows:
                print(_line(row))
        return EXIT_OK
    if args.command == "ruled-out":
        result = call_mcp_sync(
            "capture", "leads_ruled_out", {"engagement": engagement, "query": args.query}
        )
        if _failed(result):
            return _fail(result)
        if args.json:
            print(json.dumps(result, indent=2))
            return EXIT_OK
        print(f"ruled out ({result.get('ruled_out_total', 0)}):")
        for row in result.get("ruled_out") or []:
            print("  " + _line(row))
        print(f"failed attempts, nothing retired ({result.get('failed_attempts_total', 0)}):")
        for row in result.get("failed_attempts") or []:
            print("  " + _line(row))
        return EXIT_OK
    tool = {"extend": "ledger_extend", "close": "ledger_close", "reopen": "ledger_reopen"}[
        args.command
    ]
    payload: dict[str, Any] = {
        "engagement": engagement,
        "entry_id": args.entry_id,
        "note": args.note,
    }
    if args.command == "extend" and args.days is not None:
        payload["days"] = args.days
    result = call_mcp_sync("capture", tool, payload)
    if _failed(result):
        return _fail(result)
    entry = result.get("entry") or {}
    print(_line(entry) + f"  [{result.get('state') or entry.get('state') or ''}]")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
