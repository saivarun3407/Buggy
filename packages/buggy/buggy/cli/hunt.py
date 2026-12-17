"""``buggy-cli hunt`` — give it a URL you are authorized to test; it does the rest.

    buggy-cli hunt https://app.example.com
    buggy-cli hunt app.example.com --include-subdomains
    buggy-cli hunt https://app.example.com --instruction "test accounts: a@x / b@x"

What happens, in order:

1. **Scope.** The enforced scope is written for exactly the hosts you named
   (``--include-subdomains`` adds every subdomain, ``--scope`` adds patterns).
   Enforce mode, a conservative rate limit, operator approval before any
   state-changing request, and no network path from the agent's shell to the
   target: requests go through the evidence gateway, where they are recorded.
2. **Recon.** The deterministic pipeline (pinned tools, no LLM) maps hosts,
   services, endpoints, API specifications and known issues.
3. **Report.** A recon report is written from those records, still with no
   LLM: known issues by severity with fixes, and what to test next.
4. **Agents.** With a model configured, the agents read the recon data, pick
   what to test, run the deterministic probes and chain what they find.
   Skipped with ``--no-agent`` or when no run can be started.

Nothing is sent to a host outside the scope, and nothing state-changing is
sent without your approval (``buggy-cli approvals list <engagement>``).

Running it again. With ``--engagement-name`` of an engagement that already
has an enforced scope, the scope this command line would write is compared
with the stored one. Equal: nothing is rewritten, nothing is asked, the run
continues from the recon that exists (``resuming <name>``). Different: the
difference is printed field by field and the stored scope is replaced only
after a confirmation (``--yes`` counts as one); otherwise the command stops
with exit code 2 and nothing on disk changes. ``--resume NAME`` takes the
targets and options from the stored scope, so it needs nothing else; options
given next to it replace the stored ones (and a changed scope is confirmed as
above).

Every run ends by writing ``<control>/<engagement>/hunt-result.json`` and by
exiting with a code a pipeline can gate on: see ``--help``.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from buggy.cli import _paths
from buggy.cli.engage import (
    _host_from_target,
    _load_scope_file,
    _split_patterns,
    _stream_kickoff,
    _validate_scope_entries,
    _write_plan_bundle,
)

EXIT_OK = 0
EXIT_CONFIG = 2
EXIT_INCOMPLETE = 3
#: The name this code had before the exit codes were documented.
EXIT_INTERNAL = EXIT_INCOMPLETE
EXIT_FINDINGS = 10

EXIT_CODES_HELP = """\
exit codes:
  0   the run is complete and nothing is at or above the --fail-on threshold
      (without --fail-on, findings never fail the run)
  10  the run is complete and something is at or above --fail-on: an
      exploit-verified finding, or with --fail-on-issues also a known issue
      from the recon report
  3   the run is incomplete: recon timed out or did not complete, the agent
      run failed, or the result file could not be written
  2   usage or configuration error, including a scope change that was not
      confirmed (nothing is changed on disk)

Every run that gets past the scope step writes
<control-root>/<engagement>/hunt-result.json with the same information.
"""

#: Most severe first; the order ``--fail-on`` thresholds are read in.
SEVERITIES = ("critical", "high", "medium", "low", "info")
#: A proven finding is reportable, and counts toward the ``--fail-on`` gate, when
#: the grader cleared it to submit or left it ungraded (grading off). Mirrors
#: ``buggy.findings.report``; held or discarded grades do not count.
REPORTABLE_GRADES = frozenset({"", "submit"})
RESULT_FILE = "hunt-result.json"
#: What the launcher's disprover pass did (``--finalize --disprover``): it judged the
#: agent-made findings, there were none, it could not run (no ``claude``), or it failed.
DISPROVER_STATES = ("ran", "nothing", "skipped", "failed")
#: The blocks of ``roe.json`` that decide what may be sent where. A re-run
#: whose blocks equal the stored ones is a resume; any difference needs a yes.
COMPARED_BLOCKS = ("machine_enforcement", "pipeline", "approvals", "network")
#: ``recon.state`` in the result file. A watched run is complete only as
#: ``completed``; ``timed_out`` and any other final status (``failed``,
#: ``interrupted``) make the run incomplete.
RECON_COMPLETED = "completed"
RECON_TIMED_OUT = "timed_out"
#: States in which this command did not watch a pipeline run to its end: the
#: pipeline does not run in this mode (``skipped``), no recon server is
#: configured (``not_watched``), ``--no-recon-wait`` (``background``), or the
#: server could not be read (``unavailable``). They are reported, not failed.
RECON_NOT_WATCHED = frozenset({"skipped", "not_watched", "background", "unavailable"})
#: Boolean options kept in the stored scope (``hunt.flags``) for ``--resume``.
RESUME_FLAGS = (
    "include_subdomains",
    "port_scan",
    "internal",
    "lab",
    "allow_sandbox_network",
    "no_agent",
    "force_agent",
    "no_recon_wait",
    "fail_on_issues",
    "create_accounts",
)

#: Polite for a target you named yourself; program imports default lower.
DEFAULT_RPS = 10
MAX_RPS = 50
MODES = ("audit", "warn", "enforce")
RECON_POLL_SECONDS = 5.0
#: Record types the report reads, and how many of each at most.
REPORT_TYPES: dict[str, int] = {
    "vulnerability": 1000,
    "secret": 200,
    "http_service": 300,
    "technology": 600,
    "api_spec": 100,
    "graphql": 50,
    "api_operation": 1000,
    "parameter": 1500,
    "js_finding": 500,
    "endpoint": 1500,
    "url": 1500,
    "js_file": 500,
    "web_finding": 500,
    "auth_surface": 300,
    "api_base": 100,
    "api_profile": 500,
}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="buggy-cli hunt",
        description="Test a target you are authorized to test, starting from a URL.",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "targets",
        nargs="*",
        metavar="TARGET",
        help="URL, host, IP or CIDR. At least one, unless --resume is given.",
    )
    p.add_argument(
        "--resume",
        default=None,
        metavar="NAME",
        help="Continue engagement NAME with the targets and options stored in its enforced "
        "scope. Options given with it replace the stored ones.",
    )
    p.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default=None,
        metavar="SEVERITY",
        help="Exit 10 when an exploit-verified finding is at or above this severity "
        "(critical, high, medium, low, info). Default: findings never fail the run.",
    )
    p.add_argument(
        "--fail-on-issues",
        action="store_true",
        help="With --fail-on: known issues from the recon report count too.",
    )
    p.add_argument(
        "--scope",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Extra in-scope pattern: host, *.domain (one label), **.domain (any depth), IP, CIDR.",
    )
    p.add_argument("--exclude", action="append", default=[], metavar="PATTERN")
    p.add_argument(
        "--scope-file",
        type=Path,
        default=None,
        help='Scope file: JSON {"in_scope": [...], "out_of_scope": [...]} or one pattern per line.',
    )
    p.add_argument(
        "--include-subdomains",
        action="store_true",
        help="Also put every subdomain of each target host in scope.",
    )
    p.add_argument("--instruction", default="", help="Focus and test-account notes for the agents.")
    p.add_argument(
        "--rps", type=int, default=DEFAULT_RPS, help="Requests per second (default 10, max 50)."
    )
    p.add_argument(
        "--port-scan", action="store_true", help="Scan the top 100 ports (off by default)."
    )
    p.add_argument(
        "--crawl-exclude",
        action="append",
        default=[],
        metavar="REGEX",
        help="URL pattern the crawler must not follow (logout and delete links are always skipped).",
    )
    p.add_argument(
        "--internal",
        action="store_true",
        help="The target is on a private network (allow private addresses that are in scope).",
    )
    p.add_argument(
        "--lab",
        action="store_true",
        help="A training target you own: no approval holds, private addresses allowed, "
        "agent shell may reach the target.",
    )
    p.add_argument(
        "--allow-sandbox-network",
        action="store_true",
        help="Let the agent's shell reach in-scope targets directly. Requests sent that way are "
        "not held for approval.",
    )
    p.add_argument("--no-agent", action="store_true", help="Recon and report only; no LLM.")
    p.add_argument(
        "--polish-report",
        action="store_true",
        help="Have a model add an executive summary and, per proven finding, its business "
        "impact and a fix example for the stack recon found. IDs, severities, URLs, hashes and "
        "proofs are not changed.",
    )
    p.add_argument(
        "--create-accounts",
        action="store_true",
        help="Allow Buggy to register up to two test accounts on the target and sign in with "
        "them. This is your approval for those registration and login requests only. Needs "
        "--account-email unless --lab.",
    )
    p.add_argument(
        "--account-email",
        default="",
        help="Email pattern for accounts Buggy creates, with {tag} where a random tag goes, "
        "e.g. you+{tag}@your-domain.example. It must be an address you control and that the "
        "program allows for test accounts.",
    )
    p.add_argument(
        "--finalize",
        action="store_true",
        help="With --resume: an agent outside this command (Claude Code) has finished. "
        "Rebuild the result and the reports from the findings store; run nothing.",
    )
    p.add_argument(
        "--agent-runner",
        default="",
        help="With --finalize: the name of the agent that ran (recorded in the result).",
    )
    p.add_argument(
        "--disprover",
        choices=DISPROVER_STATES,
        default="",
        help="With --finalize: what the disprover pass did (recorded in the result).",
    )
    p.add_argument(
        "--no-probes",
        action="store_true",
        help="Do not run the automatic read-only probe sweep after recon.",
    )
    p.add_argument(
        "--state-probe-budget",
        type=int,
        default=None,
        help="Most state-changing probe runs planned per run (default 15; 0 plans none). "
        "Each one waits for your approval.",
    )
    p.add_argument(
        "--probe-budget",
        type=int,
        default=None,
        help="Most probe runs the automatic sweep makes (default 120; 0 turns it off).",
    )
    p.add_argument(
        "--force-agent",
        action="store_true",
        help="Start the agent run even when no model provider is detected in the environment.",
    )
    p.add_argument("--no-recon-wait", action="store_true", help="Do not wait for the pipeline.")
    p.add_argument("--recon-timeout", type=int, default=3600)
    p.add_argument("--yes", "-y", action="store_true", help="I am authorized; do not prompt.")
    p.add_argument(
        "--engagement-name",
        default=None,
        help="Name of the engagement. Naming one that exists resumes it when the scope is "
        "unchanged, and asks before replacing a scope that differs.",
    )
    p.add_argument("--plan-only", action="store_true", help="Write the scope and stop.")
    p.add_argument("--mode", choices=MODES, default="enforce")
    p.add_argument("--workspace-root", type=Path, default=None)
    p.add_argument("--control-root", type=Path, default=None)
    p.add_argument(
        "--langgraph-url", default=os.environ.get("BUGGY_API_URL", "http://localhost:2024")
    )
    p.add_argument("--assistant", default="")
    p.add_argument("--timeout", type=int, default=4 * 3600)
    p.add_argument("--non-interactive", "-n", action="store_true")
    p.add_argument("--verbose", "-v", action="store_true")
    return p


# ── scope ────────────────────────────────────────────────────────────


def _scope_host(target: str) -> str:
    """The scope rule for a target: its host, without scheme, port or path."""
    raw = target.strip().lower()
    if _is_ip(raw):  # an address or a CIDR is its own scope rule
        return raw
    token = _host_from_target(target).lower().rstrip(".")
    if token.startswith("["):  # [v6]:port
        return token.split("]", 1)[0].lstrip("[")
    try:
        ipaddress.ip_network(token, strict=False)
        return token
    except ValueError:
        pass
    host, _, port = token.rpartition(":")
    return host if host and port.isdigit() else token


def _seed_url(target: str) -> str | None:
    return target.strip() if re.match(r"^https?://", target.strip(), re.IGNORECASE) else None


def _is_private(host: str) -> bool:
    try:
        return ipaddress.ip_network(host, strict=False).is_private
    except ValueError:
        return False


def _slug(hosts: list[str], supplied: str | None) -> str:
    if supplied:
        return supplied
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    base = re.sub(r"[^a-z0-9]+", "-", hosts[0].lower()).strip("-")[:40] or "target"
    return f"hunt-{base}-{stamp}"


def build_scope(args: argparse.Namespace) -> dict[str, Any]:
    """Everything the engagement's ``roe.json`` will say, from the command line."""
    targets = [t.strip() for t in args.targets if t.strip()]
    hosts = list(dict.fromkeys(_scope_host(t) for t in targets))
    in_scope = list(hosts)
    if args.include_subdomains:
        in_scope += [f"**.{h}" for h in hosts if not _is_ip(h)]
    in_scope += _split_patterns(args.scope)
    out_of_scope = _split_patterns(args.exclude)
    if args.scope_file:
        file_in, file_out = _load_scope_file(args.scope_file)
        in_scope += file_in
        out_of_scope += file_out
    in_scope = list(dict.fromkeys(in_scope))
    out_of_scope = list(dict.fromkeys(out_of_scope))

    rps = max(1, min(int(args.rps), MAX_RPS))
    lab = bool(args.lab)
    sandbox_blocked = not (lab or args.allow_sandbox_network)
    private = lab or args.internal or any(_is_private(h) for h in hosts)
    accounts = _account_creation(args)
    return {
        "targets": targets,
        "hosts": hosts,
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "rps": rps,
        "enforcement_extra": {
            "min_inter_request_delay_ms": max(1, 1000 // rps),
            "max_concurrent_connections": min(5, rps),
            "sandbox_egress": "blocked" if sandbox_blocked else "scoped",
            **({"account_creation": accounts} if accounts else {}),
        },
        "document_extra": {
            "authorization": "Operator confirmed authorization on the command line.",
            "pipeline": {
                "rate_limit_rps": rps,
                "concurrency": min(5, rps),
                "port_scan": bool(args.port_scan),
                "nuclei_severities": ["info", "low", "medium", "high", "critical"],
                "crawl_exclude": list(args.crawl_exclude),
                "seed_urls": [u for u in (_seed_url(t) for t in targets) if u],
            },
            "approvals": {"state_changing": "not_required" if lab else "required"},
            "network": {"allow_private_targets": private},
        },
    }


_PATTERN_RE = re.compile(
    r"^(?:\*{1,2}\.)?(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$"
)


_EMAIL_TEMPLATE = re.compile(r"^[^@\s{}]*\{tag\}[^@\s{}]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
#: The reserved test domain used for accounts on a training target (``--lab``).
LAB_ACCOUNT_EMAIL = "buggy+{tag}@example.test"
#: How many accounts Buggy creates when allowed (the most the scope accepts).
MAX_CREATED_ACCOUNTS = 3


def _account_creation(args: argparse.Namespace) -> dict[str, Any] | None:
    """The operator's switch for account creation, as it is written into the scope.

    Registering an account changes the target, so it happens only when the
    operator asked for it on this command line, with an email address pattern
    they control. Raises ``RuntimeError`` (a usage error) when it is unusable.
    """
    if not getattr(args, "create_accounts", False):
        return None
    template = (getattr(args, "account_email", "") or "").strip()
    if not template and getattr(args, "lab", False):
        template = LAB_ACCOUNT_EMAIL
    if not template:
        raise RuntimeError(
            "--create-accounts needs --account-email with an address you control, for example "
            "you+{tag}@your-domain.example ({tag} is replaced by a random tag per account)"
        )
    if not _EMAIL_TEMPLATE.match(template):
        raise RuntimeError(
            f"--account-email {template!r} is not usable: it must be one email address with "
            "{tag} in the part before the @"
        )
    return {"enabled": True, "email_template": template, "max_accounts": MAX_CREATED_ACCOUNTS}


def pattern_errors(patterns: list[str]) -> list[str]:
    """Scope patterns that are neither an address, a network, nor a hostname form."""
    return [
        f"{pattern!r} is not a host, *.domain, **.domain, IP or CIDR"
        for pattern in patterns
        if not _is_ip(pattern) and not _PATTERN_RE.match(pattern.lower())
    ]


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_network(host, strict=False)
    except ValueError:
        return False
    return True


def _confirm(scope: dict[str, Any], assume_yes: bool) -> bool:
    print("You are about to test:", file=sys.stderr)
    for pattern in scope["in_scope"]:
        print(f"  {pattern}", file=sys.stderr)
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        print(
            "error: confirm that you are authorized to test these targets by re-running with --yes",
            file=sys.stderr,
        )
        return False
    answer = input("Are you authorized to test these targets? [y/N] ")
    return answer.strip().lower() in {"y", "yes"}


def _describe(scope: dict[str, Any], mode: str) -> list[str]:
    """The scope this command line asks for, as four lists: in scope, out of scope, do, don't."""
    from buggy.program import scope_card

    return scope_card.render(scope_card.card(requested_blocks(scope, mode))).splitlines()


# ── resume ───────────────────────────────────────────────────────────

_ABSENT: Any = object()


def requested_blocks(scope: dict[str, Any], mode: str) -> dict[str, Any]:
    """The compared blocks of the ``roe.json`` this command line would write."""
    extra = scope["document_extra"]
    return {
        "machine_enforcement": {
            "mode": mode,
            "in_scope": list(scope["in_scope"]),
            "out_of_scope": list(scope["out_of_scope"]),
            "forbidden_command_patterns": [],
            **scope["enforcement_extra"],
        },
        **{name: extra[name] for name in COMPARED_BLOCKS if name in extra},
    }


def _shown(value: Any) -> str:
    if value is _ABSENT:
        return "(not set)"
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True)


def _field_diff(name: str, stored: Any, requested: Any) -> list[str]:
    if stored == requested:
        return []
    if isinstance(stored, list) and isinstance(requested, list):
        lines = [f"  {name}: + {_shown(item)}" for item in requested if item not in stored]
        lines += [f"  {name}: - {_shown(item)}" for item in stored if item not in requested]
        return lines or [f"  {name}: same entries, different order or repeats"]
    return [f"  {name}: {_shown(stored)} -> {_shown(requested)}"]


def scope_diff(stored: dict[str, Any], requested: dict[str, Any]) -> list[str]:
    """Field-by-field differences between a stored ``roe.json`` and the requested blocks.

    One line per changed field (``+`` adds a list entry, ``-`` removes one,
    ``old -> new`` otherwise). Empty exactly when every compared block is
    equal: only then may a re-run leave the stored scope as it is.
    """
    lines: list[str] = []
    for block in COMPARED_BLOCKS:
        old, new = stored.get(block, _ABSENT), requested.get(block, _ABSENT)
        if isinstance(old, dict) and isinstance(new, dict):
            for key in [*new, *(k for k in old if k not in new)]:
                lines += _field_diff(f"{block}.{key}", old.get(key, _ABSENT), new.get(key, _ABSENT))
        else:
            lines += _field_diff(block, old, new)
    return lines


def _read_document(path: Path) -> tuple[dict[str, Any], str]:
    """``(document, "")`` for a readable ``roe.json``; ``({}, why not)`` otherwise."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}, f"there is no enforced scope at {path}"
    except (OSError, ValueError) as exc:
        return {}, f"the enforced scope {path} cannot be read: {exc}"
    if not isinstance(document, dict):
        return {}, f"the enforced scope {path} is not a JSON object"
    return document, ""


def _confirm_change(slug: str, changes: list[str], assume_yes: bool) -> bool:
    print(f"The stored scope of engagement {slug} differs from this command line:", file=sys.stderr)
    for line in changes:
        print(line, file=sys.stderr)
    if assume_yes:
        print("  replacing the stored scope (--yes)", file=sys.stderr)
        return True
    if not sys.stdin.isatty():
        print(
            "error: the stored scope is kept. Re-run with --yes to replace it (you confirm that "
            f"you are authorized to test the new scope), or with `--resume {slug}` to continue "
            "with the stored one.",
            file=sys.stderr,
        )
        return False
    answer = input("Replace the stored scope? You must be authorized to test the new one. [y/N] ")
    return answer.strip().lower() in {"y", "yes"}


def hunt_settings(args: argparse.Namespace, scope: dict[str, Any]) -> dict[str, Any]:
    """What ``--resume`` needs to run this command line again (the ``hunt`` key of ``roe.json``).

    Patterns from ``--scope-file`` are stored resolved, so a resume does not
    depend on that file still being there. ``--yes`` is never stored: a
    confirmation belongs to one invocation.
    """
    derived = set(scope["hosts"])
    if args.include_subdomains:
        derived |= {f"**.{host}" for host in scope["hosts"]}
    return {
        "targets": list(scope["targets"]),
        "rps": scope["rps"],
        "flags": {name: bool(getattr(args, name)) for name in RESUME_FLAGS},
        "options": {
            "scope": [pattern for pattern in scope["in_scope"] if pattern not in derived],
            "exclude": list(scope["out_of_scope"]),
            "crawl_exclude": list(args.crawl_exclude),
            "instruction": args.instruction,
            "mode": args.mode,
            "recon_timeout": int(args.recon_timeout),
            "timeout": int(args.timeout),
            "fail_on": args.fail_on,
            "account_email": getattr(args, "account_email", "") or "",
        },
    }


def _is_text_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _is_int(value: Any) -> bool:
    return type(value) is int


_OPTION_CHECKS: dict[str, Any] = {
    "scope": _is_text_list,
    "exclude": _is_text_list,
    "crawl_exclude": _is_text_list,
    "instruction": lambda value: isinstance(value, str),
    "mode": lambda value: value in MODES,
    "recon_timeout": _is_int,
    "timeout": _is_int,
    "fail_on": lambda value: value is None or value in SEVERITIES,
    "account_email": lambda value: isinstance(value, str),
}


def stored_settings(document: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Parser values (by option name) from a stored ``hunt`` key, or ``({}, problem)``."""
    block = document.get("hunt")
    if not isinstance(block, dict):
        return {}, (
            "its enforced scope holds no hunt settings (it was written by another command or "
            "an older version); name the targets and pass --engagement-name instead"
        )
    targets, rps = block.get("targets"), block.get("rps")
    flags, options = block.get("flags", {}), block.get("options", {})
    bad: list[str] = []
    if not (_is_text_list(targets) and targets):
        bad.append("targets")
    if not _is_int(rps):
        bad.append("rps")
    if not isinstance(flags, dict) or any(type(value) is not bool for value in flags.values()):
        bad.append("flags")
        flags = {}
    if not isinstance(options, dict):
        bad.append("options")
        options = {}
    values: dict[str, Any] = {"targets": targets, "rps": rps}
    values.update({name: flags[name] for name in RESUME_FLAGS if name in flags})
    for name, accepts in _OPTION_CHECKS.items():
        if name not in options:
            continue
        if not accepts(options[name]):
            bad.append(f"options.{name}")
        values[name] = options[name]
    if bad:
        return {}, f"its stored hunt settings are damaged ({', '.join(bad)})"
    return {
        name: list(value) if isinstance(value, list) else value for name, value in values.items()
    }, ""


def _explicit_options(argv: list[str]) -> set[str]:
    """The option names that ``argv`` itself sets (not the ones left at a default)."""
    parser = _build_parser()
    for action in parser._actions:  # noqa: SLF001 - argparse has no public way to ask this
        action.default = argparse.SUPPRESS  # an option left out then sets nothing at all
    return {name for name, value in vars(parser.parse_args(argv)).items() if value != []}


def _valid_name(name: str) -> bool:
    return (
        bool(name.strip())
        and name == name.strip()
        and not name.startswith(".")
        and not any(char in name for char in "/\\\x00")
    )


def apply_resume(args: argparse.Namespace, argv: list[str], control: Path) -> str:
    """Fill ``args`` from the stored settings of ``args.resume``; return a problem or ``""``.

    Stored values replace parser defaults only: an option given on this
    command line wins, and a scope it changes is then confirmed like any other
    scope change.
    """
    name = str(args.resume)
    if args.engagement_name and args.engagement_name != name:
        return (
            f"--resume {name} and --engagement-name {args.engagement_name} "
            "name different engagements"
        )
    if not _valid_name(name):
        return f"{name!r} is not an engagement name"
    document, problem = _read_document(control / name / "roe.json")
    if problem:
        return f"cannot resume {name}: {problem}"
    values, problem = stored_settings(document)
    if problem:
        return f"cannot resume {name}: {problem}"
    explicit = _explicit_options(argv)
    for option, value in values.items():
        if option not in explicit:
            setattr(args, option, value)
    args.engagement_name = name
    return ""


# ── recon ────────────────────────────────────────────────────────────


def _recon(tool: str, engagement: str, **arguments: Any) -> dict[str, Any]:
    # The framework-free client: this command also runs from the slim pipeline
    # image (lite stack), where the agent-side ``buggy.tools`` does not exist.
    from buggy.pipeline.mcp_client import call_mcp_sync  # noqa: PLC0415

    return call_mcp_sync("recon", tool, {"engagement": engagement, **arguments})


def recon_available() -> bool:
    from buggy.pipeline.mcp_client import server_configured  # noqa: PLC0415

    return server_configured("recon")


STAGE_LABELS = {
    "enumerate": "finding hosts",
    "dns": "resolving names",
    "live": "probing services",
    "fingerprint": "fingerprinting",
    "urls": "mapping URLs and endpoints",
    "web": "web recon: robots, sitemap, headers, sign-in pages",
    "apispec": "reading API specifications",
    "api": "API recon: API roots, OAuth discovery, one GET per endpoint",
    "paramguess": "Hidden parameters: guess query names, headers and cookies",
    "issues": "checking for known issues (the slow stage at a polite request rate)",
}


def wait_for_recon(
    engagement: str,
    *,
    timeout: float,
    since: float = 0.0,
    poll: float = RECON_POLL_SECONDS,
    quiet: bool = False,
    sleep: Any = time.sleep,
    clock: Any = time.monotonic,
) -> dict[str, Any]:
    """Block until the pipeline has finished a run that started after ``since``.

    Returns the final ``recon_summary`` (with ``timed_out`` set when the wait
    gave up). The pipeline worker starts on its own when it sees a new scope;
    this only watches, and says which stage is running.
    """
    started = clock()
    deadline = started + timeout
    last_line = ""
    last_print = started
    while True:
        summary = _recon("recon_summary", engagement)
        if summary.get("error"):
            return summary
        current = summary.get("current_run") or {}
        last = summary.get("last_run") or {}
        counts = summary.get("records") or {}
        total = sum(int(v) for v in counts.values())
        finished = bool(last) and not current and float(last.get("started_at") or 0) >= since - 5
        if current:
            stage = str(current.get("stage") or "starting")
            line = f"  recon: {STAGE_LABELS.get(stage, stage)}"
        elif finished:
            line = f"  recon: {last.get('status')}"
        else:
            line = "  recon: waiting for the pipeline to pick up the scope"
        now = clock()
        if not quiet and (line != last_line or now - last_print >= 60):
            elapsed = int(now - started)
            print(f"{line} [{elapsed // 60}:{elapsed % 60:02d}, {total} records]", file=sys.stderr)
            last_line, last_print = line, now
        if finished:
            return summary
        if now >= deadline:
            return {**summary, "timed_out": True}
        sleep(poll)


def collect_records(engagement: str) -> dict[str, list[dict[str, Any]]]:
    """Recon records by type, paged through the read-only recon server."""
    out: dict[str, list[dict[str, Any]]] = {}
    for record_type, cap in REPORT_TYPES.items():
        rows: list[dict[str, Any]] = []
        offset = 0
        while len(rows) < cap:
            page = _recon(
                "recon_query", engagement, record_type=record_type, limit=200, offset=offset
            )
            batch = page.get("records") or []
            rows.extend(r for r in batch if isinstance(r, dict))
            if not page.get("truncated") or page.get("next_offset") is None:
                break
            offset = int(page["next_offset"])
        out[record_type] = rows[:cap]
    return out


def _host_path(path: Path) -> str:
    """How the operator finds a control-root file: inside the operator container the
    root is /control, which is ``$BUGGY_HOME/control`` (default ``~/.buggy/control``) on the host."""
    text = str(path)
    if text.startswith("/control/"):
        return f"~/.buggy/control/{text[len('/control/') :]}  (in the container: {text})"
    return text


def write_report(
    control: Path, engagement: str, scope: dict[str, Any], summary: dict[str, Any]
) -> tuple[Path, dict[str, Any]]:
    from buggy.pipeline.report import group_issues, rank_candidates, render_report  # noqa: PLC0415

    records = collect_records(engagement)
    text = render_report(engagement, summary, records, scope=scope["in_scope"])
    directory = control / engagement
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "recon-report.md"
    path.write_text(text, encoding="utf-8")
    write_technologies(directory, records)
    issues = group_issues(records.get("vulnerability", []))
    digest = {
        "issues": {
            severity: sum(1 for i in issues if i["severity"] == severity)
            for severity in ("critical", "high", "medium", "low", "info")
        },
        "services": len(records.get("http_service", [])),
        "candidates": len(rank_candidates(records)),
        "secrets": len(records.get("secret", [])),
    }
    digest["records"] = records
    return path, digest


#: What recon saw the target run on, and the skills that fit (read by the agent's brief).
TECHNOLOGIES_FILE = "technologies.json"


def write_technologies(directory: Path, records: dict[str, list[dict[str, Any]]]) -> list[str]:
    """Write the technology names recon found and their ``web-tech-*`` skills; return the skills."""
    from buggy.findings import skill_map  # noqa: PLC0415

    names: list[str] = []
    for record in records.get("technology", []):
        attrs = _mapping(record.get("attrs"))
        name = str((attrs or {}).get("name") or "").strip()
        if name:
            version = str((attrs or {}).get("version") or "").strip()
            names.append(f"{name}:{version}" if version else name)
    names = sorted(set(names))
    skills = skill_map.for_technologies(names)
    try:
        (directory / TECHNOLOGIES_FILE).write_text(
            json.dumps({"technologies": names, "skills": skills}, indent=1) + "\n",
            encoding="utf-8",
        )
    except OSError:
        pass
    return skills


def capture_available() -> bool:
    from buggy.pipeline.mcp_client import server_configured  # noqa: PLC0415

    return server_configured("capture")


def queue_leads(engagement: str, records: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Queue scanner hits and ranked recon leads as candidates for the agents.

    Deterministic: the capture server classifies and deduplicates them. Returns
    its answer, or ``{"error": ...}`` when the queue cannot be reached.
    """
    from buggy.pipeline.report import rank_candidates  # noqa: PLC0415

    items = {
        "pipeline": records.get("vulnerability", []),
        "ranked": rank_candidates(records),
    }
    return _capture("candidates_add", engagement, items_json=json.dumps(items), actor="recon")


def queue_siblings(
    engagement: str, records: dict[str, list[dict[str, Any]]], proven: list[dict[str, Any]]
) -> dict[str, Any]:
    """Queue sibling leads of the findings a sweep proved (:mod:`buggy.findings.siblings`).

    A proven IDOR on ``/api/Users/{id}`` seeds ``/api/Cards/{id}``; a proven
    injection in ``q`` seeds the other endpoints that take ``q``. Each lead
    names the original as its reason and still has to be proven. Deterministic;
    returns the queue's answer (``{"rows": 0}`` when there was nothing to add).
    """
    from buggy.findings import siblings  # noqa: PLC0415

    rows: list[dict[str, str]] = []
    for entry in proven:
        got = _capture("finding_get", engagement, finding_id=str(entry.get("id") or ""))
        finding = got.get("finding") if isinstance(got.get("finding"), dict) else None
        if finding and finding.get("status") == "exploit_verified":
            # A sibling is asked the same question: the proven parameter goes with the lead.
            name = str(finding.get("parameter") or "").split(" [variant:", 1)[0].strip()
            rows += [{**row, "parameter": name} for row in siblings.rows(finding, records)]
    if not rows:
        return {"rows": 0}
    queued = _capture(
        "candidates_add",
        engagement,
        items_json=json.dumps(siblings.queue_rows(rows)),
        actor="siblings",
    )
    return {**queued, "rows": len(rows)}


#: Scanner records are sent to the grader slimmed to what it reads, and capped.
_KNOWN_ISSUE_ATTRS = ("class", "cwe", "tags", "template_id", "matched_at")
MAX_KNOWN_ISSUES = 300
#: Unanswered calls in a row after which the sweep stops: the server is gone.
SWEEP_MAX_FAILURES = 3


def _known_issues(records: dict[str, list[dict[str, Any]]]) -> str:
    slim = []
    for record in records.get("vulnerability", [])[:MAX_KNOWN_ISSUES]:
        raw = record.get("attrs")
        attrs: dict[str, Any] = raw if isinstance(raw, dict) else {}
        slim.append(
            {
                "type": "vulnerability",
                "value": record.get("value"),
                "attrs": {k: attrs[k] for k in _KNOWN_ISSUE_ATTRS if k in attrs},
            }
        )
    return json.dumps(slim)


def run_probe_sweep(
    engagement: str, records: dict[str, list[dict[str, Any]]], *, budget: int | None = None
) -> dict[str, Any]:
    """Run the planned read-only probes, then re-prove and grade what they found. No LLM.

    The plan is fixed rules over the recon records (:mod:`buggy.pipeline.sweep`).
    Every request goes through the capture gateway: scope, rate limit and the
    ledger apply. A positive probe is queued by the server; here it is verified
    (the probe is run again) and graded. Nothing state-changing is planned. One
    planned check, ``graphql_checks``, sends its queries with POST: where the
    engagement requires approval the gateway holds it like any POST, and it is
    counted under ``held_for_approval``.
    """
    from buggy.pipeline import sweep  # noqa: PLC0415

    planned = sweep.plan(records, budget=sweep.DEFAULT_BUDGET if budget is None else budget)
    return _run_steps(engagement, planned, _known_issues(records))


def run_state_sweep(
    engagement: str,
    records: dict[str, list[dict[str, Any]]],
    *,
    budget: int | None = None,
    identity: str = "",
) -> dict[str, Any]:
    """Hand the planned state-changing probe runs to the gateway. No LLM.

    These are the business-logic and request-body checks (a negative quantity,
    a privileged field, injection in a JSON body). Each can change state, so
    where the engagement requires approval the gateway holds the run and files
    one request for it: nothing is sent, and the run is counted under
    ``held_for_approval``. A run the operator has allowed is sent on the next
    ``hunt --resume``; a positive result is re-proven and graded like any other.
    """
    from buggy.pipeline import sweep  # noqa: PLC0415

    planned = sweep.plan_state_changing(
        records,
        budget=sweep.DEFAULT_STATE_BUDGET if budget is None else budget,
        identity=identity,
    )
    return _run_steps(engagement, planned, _known_issues(records))


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


#: A baseline answer that says the endpoint is not there, and one that says "slow down".
_NOT_THERE = frozenset({404, 405, 410})
_THROTTLED = frozenset({429, 503})
_STOPPED = "stopped"


def _baseline(
    engagement: str, step: dict[str, Any], accounts: tuple[str, ...], reach: dict[Any, Any]
) -> str:
    """Why the runs planned on this input would test nothing; ``""`` when they can run.

    A probe compares answers. Sent without a session to an endpoint that asks
    for one, every answer is the same 401 and the run reads as clean. So the
    unchanged request is sent once per endpoint (``reach`` remembers it): on
    401/403 it is tried as each declared account, and the first one that is
    answered runs the probes (``identity`` is put on the step). An endpoint
    that is not there (with and without its inputs), or one nobody may use, is
    not probed and is counted as not tested. A rate limit stops every run that
    follows rather than fill the sweep with noise. Only read-only runs on a
    query, header or cookie input are checked this way; a run that writes is
    never sent twice.
    """
    params = step["params"]
    if reach.get(_STOPPED):
        return str(reach[_STOPPED])
    if (
        str(params.get("method") or "GET").upper() != "GET"
        or params.get("location") not in ("query", "header", "cookie")
        or params.get("state_changing")
    ):
        return ""
    place = str(params["url"]).split("?", 1)[0]
    named = str(params.get("identity") or "")
    for who in [named] if named else ["", *accounts]:
        if (place, who) not in reach:
            sent = _capture(
                "http_send",
                engagement,
                method="GET",
                url=params["url"],
                identity=who,
                note="baseline before the probes",
            )
            reach[(place, who)] = sent.get("status")
        status = reach[(place, who)]
        if isinstance(status, bool) or not isinstance(status, int):
            return ""  # refused or unreachable: the probe run reports that itself
        if status in _THROTTLED:
            reach[_STOPPED] = f"the target answered HTTP {status} (rate limit); stopped there"
            return str(reach[_STOPPED])
        if status in _NOT_THERE:
            # A 404 can be about the guessed value ("no such template"), so the
            # endpoint counts as missing only when it is one without any input too.
            if (place, who, "bare") not in reach:
                bare = _capture("http_send", engagement, method="GET", url=place, identity=who)
                reach[(place, who, "bare")] = bare.get("status")
            if reach[(place, who, "bare")] in _NOT_THERE:
                return f"the endpoint answered HTTP {status}"
        if status not in (401, 403):
            if who:
                params["identity"] = who
            return ""
    return "it asks for a login" + (
        " that no declared test account has"
        if accounts or named
        else " and no test account is declared"
    )


def _run_steps(
    engagement: str,
    planned: dict[str, Any],
    known: str,
    *,
    accounts: tuple[str, ...] = (),
    reach: dict[Any, Any] | None = None,
    observe: Any = None,
) -> dict[str, Any]:
    """Send the planned probe runs one bug class after another; re-prove and grade positives.

    Returns the counts, in total and per class (``by_class``). A run whose
    endpoint does not answer the unchanged request (:func:`_baseline`) is not
    sent: it is counted under ``blocked`` with the reason, never as clean.
    ``observe(step, result)`` is called with what each run that was sent answered.
    """
    from buggy.pipeline import sweep  # noqa: PLC0415

    out = _empty_counts()
    out["planned"] = len(planned["steps"])
    out["left_out"] = planned["left_out"]
    failures = undelivered = 0
    reach = {} if reach is None else reach
    for step in sweep.by_class(planned["steps"]):
        cls = out["by_class"].setdefault(
            sweep.class_of(step["probe"]) or "other", dict.fromkeys(_CLASS_COUNTS, 0)
        )
        why = _baseline(engagement, step, accounts, reach)
        if why:
            out["blocked"] += 1
            out["blocked_reasons"][why] = out["blocked_reasons"].get(why, 0) + 1
            cls["blocked"] = cls.get("blocked", 0) + 1
            continue
        result = _capture(
            "probe_run", engagement, probe=step["probe"], params_json=json.dumps(step["params"])
        )
        if observe is not None:
            observe(step, result)
        if result.get("error") and "status" not in result and "code" not in result:
            failures += 1
            if failures >= SWEEP_MAX_FAILURES:
                out["error"] = str(result["error"])[:300]
                break
            continue
        failures = 0
        out["ran"] += 1
        cls["checks"] += 1
        # The capture server recorded why a run found nothing (buggy.findings.ruled_out).
        ledger = _mapping(result.get("ledger"))
        if ledger.get("kind") == "ruled_out":
            out["ruled_out"] += 1
        elif ledger.get("kind") == "attempt":
            out["failed_attempts"] += 1
        if result.get("status") == "refused":
            out["refused"] += 1
            if result.get("code") == "APPROVAL_REQUIRED":
                # Held by the gateway: a state-changing run, or a read-only check that is
                # sent with POST (a GraphQL query). It waits for the operator.
                out["held_for_approval"] += 1
                cls["held"] += 1
            continue
        # Requests that did not get through (a 429, a timeout) decided nothing.
        delivered = ledger.get("reason") != "delivery_failed"
        undelivered = 0 if delivered else undelivered + 1
        if undelivered >= SWEEP_MAX_FAILURES:
            reach[_STOPPED] = "the target stopped answering (rate limit or timeouts); stopped there"
        if result.get("vulnerable") is False and delivered:
            out["not_vulnerable"] += 1
            continue
        if result.get("vulnerable") is not True:
            out["undecided"] += 1
            continue
        out["vulnerable"] += 1
        cls["positive"] += 1
        finding_id = str(result.get("finding_id") or "")
        if not finding_id:
            continue
        entry = {
            "id": finding_id,
            "probe": step["probe"],
            "url": step["params"]["url"],
            "status": "candidate",
            "grade": "",
        }
        entry["status"], entry["grade"] = _prove(engagement, finding_id, known)
        proven = entry["status"] == "exploit_verified"
        out["verified"] += proven
        cls["proven"] += proven
        out["submit"] += entry["grade"] == "submit"
        out["findings"].append(entry)
    return out


#: The check a recon lead suggests, as the queue words it (``findings.candidates.from_ranked``).
_SUGGESTED_CHECK = re.compile(r"Suggested check: ([a-z0-9_]+)")
#: How the lead of a proven finding's sibling is worded (``findings.siblings.rows``).
_SIBLING_LEAD = "proven finding "
#: Leads are dispatched, then the siblings of what that proved, and no further.
LEAD_ROUNDS = 2
#: A lead's outcome is the strongest of its runs, in this order.
LEAD_OUTCOMES = (
    "proven", "positive, not re-proven", "waiting for approval", "not vulnerable",
    "undecided", "refused", "not sent",
)  # fmt: skip


def open_leads(engagement: str) -> list[dict[str, Any]]:
    """The queued leads nothing has tested yet, as :func:`buggy.pipeline.sweep.plan_leads` reads them.

    A lead is a candidate without evidence that recon, the scanner or a proven
    finding's siblings filed (``pipeline:*``); an agent's own claim is not one.
    The siblings of proven findings come first.
    """
    listed = _capture("findings_list", engagement, status="candidate")
    leads: list[dict[str, Any]] = []
    for row in listed.get("findings") or []:
        if not isinstance(row, dict) or row.get("assertions"):
            continue
        sources = [part for part in str(row.get("source") or "").split("|") if part]
        if not sources or not all(part.startswith("pipeline:") for part in sources):
            continue
        described = str(row.get("description") or "")
        suggested = _SUGGESTED_CHECK.search(described)
        leads.append(
            {
                "id": str(row.get("id") or ""),
                "class": str(row.get("class") or ""),
                "endpoint": str(row.get("endpoint") or ""),
                "method": str(row.get("method") or "GET"),
                "parameter": str(row.get("parameter") or ""),
                "probe": suggested.group(1) if suggested else "",
                "sibling": _SIBLING_LEAD in described,
            }
        )
    return sorted(leads, key=lambda lead: not lead["sibling"])


def _step_writes(step: dict[str, Any]) -> bool:
    params = step["params"]
    return str(params.get("method") or "GET").upper() != "GET" or bool(params.get("state_changing"))


def _lead_outcome(result: dict[str, Any] | None, proven: set[str]) -> str:
    """What one run said about the lead it was made for (one of ``LEAD_OUTCOMES``)."""
    if result is None:
        return "not sent"
    if result.get("status") == "refused":
        return "waiting for approval" if result.get("code") == "APPROVAL_REQUIRED" else "refused"
    if result.get("vulnerable") is True:
        return "proven" if result.get("finding_id") in proven else "positive, not re-proven"
    delivered = _mapping(result.get("ledger")).get("reason") != "delivery_failed"
    return "not vulnerable" if result.get("vulnerable") is False and delivered else "undecided"


def run_leads(  # noqa: PLR0913
    engagement: str,
    records: dict[str, list[dict[str, Any]]],
    known: str,
    *,
    done: set[tuple[str, str, str]],
    reads: dict[str, Any] | None,
    writes: dict[str, Any] | None,
    accounts: tuple[str, ...] = (),
    reach: dict[Any, Any] | None = None,
    known_ids: dict[str, Any] | None = None,
    budget: int | None = None,
    state_budget: int | None = None,
) -> dict[str, Any]:
    """Test the queued leads that the sweeps left untested. Fixed rules, no LLM.

    Recon, the scanner and the siblings of proven findings file leads; without
    this only the agent stage read them. Each open lead is turned into the
    probe runs it asks for (:func:`buggy.pipeline.sweep.plan_leads`), minus the
    runs in ``done`` (what the sweeps already planned), and sent the way the
    sweep sends its own: through the gateway, as an account where the endpoint
    asks for a login, held for approval when it can change state, stopped by a
    rate limit (``reach`` is the sweep's own memory of that). A positive run is
    re-proven and graded; the siblings of what that proves are queued and
    tested once more (``LEAD_ROUNDS``).

    ``reads`` and ``writes`` are the counts the read-only and the
    state-changing runs add to; ``None`` switches that side off (its budget is
    0). At most ``budget`` runs are made, at most ``state_budget`` of them
    state-changing.

    The queue records each outcome itself: a run that found nothing rules the
    lead out in the ledger, a positive one on the lead's own parameter turns
    the lead into the finding. Returns ``{"open", "tested", "proven",
    "covered", "runs", "not_tested": {reason: leads}, "rows": [one per lead]}``.
    """
    from buggy.pipeline import sweep  # noqa: PLC0415

    if reads is None and writes is None:  # both sides of the hunt are switched off
        return {"open": 0, "tested": 0, "proven": 0, "covered": 0, "runs": 0, "rows": []}
    left = sweep.DEFAULT_LEAD_BUDGET if budget is None else budget
    left_writes = sweep.DEFAULT_STATE_BUDGET if state_budget is None else state_budget
    done = set(done)
    rows: dict[str, dict[str, Any]] = {}
    runs = 0
    reach = {} if reach is None else reach

    def close(lead: dict[str, Any], outcome: str, **more: Any) -> None:
        row = {key: lead[key] for key in ("id", "class", "endpoint", "parameter", "probe")}
        rows.setdefault(lead["id"], {**row, "outcome": outcome, **more})

    for _round in range(LEAD_ROUNDS):
        leads = {lead["id"]: lead for lead in open_leads(engagement) if lead["id"] not in rows}
        planned = sweep.plan_leads(
            records,
            leads.values(),
            done=done,
            budget=sweep.MAX_BUDGET,
            identity=accounts[0] if accounts else "",
            reads=reads is not None,
            writes=writes is not None,
            **(known_ids or {}),
        )
        for lead_id, reason in planned["skipped"].items():
            close(leads[lead_id], "not tested", reason=reason)
        for lead_id in planned["covered"]:
            close(leads[lead_id], "tested by the sweep")
        steps: list[dict[str, Any]] = []
        for step in planned["steps"]:
            if left > 0 and (left_writes > 0 or not _step_writes(step)):
                steps.append(step)
                left -= 1
                left_writes -= _step_writes(step)
        results: dict[int, dict[str, Any]] = {}
        proven: list[dict[str, Any]] = []
        for counts, mine in (
            (reads, [s for s in steps if not _step_writes(s)]),
            (writes, [s for s in steps if _step_writes(s)]),
        ):
            if counts is None or not mine:
                continue
            ran = _run_steps(
                engagement,
                {"steps": mine, "left_out": 0},
                known,
                accounts=accounts,
                reach=reach,
                observe=lambda step, result: results.__setitem__(id(step), result),
            )
            _add_counts(counts, ran)
            proven += [e for e in ran["findings"] if e["status"] == "exploit_verified"]
        runs += len(steps)
        done |= {sweep.step_key(step) for step in steps}
        ids = {str(entry["id"]) for entry in proven}
        best: dict[str, tuple[str, str]] = {}
        for step in steps:
            result = results.get(id(step))
            outcome = _lead_outcome(result, ids)
            finding = str((result or {}).get("finding_id") or "")
            for lead_id in step["leads"]:
                held = best.get(lead_id)
                if held is None or LEAD_OUTCOMES.index(outcome) < LEAD_OUTCOMES.index(held[0]):
                    best[lead_id] = (outcome, finding)
        for lead_id, (outcome, finding) in best.items():
            close(leads[lead_id], outcome, **({"finding": finding} if finding else {}))
        for lead_id in leads:
            if lead_id not in rows:
                close(leads[lead_id], "not tested", reason="left out by the lead budget")
        if not proven:
            break
        queue_siblings(engagement, records, proven)
    reasons: dict[str, int] = {}
    for row in rows.values():
        if row["outcome"] in ("not tested", "not sent"):
            reason = str(row.get("reason") or "its runs were not sent")
            reasons[reason] = reasons.get(reason, 0) + 1
    tested = [r for r in rows.values() if r["outcome"] in LEAD_OUTCOMES[:-1]]
    return {
        "open": len(rows),
        "tested": len(tested),
        "proven": sum(r["outcome"] == "proven" for r in tested),
        "covered": sum(r["outcome"] == "tested by the sweep" for r in rows.values()),
        "runs": runs,
        "not_tested": reasons,
        "rows": list(rows.values()),
    }


def _prove(engagement: str, finding_id: str, known: str) -> tuple[str, str]:
    """Re-prove a queued finding and, if it holds, grade it. Returns ``(status, grade)``."""
    verified = _capture("finding_verify", engagement, finding_id=finding_id)
    raw_finding = verified.get("finding")
    finding: dict[str, Any] = raw_finding if isinstance(raw_finding, dict) else {}
    status = str(finding.get("status") or "candidate")
    if status != "exploit_verified":
        return status, ""
    graded = _capture("finding_grade", engagement, finding_id=finding_id, known_issues_json=known)
    raw_grade = graded.get("grade")
    grade: dict[str, Any] = raw_grade if isinstance(raw_grade, dict) else {}
    return status, str(grade.get("decision") or "")


#: Signed-in testing: how many declared accounts are used, and each one's walk budget.
MAX_ACCOUNTS = 3
MAX_SEEDS = 10
CRAWL_REQUESTS = 150
SOURCE_CRAWL = "surface_crawl"


def _service_urls(records: dict[str, list[dict[str, Any]]]) -> list[str]:
    """Where a crawl starts: the live services recon found."""
    urls: set[str] = set()
    for record in records.get("http_service", []):
        raw = record.get("attrs")
        attrs: dict[str, Any] = raw if isinstance(raw, dict) else {}
        for value in (attrs.get("url"), record.get("value")):
            if isinstance(value, str) and value.startswith(("http://", "https://")):
                urls.add(value)
                break
    return sorted(urls)[:MAX_SEEDS]


def crawl_records(crawl: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """What a crawl discovered, as the ``url`` records the parameter extractor reads.

    Returns the records and how many forms were left out as destructive.

    A link the crawler itself must never request (it could sign out or change
    something) is not handed on either: a probe would request it. A form sent
    with GET becomes the URL it would request, so its fields are query
    parameters for the read-only sweep, unless the form looks like an action
    (a change-password form is often a GET): then, like a form that posts, it
    stays a form, and its checks wait for approval. A form whose submission
    would destroy data or reconfigure the application is dropped.
    """
    from urllib.parse import urlencode  # noqa: PLC0415

    from buggy.capture.crawl import (  # noqa: PLC0415
        form_changes_state,
        form_destructive_reason,
        never_request_reason,
    )

    out: list[dict[str, Any]] = [
        {"type": "url", "value": url, "source_tool": SOURCE_CRAWL}
        for url in crawl.get("urls") or []
        if isinstance(url, str) and not never_request_reason(url)
    ]
    dropped = 0
    for form in crawl.get("forms") or []:
        if not isinstance(form, dict) or not isinstance(form.get("action"), str):
            continue
        if form_destructive_reason(form) or never_request_reason(form["action"]):
            dropped += 1
            continue
        fields = [f for f in form.get("fields") or [] if isinstance(f, dict) and f.get("name")]
        method = str(form.get("method") or "GET").upper()
        if method == "GET" and not form_changes_state(form):
            action = form["action"].partition("?")[0].partition("#")[0]
            pairs = [(str(f["name"]), str(f.get("value") or "")) for f in fields]
            value = f"{action}?{urlencode(pairs)}" if pairs else action
            out.append({"type": "url", "value": value, "source_tool": SOURCE_CRAWL})
        else:
            out.append(
                {
                    "type": "url",
                    "value": str(form.get("page") or form["action"]),
                    "source_tool": SOURCE_CRAWL,
                    "attrs": {
                        "form": [{"action": form["action"], "method": method, "parameters": fields}]
                    },
                }
            )
    return out, dropped


def _new_parameters(found: list[dict[str, Any]], known: set[str]) -> list[dict[str, Any]]:
    """Parameter records of a crawl that neither recon nor an earlier account produced."""
    from buggy.pipeline.tools import params  # noqa: PLC0415

    fresh: list[dict[str, Any]] = []
    for record in params.extract(found):
        if record.value in known:
            continue
        known.add(record.value)
        fresh.append({"type": "parameter", "value": record.value, "attrs": dict(record.attrs)})
    return fresh


def _add_counts(total: dict[str, Any], part: dict[str, Any]) -> None:
    for name, value in part.items():
        if isinstance(value, bool) or name == "error":
            continue
        if isinstance(value, int):
            total[name] = int(total.get(name) or 0) + value
        elif isinstance(value, list):
            total.setdefault(name, []).extend(value)
        elif name == "by_class" and isinstance(value, dict):
            merged = total.setdefault("by_class", {})
            for cls, counts in value.items():
                into = merged.setdefault(cls, dict.fromkeys(_CLASS_COUNTS, 0))
                for key in _CLASS_COUNTS:
                    into[key] += int(counts.get(key) or 0)
                if counts.get("blocked"):
                    into["blocked"] = into.get("blocked", 0) + int(counts["blocked"])
        elif name == "blocked_reasons" and isinstance(value, dict):
            merged = total.setdefault("blocked_reasons", {})
            for reason, count in value.items():
                merged[reason] = merged.get(reason, 0) + int(count)
    total["error"] = total.get("error") or part.get("error")


#: What is counted per bug class.
_CLASS_COUNTS = ("checks", "held", "positive", "proven")


def _empty_counts() -> dict[str, Any]:
    return {
        "planned": 0, "left_out": 0, "ran": 0, "vulnerable": 0, "not_vulnerable": 0,
        "undecided": 0, "refused": 0, "held_for_approval": 0, "verified": 0, "submit": 0,
        "ruled_out": 0, "failed_attempts": 0, "blocked": 0, "blocked_reasons": {},
        "findings": [], "error": None, "by_class": {},
    }  # fmt: skip


def run_signed_in(
    engagement: str,
    records: dict[str, list[dict[str, Any]]],
    *,
    budget: int | None = None,
    state_budget: int | None = None,
    defer: bool = False,
    control: Path | None = None,
) -> dict[str, Any]:
    """Test what is behind the login, as the operator's declared test accounts. No LLM.

    With ``defer`` the probe runs are planned but not sent: they are returned
    under ``deferred`` and the hunt sends them class by class with the rest
    (:func:`run_by_class`). The walk and the access-control comparison run now.

    For each account (three at most) the gateway signs in and the account
    uses the application like a person would (the user walk, GET only): the
    pages, the API endpoints recon found, and the templated endpoints filled
    with ids the account itself received (its user id, its basket id). It
    never follows a link that could sign out or change something. The inputs
    found there that recon did not know are probed as that account (read-only
    probes), and the write operations found there are handed to the gateway as
    state-changing runs, which wait for approval. What each account could
    reach is then compared: an object only one account reached is asked for as
    the others, and counts as broken access only when the owner's own marker
    comes back to a non-owner; an object the account reached with its own id
    is compared by content. Without declared accounts nothing is sent.

    With ``control`` (the control root) each account also opens the services in
    the scoped browser (:func:`_browser_walk`): the JSON API calls the pages made
    are kept for recon, and one pipeline re-run is asked for to store them.
    """
    from buggy.capture.journey import walk_plan  # noqa: PLC0415
    from buggy.pipeline import sweep  # noqa: PLC0415

    out: dict[str, Any] = {
        "ran": False,
        "reason": None,
        "accounts": [],
        "urls_reached": 0,
        "new_inputs": 0,
        "api_endpoints": 0,
        "templates": 0,
        "probes": _empty_counts(),
        "state": _empty_counts(),
        "inferred": {"objects": 0, "owned": 0, "broken_access": 0, "enforced": 0,
                     "inconclusive": 0, "verified": 0, "submit": 0, "findings": [],
                     "without_markers": []},
        "browser": {"pages": 0, "operations": 0, "files": [], "rerun": None, "reason": None},
    }  # fmt: skip
    listed = _capture("identities_list", engagement)
    identities = [row for row in listed.get("identities") or [] if isinstance(row, dict)]
    names = [str(row.get("name")) for row in identities if row.get("name")][:MAX_ACCOUNTS]
    if not names:
        out["reason"] = str(
            listed.get("detail") or listed.get("error") or NO_ACCOUNTS.format(engagement=engagement)
        )
        return out
    seeds = _service_urls(records)
    if not seeds:
        out["reason"] = "recon found no live service to start from"
        return out

    plan = walk_plan(records, seeds)
    out["api_endpoints"] = max(0, len(plan["seeds"]) - len(seeds))
    out["templates"] = len(plan["templates"])
    known = {str(r.get("value")) for r in records.get("parameter", []) if r.get("value")}
    known_issues = _known_issues(records)
    reached: dict[str, list[str]] = {}
    owned: dict[str, list[str]] = {}
    probe_budget = sweep.DEFAULT_BUDGET if budget is None else max(0, budget)
    write_budget = sweep.DEFAULT_STATE_BUDGET if state_budget is None else max(0, state_budget)
    # A third of the write runs (at most ACCESS_PROBE_BUDGET of authz_matrix) is kept for
    # the writes on another account's object, which are planned after every walk.
    kept = min(6, (write_budget + 2) // 3) if len(names) >= 2 else 0
    write_budget -= kept
    for name in names:
        crawl = _capture(
            "user_walk",
            engagement,
            seeds_json=json.dumps(plan["seeds"] or seeds),
            identity=name,
            templates_json=json.dumps(plan["templates"]),
            max_requests=CRAWL_REQUESTS,
        )
        urls = crawl.get("urls")
        if not isinstance(urls, list):
            out["accounts"].append(
                {
                    "name": name,
                    "error": str(crawl.get("detail") or crawl.get("error") or crawl)[:200],
                }
            )
            continue
        out["ran"] = True
        reached[name] = [u for u in urls if isinstance(u, str)]
        owned[name] = [u for u in crawl.get("owned") or [] if isinstance(u, str)]
        filled = [f for f in crawl.get("filled") or [] if isinstance(f, dict)]
        # What this account could open gives the identifiers the templated
        # endpoints of the API description are filled with (sweep.plan).
        answered = [f for f in filled if isinstance(f.get("status"), int) and f["status"] < 300]
        walked = out.setdefault("walked", {"accounts": [], "reached": [], "filled": []})
        walked["accounts"].append(name)
        walked["reached"] += reached[name]
        walked["filled"] += answered
        found, dropped = crawl_records(crawl)
        fresh = _new_parameters(found, known)
        out["accounts"].append(
            {
                "name": name,
                "requested": int(crawl.get("requested") or 0),
                "urls": len(reached[name]),
                "forms": len(crawl.get("forms") or []),
                "new_inputs": len(fresh),
                "forms_never_planned": dropped,
                "truncated": bool(crawl.get("truncated")),
                "filled": len(filled),
                "filled_answered": sum(
                    1
                    for f in filled
                    if isinstance(f.get("status"), int) and 200 <= f["status"] < 300
                ),
                "own_data": len(crawl.get("own_data") or []),
                "owned": len(owned[name]),
                "session": str(crawl.get("session") or ""),
            }
        )
        out["urls_reached"] += len(reached[name])
        out["new_inputs"] += len(fresh)
        if control is not None:
            _browser_walk(engagement, name, seeds, control, out["browser"])

        known_ids = {"reached": reached[name], "filled": answered}
        planned = sweep.plan({"parameter": fresh}, budget=probe_budget, **known_ids)
        for step in planned["steps"]:
            step["params"]["identity"] = name
        writes = sweep.plan_state_changing(
            {"parameter": fresh}, budget=write_budget, identity=name, **known_ids
        )
        probe_budget = max(0, probe_budget - len(planned["steps"]))
        write_budget = max(0, write_budget - len(writes["steps"]))
        if defer:
            out.setdefault("deferred", []).extend([("probes", planned), ("state", writes)])
            continue
        _add_counts(out["probes"], _run_steps(engagement, planned, known_issues))
        _add_counts(out["state"], _run_steps(engagement, writes, known_issues))

    if len(reached) >= 2:
        # ── writes and POST reads on another account's object (authz_matrix) ──
        # Planned on the objects just compared, sent like every state-changing run:
        # each one waits for the operator's approval, and counts against that budget.
        access: list[dict[str, Any]] = []
        _inferred_access(
            engagement, reached, known_issues, out["inferred"], owned, records.get("parameter"),
            access if write_budget + kept else None, write_budget + kept,
        )  # fmt: skip
        for planned in access:
            if defer:
                out.setdefault("deferred", []).append(("state", planned))
            else:
                _add_counts(out["state"], _run_steps(engagement, planned, known_issues))
        # ── end ──
    if out["browser"]["files"]:
        out["browser"]["rerun"] = _recon(
            "recon_request_rerun",
            engagement,
            asset=seeds[0],
            reason="the signed-in browser walk found API calls to store",
        )
    if not out["ran"]:
        out["reason"] = "no declared account could be used (see the accounts list)"
    return out


def _browser_walk(
    engagement: str, identity: str, pages: list[str], control: Path, out: dict[str, Any]
) -> None:
    """Open ``pages`` as ``identity`` in the scoped browser; keep the API calls they made.

    The capture server records every page, XHR and fetch and names the JSON calls
    (``browser_walk``). They are written as ``contracts/observed/browser-<identity>.json``
    in the engagement's control directory, which the pipeline reads and stores as
    ``api_operation`` records (:mod:`buggy.pipeline.tools.contracts`). Names only.
    """
    from buggy.pipeline.tools import contracts  # noqa: PLC0415

    walked = _capture("browser_walk", engagement, pages_json=json.dumps(pages), identity=identity)
    operations = walked.get("operations")
    if not isinstance(operations, list):
        out["reason"] = str(walked.get("detail") or walked.get("error") or walked)[:200]
        return
    folder = control / engagement / contracts.DIRNAME / contracts.OBSERVED
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"browser-{re.sub(r'[^A-Za-z0-9_-]', '_', identity)[:60]}.json"
    staged = path.with_suffix(".part")
    staged.write_text(json.dumps({"identity": identity, "operations": operations}, indent=1))
    staged.replace(path)
    out["pages"] += len(walked.get("pages") or [])
    out["operations"] += len(operations)
    out["files"].append(_host_path(path))


def _inferred_access(
    engagement: str,
    reached: dict[str, list[str]],
    known: str,
    out: dict[str, Any],
    owned: dict[str, list[str]] | None = None,
    parameters: list[dict[str, Any]] | None = None,
    access: list[dict[str, Any]] | None = None,
    access_budget: int = 0,
) -> None:
    """Compare what the accounts reached: objects only one of them saw, asked for as the others.

    ``owned`` lists, per account, the objects it reached with an id the target
    gave it as its own (the user walk's ``owned``). Those are its own for sure:
    they need no marker and are compared by content. ``parameters`` are recon's
    parameter records: an id-like query parameter of a ``GET`` endpoint is filled
    with each account's own id and compared the same way. Routes an admin-role
    account reached are asked for as the other accounts.
    """
    arguments: dict[str, Any] = {"reached_json": json.dumps(reached)}
    if any(owned.values() if owned else ()):
        arguments["owned_json"] = json.dumps(owned)
    # ── objects named by a query parameter, and privileged routes (authz_matrix) ──
    by_query = [
        {"url": a.get("url"), "name": a.get("name")}
        for a in (r.get("attrs") for r in parameters or [] if isinstance(r, dict))
        if isinstance(a, dict)
        and a.get("location") == "query"
        and str(a.get("method") or "GET").upper() == "GET"
        and "id-like" in (a.get("hints") or [])
    ]
    if by_query:
        arguments["parameters_json"] = json.dumps(by_query)
    inferred = _capture("owners_infer", engagement, **arguments)
    owners = inferred.get("owners")
    functions = inferred.get("privileged")
    functions = functions if isinstance(functions, dict) else {}
    out["without_markers"] = [str(n) for n in inferred.get("identities_without_markers") or []]
    if not isinstance(owners, dict) or not (owners or functions):
        return
    if access is not None:  # the same objects, with a write and with the id in a POST body
        from buggy.capture.authz_matrix import plan_access_probes  # noqa: PLC0415

        access.append(
            plan_access_probes(
                owners,
                [r.get("attrs") for r in parameters or [] if isinstance(r, dict)],
                privileged=inferred.get("privileged_identities") or [],
                budget=access_budget,
            )
        )
    # ── end ──
    raw_evidenced = inferred.get("owned")
    evidenced = {str(u) for u in raw_evidenced} if isinstance(raw_evidenced, dict) else set()
    # An inferred object is only ever reported when its owner's marker leaks, so
    # objects of an account without markers would spend requests for nothing.
    unmarked = set(out["without_markers"])
    first = sorted(str(url) for url in owners if str(url) in evidenced)
    rest = sorted(
        str(url)
        for url, owner in owners.items()
        if str(url) not in evidenced and str(owner) not in unmarked
    )
    urls = [*first, *rest][:MAX_ACCESS_URLS]
    if not urls and not functions:
        return
    owners = {url: str(owners[url]) for url in urls}
    out["owned"] = len([url for url in urls if url in evidenced])
    result = _capture(
        "authz_matrix_run",
        engagement,
        urls_json=json.dumps(urls),
        owners_json=json.dumps(owners),
        inferred_json=json.dumps([url for url in urls if url not in evidenced]),
        max_requests=ACCESS_MAX_REQUESTS,
        **({"functions_json": json.dumps(functions)} if functions else {}),
    )
    verdicts = result.get("verdicts")
    if not isinstance(verdicts, dict):
        return
    out["objects"] = len(urls) + len(functions)
    for verdict in verdicts.values():
        name = str(verdict.get("verdict") if isinstance(verdict, dict) else "")
        if name in ("broken_access", "enforced", "inconclusive"):
            out[name] += 1
    queue = result.get("queue")
    ids = queue.get("ids") if isinstance(queue, dict) else None
    for finding_id in [str(i) for i in ids or [] if i]:
        status, grade = _prove(engagement, finding_id, known)
        out["verified"] += status == "exploit_verified"
        out["submit"] += grade == "submit"
        out["findings"].append({"id": finding_id, "status": status, "grade": grade})


#: Most object URLs the access-control sweep asks for, and its request budget.
MAX_ACCESS_URLS = 40
ACCESS_MAX_REQUESTS = 300
NO_ACCOUNTS = (
    "no test accounts are declared; add two in "
    "~/.buggy/secrets/{engagement}/identities.json (docs/findings.md)"
)
NO_OWNED_OBJECTS = (
    "no declared test account lists an object it owns; add owner_of URLs to "
    "~/.buggy/secrets/{engagement}/identities.json (docs/findings.md)"
)


def _owned_urls(identities: list[Any]) -> list[str]:
    """Concrete object URLs the declared accounts own (``owner_of`` without a ``*`` prefix)."""
    urls: set[str] = set()
    for identity in identities:
        owned = identity.get("owner_of") if isinstance(identity, dict) else None
        for url in owned if isinstance(owned, list) else []:
            if isinstance(url, str) and url.startswith(("http://", "https://")) and "*" not in url:
                urls.add(url)
    return sorted(urls)


def run_access_sweep(engagement: str, records: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Ask for every object a test account owns as every other account and as nobody. No LLM.

    This is the access-control check (IDOR, broken object-level authorisation)
    done by code: the operator declares test accounts and what each owns, the
    gateway logs them in and holds their sessions, and the matrix compares who
    received whose data. Only GET requests are sent. A mismatch is queued,
    re-proven and graded like any other finding. Without declared accounts or
    owned objects nothing is sent and ``reason`` says what is missing.
    """
    out: dict[str, Any] = {
        "ran": False,
        "reason": None,
        "accounts": 0,
        "objects": 0,
        "left_out": 0,
        "broken_access": 0,
        "enforced": 0,
        "public": 0,
        "inconclusive": 0,
        "skipped": 0,
        "verified": 0,
        "submit": 0,
        "findings": [],
    }
    listed = _capture("identities_list", engagement)
    if listed.get("error") or listed.get("ok") is False:
        out["reason"] = str(listed.get("detail") or listed.get("error") or "identities unreadable")
        return out
    identities = [row for row in listed.get("identities") or [] if isinstance(row, dict)]
    out["accounts"] = len(identities)
    if not identities:
        out["reason"] = NO_ACCOUNTS.format(engagement=engagement)
        return out
    urls = _owned_urls(identities)
    if not urls:
        out["reason"] = NO_OWNED_OBJECTS.format(engagement=engagement)
        return out
    out["left_out"] = max(0, len(urls) - MAX_ACCESS_URLS)
    urls = urls[:MAX_ACCESS_URLS]
    result = _capture(
        "authz_matrix_run",
        engagement,
        urls_json=json.dumps(urls),
        max_requests=ACCESS_MAX_REQUESTS,
    )
    raw_verdicts = result.get("verdicts")
    if not isinstance(raw_verdicts, dict):
        out["reason"] = str(result.get("detail") or result.get("error") or "the matrix did not run")
        return out
    out["ran"] = True
    out["objects"] = len(urls)
    for verdict in raw_verdicts.values():
        name = str(verdict.get("verdict") if isinstance(verdict, dict) else "")
        if name in ("broken_access", "enforced", "public", "inconclusive"):
            out[name] += 1
    out["skipped"] = len(result.get("skipped") or [])
    queue = result.get("queue")
    ids = queue.get("ids") if isinstance(queue, dict) else None
    known = _known_issues(records)
    for finding_id in [str(i) for i in ids or [] if i]:
        status, grade = _prove(engagement, finding_id, known)
        out["verified"] += status == "exploit_verified"
        out["submit"] += grade == "submit"
        out["findings"].append({"id": finding_id, "status": status, "grade": grade})
    return out


FINDINGS_REPORTS = (("markdown", "report.md"), ("html", "report.html"), ("json", "report.json"))
SARIF_FILE = "findings.sarif"


def with_agent_cost(markdown: str, line: str) -> str:
    """The Markdown report with an "Agent cost" line before its summary."""
    if not line:
        return markdown
    marker = "\n## Summary\n"
    added = f"\nAgent cost: {line}.\n"
    return markdown.replace(marker, added + marker, 1) if marker in markdown else markdown + added


def write_findings_reports(
    control: Path,
    engagement: str,
    summary: dict[str, Any] | None,
    *,
    complete: bool,
    agent_cost: str = "",
) -> dict[str, Any]:
    """Write the findings report (Markdown, HTML, JSON) and SARIF into the control dir.

    The capture server builds them from the findings store: only findings the
    verifier proved are listed as findings. ``agent_cost`` is the one-line cost of
    the Claude Code sessions, added to the Markdown report. Returns
    ``{"written": [...]}`` and, when something could not be produced, ``"errors"``.
    """
    directory = control / engagement
    written: list[str] = []
    errors: list[str] = []
    report_json = ""
    slim = {k: v for k, v in (summary or {}).items() if k in ("records", "last_run", "current_run")}
    for fmt, filename in FINDINGS_REPORTS:
        built = _capture(
            "report_build",
            engagement,
            fmt=fmt,
            recon_summary_json=json.dumps(slim) if slim else "",
            complete=complete,
        )
        text = built.get("report") if isinstance(built, dict) else None
        if not isinstance(text, str):
            errors.append(f"{filename}: {(built or {}).get('error') or built}")
            continue
        if fmt == "markdown":
            text = with_agent_cost(text, agent_cost)
        try:
            directory.mkdir(parents=True, exist_ok=True)
            (directory / filename).write_text(text, encoding="utf-8")
        except OSError as exc:
            errors.append(f"{filename}: {exc}")
            continue
        written.append(filename)
        if fmt == "json":
            report_json = text
    if report_json:
        try:
            from buggy import __version__  # noqa: PLC0415
            from buggy.findings.sarif import to_sarif  # noqa: PLC0415

            document = to_sarif(json.loads(report_json), tool_version=str(__version__))
            (directory / SARIF_FILE).write_text(
                json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            written.append(SARIF_FILE)
        except (ImportError, OSError, ValueError) as exc:
            errors.append(f"{SARIF_FILE}: {exc}")
    return {"written": written, "errors": errors} if errors else {"written": written}


def polish_findings_reports(
    control: Path, engagement: str, make_model: Callable[[], Any], *, agent_cost: str = ""
) -> dict[str, Any]:
    """Add the model-written narrative (``--polish-report``) and render the reports again.

    Reads the ``report.json`` this run wrote and the technologies recon found,
    and rewrites ``report.json``, ``report.md`` and ``report.html`` with the
    narrative. When no narrative can be made (no model, a failed call, a
    refused reply) they stay as written. Returns ``{"written": [...]}`` or
    ``{"error": ...}``.
    """
    from buggy.findings import narrative  # noqa: PLC0415
    from buggy.findings.report import to_html, to_json, to_markdown  # noqa: PLC0415

    directory = control / engagement
    try:
        built = json.loads((directory / "report.json").read_text(encoding="utf-8"))
        seen = directory / TECHNOLOGIES_FILE
        found = json.loads(seen.read_text(encoding="utf-8")) if seen.exists() else {}
    except (OSError, ValueError) as exc:
        return {"error": f"report.json or {TECHNOLOGIES_FILE}: {exc}"}
    technologies = [str(name) for name in _mapping(found).get("technologies") or []]
    try:
        polished = narrative.polish(built, technologies, make_model())
    except narrative.NarrativeError as exc:
        return {"error": f"the model's narrative was refused ({exc})"}
    except Exception as exc:  # noqa: BLE001 - a failed model call leaves the verified reports as they are
        return {"error": f"the model call failed ({type(exc).__name__}: {str(exc)[:200]})"}
    rendered = (
        ("report.json", to_json(polished)),
        ("report.md", with_agent_cost(to_markdown(polished), agent_cost)),
        ("report.html", to_html(polished)),
    )
    try:
        for filename, text in rendered:
            (directory / filename).write_text(text, encoding="utf-8")
    except OSError as exc:
        return {"error": str(exc)}
    return {"written": [filename for filename, _text in rendered]}


WORD_REPORT = "report.docx"
MAX_PROOF_VIDEOS = 40


def _browser(tool: str, engagement: str, **arguments: Any) -> dict[str, Any]:
    from buggy.pipeline.mcp_client import call_mcp_sync, server_configured  # noqa: PLC0415

    if not server_configured("browser"):
        return {"ok": False, "error": "NO_BROWSER", "detail": "no browser server here"}
    return call_mcp_sync("browser", tool, {"engagement": engagement, **arguments})


def write_proof_and_word(
    control: Path, audit: Path, engagement: str, result: dict[str, Any]
) -> dict[str, Any]:
    """For every proven finding: its logs, a video and screenshots; then the Word report.

    Reads the ``report.json`` this run just wrote. Per finding the capture
    server writes the log bundle (requests and responses, a curl script, the
    ledger lines) and the browser records the recorded exchange as a video;
    both land in ``audit/<engagement>/evidence/<finding-id>/``. The Word
    report is built here from the same report, with the class table and the
    not-tested list of this run, and the screenshots embedded. Nothing in this
    step sends a request to the target.
    """
    from buggy.findings.docx import to_docx  # noqa: PLC0415
    from buggy.findings.proof_page import proof_html  # noqa: PLC0415

    out: dict[str, Any] = {"videos": 0, "logs": 0, "word": "", "errors": [], "valid": 0, "held": 0}
    directory = control / engagement
    try:
        report = json.loads((directory / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        out["errors"].append(f"report.json: {exc}")
        return out
    if not isinstance(report, dict):
        out["errors"].append("report.json: not a report")
        return out
    report["coverage"] = list(result.get("coverage") or [])
    report["not_tested"] = list(result.get("not_tested") or [])
    cost = result.get("agent_cost")
    if isinstance(cost, dict) and cost.get("line"):
        report["agent_cost"] = str(cost["line"])
    images: dict[str, bytes] = {}
    videos: dict[str, str] = {}
    # build() already partitioned the report: report["findings"] holds only the
    # reportable findings, and a proven-but-held finding is listed with the
    # unverified items. Evidence is for the reportable findings; a held one gets
    # no video and no log bundle.
    findings = [f for f in report.get("findings") or [] if isinstance(f, dict) and f.get("id")]
    summary = report.get("summary")
    out["valid"] = len(findings)
    out["held"] = int(summary.get("held_proven") or 0) if isinstance(summary, dict) else 0
    for finding in findings[:MAX_PROOF_VIDEOS]:
        finding_id = str(finding["id"])
        folder = f"audit/{engagement}/evidence/{finding_id}"
        logs = _capture("evidence_export", engagement, finding_id=finding_id)
        if logs.get("ok"):
            out["logs"] += 1
            finding["evidence_folder"] = f"~/.buggy/{folder}/"
        else:
            out["errors"].append(f"{finding_id} logs: {logs.get('detail') or logs.get('error')}")
        html = proof_html(
            finding, engagement=engagement, generated_at=str(report.get("generated_at") or "")
        )
        recorded = _browser("proof_record", engagement, finding_id=finding_id, html=html)
        if not recorded.get("ok"):
            out["errors"].append(
                f"{finding_id} video: {recorded.get('detail') or recorded.get('error')}"
            )
            continue
        out["videos"] += 1
        videos[finding_id] = f"~/.buggy/audit/{engagement}/{recorded.get('video')}"
        try:
            images[finding_id] = (audit / engagement / str(recorded.get("screenshot"))).read_bytes()
        except OSError:
            pass  # the report names the video; a missing screenshot does not stop it
    try:
        (directory / WORD_REPORT).write_bytes(to_docx(report, images=images, videos=videos))
        out["word"] = WORD_REPORT
    except (OSError, ValueError) as exc:
        out["errors"].append(f"{WORD_REPORT}: {exc}")
    return out


def _notify(event_builder: str, *args: Any) -> None:
    """Tell the operator (if a webhook is configured). Never raises, never blocks long."""
    try:
        from buggy import notify  # noqa: PLC0415

        notifier = notify.Notifier.from_env()
        notifier.notify(getattr(notify, event_builder)(*args))
    except Exception:  # noqa: BLE001, S110 - a notification must never fail a hunt
        pass


def project_graph(engagement: str) -> str:
    """Project the recon store into the knowledge graph when this process can.

    Returns a one-line outcome. The projection needs the graph database and the
    recon store, which only the full stack's operator has; elsewhere it is skipped.
    """
    try:
        from buggy.pipeline import graph_export  # noqa: PLC0415

        if not graph_export._kg_configured():  # noqa: SLF001
            return "skipped (no graph database configured here)"
        code = graph_export.main([engagement])
    except Exception as exc:  # noqa: BLE001 - the graph is a convenience, never a blocker
        return f"skipped ({type(exc).__name__}: {str(exc)[:120]})"
    return "done" if code == 0 else f"failed (exit {code})"


# ── agents ───────────────────────────────────────────────────────────

_PLACEHOLDER_KEY = re.compile(r"^(your-|sk-buggy-|changeme|<)", re.IGNORECASE)


def model_configured(env: dict[str, str] | None = None) -> bool:
    """Whether any model provider is set up, judged from the environment.

    True for a provider API key that is not a template placeholder, a
    subscription login toggle (``BUGGY_AUTH_*``), or a local Ollama endpoint.
    This only saves a doomed run from waiting on its timeout; the model
    gateway remains the authority.
    """
    source = os.environ if env is None else env
    for name, value in source.items():
        text = (value or "").strip()
        if not text:
            continue
        if (
            name.endswith("_API_KEY")
            and not name.startswith("LITELLM")
            and not _PLACEHOLDER_KEY.match(text)
        ):
            return True
        if name.startswith("BUGGY_AUTH_") and text.lower() in {"1", "true", "yes", "on"}:
            return True
        if name in ("OLLAMA_API_BASE", "OLLAMA_BASE_URL", "OLLAMA_HOST"):
            return True
    return False


def kickoff_text(
    slug: str,
    scope: dict[str, Any],
    *,
    recon_done: bool,
    instruction: str,
    probes: dict[str, Any] | None = None,
) -> str:
    blocked = scope["enforcement_extra"]["sandbox_egress"] == "blocked"
    parts = [
        f"Begin authorized engagement '{slug}'. Targets: {', '.join(scope['targets'])}.",
        "Work each lead in a loop, most serious first: orient on the recon the pipeline already "
        "gathered, test the lead's bug class, prove it with a baseline control, then verify and "
        "grade it before moving on.",
        "The scope is already enforced (plan/roe.json mirrors it); do not interview the operator "
        "for scope. Call scope_show first.",
        (
            "Recon is already done by the deterministic pipeline: read it with recon_summary and "
            "recon_query (services, endpoints, API operations, GraphQL, known issues). Do not "
            "re-enumerate or re-scan."
            if recon_done
            else "The recon pipeline may still be running: read what exists with recon_summary "
            "and recon_query before doing any enumeration yourself."
        ),
        "Work the queue: candidates_next returns the leads to prove, most promising first "
        "(scanner hits, recon leads, probe results), already deduplicated and claimed for you. "
        "Read facts_list before starting and record what you learn with fact_add so other "
        "agents do not repeat it; memory_search returns lessons from earlier engagements on "
        "the same technology. recon_coverage shows what recon did not check. leads_ruled_out "
        "lists what was already tried and dropped, and why: do not repeat a ruled-out technique "
        "at the same endpoint and parameter (a failed attempt such as a timeout may be retried). "
        "findings_chains shows which proven findings could chain; test those as leads.",
        "Spend your effort on what needs judgement: choose what to test, run the deterministic "
        "probes (probe_list, probe_run) on the best candidates, and chain confirmed results into "
        "impact. Priorities: access control and IDOR, authentication and session, SSRF, business "
        "logic, API flaws, GraphQL. For access control use identities_list and authz_matrix_run, "
        "or http_send with identity=...; you never handle a credential.",
        "When no probe fits a lead, describe the check yourself as a recipe (JSON steps, "
        "extractions and a verdict) and validate it with recipe_check, then run it with "
        "recipe_run; always include a control step that shows the normal behaviour.",
        (
            "The sandbox has no network path to the target. Send every request with http_send, "
            "probe_run or the browser_* tools; a state-changing request returns APPROVAL_REQUIRED "
            "until the operator allows it, so batch those and keep working on read-only checks."
            if blocked
            else "Prefer http_send, probe_run and browser_* for anything that counts as evidence."
        ),
        "A claim is not a finding. Submit it with finding_submit (cite capture_ids as "
        "assertions against the endpoint you name, say what the owner should change, and name "
        "the invariant it breaks and the entry point a user reaches first), then "
        "call finding_verify: only the independent verifier makes it exploit_verified. Fix or "
        "drop what comes back inconclusive, then finding_grade. Also record verified findings "
        "with report_record_finding. No denial of service, no social engineering, no data "
        "beyond what proves the issue.",
    ]
    if probes and probes.get("ran"):
        parts.append(
            f"A read-only probe sweep already ran ({probes['ran']} runs: sqli, xss_reflected, "
            "ssti, open_redirect and path_traversal on GET query parameters, cors on each "
            f"service, graphql_checks; {probes.get('verified', 0)} findings re-proven, see "
            "findings_list). Do not repeat those runs. Use probes where the sweep cannot go: "
            "request bodies, authenticated endpoints, test accounts, and state-changing probes."
        )
    if instruction.strip():
        parts.append(f"Operator instruction: {instruction.strip()}")
    return " ".join(parts)


def orchestrator_kickoff_text(
    slug: str,
    scope: dict[str, Any],
    *,
    recon_done: bool,
    instruction: str,
    probes: dict[str, Any] | None = None,
) -> str:
    """Kickoff for the built-in LangGraph orchestrator (``assistant="buggy"``).

    The orchestrator plans and reads: it has the OPPLAN tools, ``task()``
    delegation and the reader stack (``scope_show``, ``recon_summary``,
    ``findings_list`` ...). It has no capture or browser tools, so unlike the
    single-agent bridge brief (``kickoff_text``) it never names ``http_send``,
    ``probe_run`` or ``finding_submit`` — those belong to the specialists it
    dispatches with ``task()``.
    """
    parts = [
        f"Begin authorized engagement '{slug}'. Targets: {', '.join(scope['targets'])}.",
        "This is an unattended, pre-authorized run. The scope is already enforced "
        "(plan/roe.json mirrors it); call scope_show to read it and do not interview the "
        "operator for scope or pause for OPPLAN approval.",
        (
            "Recon is already done by the deterministic pipeline: read it with recon_summary, "
            "recon_query and recon_coverage. Do not re-enumerate."
            if recon_done
            else "The recon pipeline may still be running: read what exists with recon_summary "
            'and recon_coverage, then dispatch task("recon", ...) to finish enumeration.'
        ),
        "Read the leads and findings so far with findings_list, leads_ruled_out and "
        "findings_chains; memory_search returns lessons from earlier engagements on the same "
        "technology. You plan and read — you have no capture or browser tools of your own.",
        "Build the OPPLAN with add_objective (one objective per specialist context window, "
        "kill-chain order via blocked_by), then run the execution loop: delegate every test to "
        'a specialist with task("recon" | "exploit" | "analyst", ...), handing over the '
        "workspace path, the scope summary, the objective's acceptance criteria and prior "
        "findings. The specialists send the requests, run the probes and submit the findings; "
        "you track objectives and synthesize the report.",
        "Priorities: access control and IDOR, authentication and session, SSRF, business logic, "
        "API flaws, GraphQL. No denial of service, no social engineering, no data beyond what "
        "proves the issue — carry these into every task() dispatch.",
    ]
    if probes and probes.get("ran"):
        parts.append(
            f"A read-only probe sweep already ran ({probes['ran']} runs; "
            f"{probes.get('verified', 0)} findings re-proven, see findings_list). Do not "
            "re-dispatch those classes on GET query parameters; focus specialists on request "
            "bodies, authenticated endpoints and state-changing checks the sweep cannot reach."
        )
    if instruction.strip():
        parts.append(f"Operator instruction: {instruction.strip()}")
    return " ".join(parts)


# ── result ───────────────────────────────────────────────────────────


def _capture(tool: str, engagement: str, **arguments: Any) -> dict[str, Any]:
    from buggy.pipeline.mcp_client import call_mcp_sync  # noqa: PLC0415

    return call_mcp_sync("capture", tool, {"engagement": engagement, **arguments})


def status_sections(slug: str, control: Path) -> dict[str, Any]:
    """The ``buggy-cli status`` snapshot of this engagement; ``{}`` when it cannot be taken.

    Findings and approvals are counted from it, so the result file and
    ``status`` cannot disagree. Of its remote reads only ``findings_list`` is
    made: the recon state is the one this run watched, and captures are not
    part of the result.
    """
    try:
        from buggy.cli import status  # noqa: PLC0415 - only at the end of a run
    except ImportError:
        return {}

    def fetch(server: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if (server, tool) == ("capture", "findings_list"):
            return _capture(tool, **arguments)
        return {"error": "not read by hunt"}

    try:
        return status.snapshot(
            slug, control=control, audit=_paths.audit_root(), fetch=fetch, now=time.time()
        )
    except Exception:  # noqa: BLE001 - counts that cannot be read are reported as unavailable
        return {}


def count_findings(section: Any) -> dict[str, Any]:
    """Finding counts from the ``findings`` section of a status snapshot.

    ``exploit_verified`` counts every re-proved finding by severity;
    ``reportable`` counts only those the grader cleared to submit (or left
    ungraded when grading was off), and ``held_proven`` counts the rest, the
    proven findings the grader held or discarded. The ``--fail-on`` gate reads
    ``reportable``. An unavailable section counts as zero and says
    ``"available": false``. An exploit-verified finding whose severity is not one
    of the five is counted under ``unknown`` rather than dropped.
    """
    section = section if isinstance(section, dict) else {}
    counts: dict[str, Any] = {
        "available": bool(section.get("available")),
        "exploit_verified": dict.fromkeys(SEVERITIES, 0),
        "reportable": dict.fromkeys(SEVERITIES, 0),
        "held_proven": 0,
        "inconclusive": 0,
        "candidates": 0,
    }
    if not counts["available"]:
        return counts
    verified, reportable = counts["exploit_verified"], counts["reportable"]
    for item in section.get("exploit_verified") or []:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity") or "").lower()
        key = severity if severity in SEVERITIES else "unknown"
        verified[key] = verified.get(key, 0) + 1
        if str(item.get("grade") or "") in REPORTABLE_GRADES:
            reportable[key] = reportable.get(key, 0) + 1
        else:
            counts["held_proven"] += 1
    by_status = section.get("by_status")
    by_status = by_status if isinstance(by_status, dict) else {}
    counts["inconclusive"] = int(by_status.get("inconclusive") or 0)
    counts["candidates"] = int(by_status.get("candidate") or 0)
    return counts


def verified_findings_line(slug: str, control: Path) -> str:
    """How many findings the store verified, and how many of those are reportable."""
    counts = count_findings(status_sections(slug, control).get("findings"))
    if not counts["available"]:
        return "not counted: the finding store could not be read"
    verified, reportable = (sum(counts[key].values()) for key in ("exploit_verified", "reportable"))
    return f"{verified} verified, {reportable} reportable"


def recon_is_complete(state: str) -> bool:
    """False for a recon run that timed out or ended in any state but ``completed``.

    A run this command did not watch (no recon server, ``--no-recon-wait``,
    a mode the pipeline does not run in) is not called incomplete; its state
    in the result file says that it was not watched.
    """
    return state == RECON_COMPLETED or state in RECON_NOT_WATCHED


def recon_outcome(state: str, summary: dict[str, Any] | None) -> dict[str, Any]:
    """The ``recon`` block of the result: how the watch ended and what the store holds."""
    summary = summary or {}
    records = summary.get("records")
    last = summary.get("last_run")
    drops = last.get("scope_drops") if isinstance(last, dict) else None
    return {
        "state": state,
        "records": {
            str(name): count
            for name, count in sorted((records if isinstance(records, dict) else {}).items())
            if type(count) is int
        },
        # The drop count belongs to a finished run; a run still going has none yet.
        "scope_drops": drops if type(drops) is int and state != RECON_TIMED_OUT else None,
    }


_PROBE_COUNTS = (
    "planned", "left_out", "ran", "vulnerable", "not_vulnerable", "undecided", "refused",
    "held_for_approval", "verified", "submit",
)  # fmt: skip


def _probes_result(probes: Any) -> dict[str, Any]:
    """The sweep's counts for the result file; ``{"ran_sweep": False}`` when it did not run."""
    if not isinstance(probes, dict):
        return {"ran_sweep": False}
    counts = {name: int(probes.get(name) or 0) for name in _PROBE_COUNTS}
    return {"ran_sweep": True, **counts, "error": probes.get("error")}


_ACCESS_COUNTS = (
    "accounts", "objects", "left_out", "broken_access", "enforced", "public", "inconclusive",
    "skipped", "verified", "submit",
)  # fmt: skip


def _signed_in_result(signed_in: Any) -> dict[str, Any]:
    """The signed-in stage for the result file: counts only, no finding lists."""
    if not isinstance(signed_in, dict):
        return {"ran": False, "reason": "not run"}
    raw_inferred = signed_in.get("inferred")
    inferred: dict[str, Any] = raw_inferred if isinstance(raw_inferred, dict) else {}
    return {
        "ran": bool(signed_in.get("ran")),
        "reason": signed_in.get("reason"),
        "accounts": [a for a in signed_in.get("accounts") or [] if isinstance(a, dict)],
        "urls_reached": int(signed_in.get("urls_reached") or 0),
        "new_inputs": int(signed_in.get("new_inputs") or 0),
        "probes": _probes_result(signed_in.get("probes")),
        "state": _probes_result(signed_in.get("state")),
        "inferred": {k: v for k, v in inferred.items() if k != "findings"},
        "browser": {k: v for k, v in (signed_in.get("browser") or {}).items() if k != "rerun"},
    }


def _access_result(access: Any) -> dict[str, Any]:
    """The access-control sweep's counts for the result file."""
    if not isinstance(access, dict):
        return {"ran": False, "reason": "not run"}
    counts = {name: int(access.get(name) or 0) for name in _ACCESS_COUNTS}
    return {"ran": bool(access.get("ran")), "reason": access.get("reason"), **counts}


def build_result(
    slug: str, outcome: dict[str, Any], sections: dict[str, Any], *, now: float
) -> dict[str, Any]:
    """What ``hunt-result.json`` says. ``complete`` is false when recon timed out or
    finished in any state but ``completed``, or when the agent run failed."""
    recon, agent = outcome["recon"], outcome["agent"]
    approvals = sections.get("approvals")
    approvals = approvals if isinstance(approvals, dict) else {}
    return {
        "engagement": slug,
        "finished_at": now,
        "recon": recon,
        "issues": {severity: int(outcome["issues"].get(severity, 0)) for severity in SEVERITIES},
        "findings": count_findings(sections.get("findings")),
        "approvals_pending": int(approvals.get("pending") or 0)
        if approvals.get("available")
        else 0,
        "agent": {
            "ran": bool(agent["ran"]),
            "error": agent["error"],
            **({"runner": str(agent["runner"])} if agent.get("runner") else {}),
            **({"disprover": str(agent["disprover"])} if agent.get("disprover") else {}),
        },
        **({"agent_cost": outcome["agent_cost"]} if outcome.get("agent_cost") else {}),
        "probes": _probes_result(outcome.get("probes")),
        "access": _access_result(outcome.get("access")),
        "signed_in": _signed_in_result(outcome.get("signed_in")),
        "accounts": outcome.get("accounts") or {"enabled": False},
        "state": _probes_result(outcome.get("state")),
        **({"leads": dict(outcome["leads"])} if outcome.get("leads") else {}),
        "not_tested": list(outcome.get("not_tested") or []),
        "coverage": list(outcome.get("coverage") or []),
        "complete": recon_is_complete(recon["state"]) and not agent["error"],
    }


def gate_count(result: dict[str, Any], fail_on: str | None, include_issues: bool) -> int:
    """How many things are at or above ``fail_on``; 0 without a threshold.

    Reportable findings always count, known issues only with ``include_issues``.
    A proven finding the grader held or discarded does not count. A reportable
    finding of unknown severity meets every threshold: a gate does not pass on a
    finding it cannot rank.
    """
    if not fail_on:
        return 0
    at_or_above = SEVERITIES[: SEVERITIES.index(fail_on) + 1]
    reportable = result["findings"]["reportable"]
    count = sum(reportable.get(severity, 0) for severity in at_or_above) + reportable.get(
        "unknown", 0
    )
    if include_issues:
        count += sum(result["issues"].get(severity, 0) for severity in at_or_above)
    return count


def exit_code(result: dict[str, Any], *, fail_on: str | None, fail_on_issues: bool) -> int:
    if not result["complete"]:
        return EXIT_INCOMPLETE
    return EXIT_FINDINGS if gate_count(result, fail_on, fail_on_issues) else EXIT_OK


def write_result(control: Path, slug: str, result: dict[str, Any]) -> Path:
    """Write ``hunt-result.json`` atomically; a reader never sees half a file."""
    directory = control / slug
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / RESULT_FILE
    fd, tmp_name = tempfile.mkstemp(dir=directory, prefix=".hunt-result-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(result, indent=2) + "\n")
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, target)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return target


# ── entry ────────────────────────────────────────────────────────────


def _access_stage(
    args: argparse.Namespace,
    slug: str,
    records: dict[str, list[dict[str, Any]]],
    signed_in: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Run the access-control sweep unless probes are off; print one summary.

    This sweep asks for the objects the operator declared (``owner_of``). When
    the user walk already compared the objects the accounts own, a missing
    declaration is not a gap and is said so.
    """
    if getattr(args, "no_probes", False):
        return None
    access = run_access_sweep(slug, records)
    walked = int((((signed_in or {}).get("inferred")) or {}).get("objects") or 0)
    if not access["ran"] and walked:
        print(
            f"  access control   {walked} objects the accounts own were compared above; "
            "no objects declared in owner_of",
            file=sys.stderr,
        )
    elif not access["ran"]:
        print(f"  access control   not run: {access['reason']}", file=sys.stderr)
    else:
        line = (
            f"{access['objects']} owned objects asked as {access['accounts']} accounts and "
            f"without credentials: {access['broken_access']} readable by a non-owner, "
            f"{access['enforced']} enforced, {access['inconclusive']} could not tell; "
            f"{access['verified']} re-proven, {access['submit']} graded submit"
        )
        if access["left_out"]:
            line += f" ({access['left_out']} more objects left out)"
        print(f"  access control   {line}", file=sys.stderr)
        for found in access["findings"]:
            print(
                f"    {found['id']}  access_control  {found['status']}"
                + (f"/{found['grade']}" if found["grade"] else ""),
                file=sys.stderr,
            )
    if args.non_interactive:
        print(json.dumps({"type": "access_sweep", **access}))
    return access


def _held(counts: dict[str, Any], slug: str) -> str:
    waiting = int(counts.get("held_for_approval") or 0)
    return (
        f", {waiting} waiting for your approval (buggy-cli approvals list {slug})"
        if waiting
        else ""
    )


def _write_operations(records: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Write operations recon knows from an API description, with their body field names."""
    grouped: dict[tuple[str, str], list[str]] = {}
    for record in records.get("parameter", []):
        raw = record.get("attrs")
        attrs: dict[str, Any] = raw if isinstance(raw, dict) else {}
        method, url = str(attrs.get("method") or "").upper(), str(attrs.get("url") or "")
        if attrs.get("location") == "body" and method == "POST" and url and attrs.get("name"):
            grouped.setdefault((method, url), []).append(str(attrs["name"]))
    return [
        {"method": method, "url": url, "body_fields": sorted(set(fields))}
        for (method, url), fields in sorted(grouped.items())
    ]


def run_account_creation(
    engagement: str, records: dict[str, list[dict[str, Any]]]
) -> dict[str, Any]:
    """Ask the gateway to register and sign in the test accounts the operator allowed.

    The gateway does it and keeps the credentials; this side only learns the
    account names. It refuses unless the operator's switch is in the enforced
    scope, so calling it without the switch sends nothing.
    """
    seeds = _service_urls(records)
    if not seeds:
        return {"ok": False, "enabled": True, "created": [], "reused": [], "failed": [],
                "reason": "recon found no live service to look for a sign-up on"}  # fmt: skip
    from buggy.capture.accounts import api_surface  # noqa: PLC0415

    result = _capture(
        "accounts_provision",
        engagement,
        seeds_json=json.dumps(seeds),
        api_operations_json=json.dumps(_write_operations(records)),
        # A single-page application has no sign-up form: the JSON endpoints recon found.
        api_surface_json=json.dumps(api_surface(records)),
    )
    if "created" not in result:
        return {"ok": False, "enabled": True, "created": [], "reused": [], "failed": [],
                "reason": str(result.get("detail") or result.get("error") or "not available")[:300]}  # fmt: skip
    names = [str(n) for n in [*(result.get("created") or []), *(result.get("reused") or [])]]
    failed = [f for f in result.get("failed") or [] if isinstance(f, dict)]
    out: dict[str, Any] = {
        "ok": bool(names),
        "enabled": bool(result.get("enabled", True)),
        "created": [str(n) for n in result.get("created") or []],
        "reused": [str(n) for n in result.get("reused") or []],
        "failed": [
            {
                "name": str(f.get("name") or ""),
                "reason": str(f.get("reason") or ""),
                "detail": str(f.get("detail") or "")[:200],
            }
            for f in failed
        ],
        "reason": "" if names else "; ".join(str(f.get("reason")) for f in failed) or "no account",
    }
    out["your_turn"] = operator_steps(engagement, result, out)
    return out


#: Blockers a person can clear by finishing the sign-up Buggy started or prepared.
_FINISH_SIGNUP = frozenset(
    {"CAPTCHA", "UNKNOWN_REQUIRED_FIELD", "REGISTRATION_REFUSED", "WAITING_FOR_OPERATOR",
     "NO_SIGNUP_FOUND", "LOGIN_FAILED"}
)  # fmt: skip
WANTED_ACCOUNTS = 2


def operator_steps(engagement: str, raw: dict[str, Any], summary: dict[str, Any]) -> list[str]:
    """What the operator has to do so that account creation can finish; ``[]`` when nothing.

    Buggy does everything it can by itself. Where a person is needed (a
    CAPTCHA, a link in an email, a sign-up it could not find), it says exactly
    what to do, with the values it prepared, and continues on ``--resume``.
    """
    working = len(summary["created"]) + len(summary["reused"])
    reasons = {f["reason"] for f in summary["failed"]}
    if working >= WANTED_ACCOUNTS or not reasons or reasons == {"NOT_ENABLED"}:
        return []
    raw_signup, raw_login = raw.get("signup"), raw.get("login")
    signup: dict[str, Any] = raw_signup if isinstance(raw_signup, dict) else {}
    login: dict[str, Any] = raw_login if isinstance(raw_login, dict) else {}
    where = str(signup.get("url") or "the target's sign-up page")
    file = f"~/.buggy/{raw.get('credentials_file') or f'audit/{engagement}/accounts-created.json'}"
    resume = f"buggy hunt --resume {engagement}"
    declare = (
        f"declare two accounts by session cookie or header in "
        f"~/.buggy/secrets/{engagement}/identities.json (format: docs/findings.md), then run: "
        f"{resume}"
    )
    if "SSO_ONLY" in reasons or (not login and "EMAIL_VERIFICATION" not in reasons):
        # Nothing Buggy can sign in to with a password: the operator hands over sessions.
        why = (
            "the site signs in through single sign-on"
            if "SSO_ONLY" in reasons
            else "Buggy found no sign-in form or API it can use"
        )
        return [f"Sign-in cannot be automated here ({why}).", f"Sign in yourself and {declare}"]
    if "EMAIL_VERIFICATION" in reasons:
        return [
            "The accounts are registered and wait for email verification.",
            "Open the verification emails sent to your address pattern and click the links.",
            f"Then run: {resume}  (Buggy signs in and continues)",
        ]
    if reasons & _FINISH_SIGNUP:
        blocker = "a CAPTCHA" if "CAPTCHA" in reasons else "a step it cannot do by itself"
        return [
            f"Sign-up needs you once: {blocker}.",
            f"Open {where} and register the accounts with the email, user name and password "
            f"Buggy prepared for each: {file}",
            f"Then run: {resume}  (Buggy signs in with them and continues)",
        ]
    return []


def _accounts_stage(
    args: argparse.Namespace,
    slug: str,
    scope: dict[str, Any],
    records: dict[str, list[dict[str, Any]]],
) -> dict[str, Any] | None:
    """Create test accounts when the operator allowed it for this run; print what happened."""
    if not scope["enforcement_extra"].get("account_creation") or getattr(args, "no_probes", False):
        return None
    result = run_account_creation(slug, records)
    if result["ok"]:
        made = ", ".join(result["created"]) or "none new"
        kept = f"; reused {', '.join(result['reused'])}" if result["reused"] else ""
        print(f"  test accounts    created {made}{kept}", file=sys.stderr)
    else:
        print(f"  test accounts    not ready yet: {result['reason']}", file=sys.stderr)
    for failure in result["failed"]:
        print(f"    not created: {failure['reason']} {failure['detail']}".rstrip(), file=sys.stderr)
    if result["your_turn"]:
        print("  YOUR TURN        " + result["your_turn"][0], file=sys.stderr)
        for number, step in enumerate(result["your_turn"][1:], 1):
            print(f"    {number}. {step}", file=sys.stderr)
        _notify("failure_event", slug, "test accounts need you", " ".join(result["your_turn"]))
    if args.non_interactive:
        print(json.dumps({"type": "accounts", **result}))
    return result


def _signed_in_stage(
    args: argparse.Namespace,
    slug: str,
    records: dict[str, list[dict[str, Any]]],
    *,
    defer: bool = False,
) -> dict[str, Any] | None:
    """Test behind the login as the declared accounts; print what happened.

    With ``defer`` the accounts walk the app and the access-control comparison
    runs; their probe runs wait for :func:`_class_stage`.
    """
    if getattr(args, "no_probes", False):
        return None
    result = run_signed_in(
        slug,
        records,
        budget=getattr(args, "probe_budget", None),
        state_budget=getattr(args, "state_probe_budget", None),
        defer=defer,
        control=_paths.control_root(getattr(args, "control_root", None)),
    )
    if not result["ran"]:
        print(f"  signed-in        not run: {result['reason']}", file=sys.stderr)
    else:
        used = [a for a in result["accounts"] if "error" not in a]
        probes, state, inferred = result["probes"], result["state"], result["inferred"]
        print(
            f"  signed-in        {len(used)} accounts crawled: {result['urls_reached']} URLs "
            f"reached, {result['new_inputs']} inputs recon had not seen",
            file=sys.stderr,
        )
        if result.get("api_endpoints") or result.get("templates"):
            filled = sum(int(a.get("filled") or 0) for a in used)
            answered = sum(int(a.get("filled_answered") or 0) for a in used)
            owned = sum(int(a.get("owned") or 0) for a in used)
            print(
                f"    used like a user  {result.get('api_endpoints', 0)} API endpoints and "
                f"{result.get('templates', 0)} templated ones from recon; {filled} filled with "
                f"ids the account received, {answered} answered, {owned} of its own objects",
                file=sys.stderr,
            )
        browser = result["browser"]
        if browser["files"]:
            print(
                f"    in the browser    {browser['pages']} pages opened, {browser['operations']} "
                f"JSON API calls kept for recon ({', '.join(browser['files'])})",
                file=sys.stderr,
            )
        elif browser["reason"]:
            print(f"    in the browser    not run: {browser['reason']}", file=sys.stderr)
        for account in result["accounts"]:
            if "error" in account:
                print(f"    {account['name']}: not usable ({account['error']})", file=sys.stderr)
            elif account.get("session") == "unproven":
                print(
                    f"    {account['name']}: no page showed this account signed in, so a "
                    "signed-out or expired session cannot be told apart; add `markers` or a "
                    "`check` URL for it to identities.json",
                    file=sys.stderr,
                )
        if defer:
            waiting = sum(len(planned["steps"]) for _kind, planned in result.get("deferred", []))
            print(
                f"    tests as these accounts  {waiting} planned; they run class by class below",
                file=sys.stderr,
            )
        else:
            print(
                f"    read-only probes  {probes['ran']} run, {probes['vulnerable']} positive, "
                f"{probes['verified']} re-proven, {probes['submit']} graded submit"
                + _held(probes, slug),
                file=sys.stderr,
            )
            print(
                f"    write operations  {state['planned']} runs planned, "
                f"{state['ran'] - state['refused']} sent, {state['vulnerable']} positive, "
                f"{state['verified']} re-proven" + _held(state, slug),
                file=sys.stderr,
            )
        if inferred["objects"]:
            print(
                f"    objects one account reached and another did not: {inferred['objects']} "
                f"asked for as the others: {inferred['broken_access']} readable by a "
                f"non-owner, {inferred['enforced']} enforced, {inferred['inconclusive']} could "
                f"not tell; {inferred['verified']} re-proven",
                file=sys.stderr,
            )
        if inferred["without_markers"]:
            print(
                "    no markers declared for: "
                + ", ".join(inferred["without_markers"])
                + " (an inferred object is only reported when the owner's marker leaks; add "
                "`markers` to identities.json)",
                file=sys.stderr,
            )
        for found in [*probes["findings"], *state["findings"], *inferred["findings"]]:
            print(
                f"    {found['id']}  {found.get('probe', 'access_control')}  {found['status']}"
                + (f"/{found['grade']}" if found["grade"] else ""),
                file=sys.stderr,
            )
    if args.non_interactive:
        shown = {k: v for k, v in result.items() if k not in ("deferred", "walked")}
        print(json.dumps({"type": "signed_in", **shown}))
    return result


def run_by_class(
    engagement: str,
    groups: list[tuple[str, dict[str, Any], dict[str, Any]]],
    known: str,
    *,
    report: Any = None,
    accounts: tuple[str, ...] = (),
    reach: dict[Any, Any] | None = None,
) -> list[dict[str, Any]]:
    """Send every planned run one bug class at a time, in the order the owner set.

    ``groups`` is ``(label, planned, counts)``: the plan (logged out, as an
    account, state-changing) and the counts it adds to. For each class in
    :data:`buggy.pipeline.sweep.CLASS_ORDER` the runs of that class are sent
    from every group before the next class starts, so access control is done
    before SQL injection, SQL injection before XSS, and so on. ``report`` is
    called once per class with its row. Stops at the first class whose runs
    could not reach the capture server. ``accounts`` are the usable test
    accounts: an endpoint that asks for a login is probed as one of them
    (:func:`_baseline`).
    """
    from buggy.pipeline import sweep  # noqa: PLC0415

    for _label, planned, counts in groups:
        counts["left_out"] = int(counts.get("left_out") or 0) + int(planned.get("left_out") or 0)
    rows: list[dict[str, Any]] = []
    reach = {} if reach is None else reach
    for cls in [*sweep.CLASS_ORDER, "other"]:
        row = {"class": cls, **dict.fromkeys(_CLASS_COUNTS, 0)}
        stopped = None
        for _label, planned, counts in groups:
            steps = [s for s in planned["steps"] if (sweep.class_of(s["probe"]) or "other") == cls]
            if not steps:
                continue
            done = _run_steps(
                engagement, {"steps": steps, "left_out": 0}, known, accounts=accounts, reach=reach
            )
            _add_counts(counts, done)
            for key in _CLASS_COUNTS:
                row[key] += int((done["by_class"].get(cls) or {}).get(key) or 0)
            if done["error"]:
                stopped = done["error"]
                break
        if row["checks"] or stopped:
            rows.append(row)
            if report is not None:
                report(row)
        if stopped:
            break
    return rows


def _class_stage(
    args: argparse.Namespace,
    slug: str,
    records: dict[str, list[dict[str, Any]]],
    signed_in: dict[str, Any] | None,
    leads: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Every test, one bug class at a time: logged out, as each account, and the writes.

    Returns ``(probes, state)``: the counts of the logged-out sweep and of the
    state-changing runs from the API description. The runs planned as the
    accounts add to ``signed_in``'s own counts. The queued leads the plans did
    not cover are tested last (:func:`run_leads`): their runs add to the same
    counts, and what became of each lead is put in ``leads`` when given.
    """
    from buggy.pipeline import sweep  # noqa: PLC0415

    deferred = (signed_in or {}).pop("deferred", [])
    walked = (signed_in or {}).pop("walked", {})
    known_ids = {"reached": walked.get("reached") or [], "filled": walked.get("filled") or []}
    usable = tuple(walked.get("accounts") or [])
    unresolved: list[str] = []
    if getattr(args, "no_probes", False):
        print("  probe sweep      skipped (--no-probes)", file=sys.stderr)
        return None, None
    groups: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    probes: dict[str, Any] | None = None
    budget = getattr(args, "probe_budget", None)
    if budget is None or budget > 0:
        planned = sweep.plan(
            records, budget=sweep.DEFAULT_BUDGET if budget is None else budget, **known_ids
        )
        unresolved += planned["unresolved"]
        probes = _empty_counts()
        groups.append(("logged out", planned, probes))
    else:
        print("  logged out       skipped (--probe-budget 0)", file=sys.stderr)
    for kind, planned in deferred:
        if signed_in is not None:
            groups.append((f"as accounts ({kind})", planned, signed_in[kind]))
    state: dict[str, Any] | None = None
    state_budget = getattr(args, "state_probe_budget", None)
    if state_budget is None or state_budget > 0:
        planned = sweep.plan_state_changing(
            records,
            budget=sweep.DEFAULT_STATE_BUDGET if state_budget is None else state_budget,
            identity=usable[0] if usable else "",
            **known_ids,
        )
        unresolved += [url for url in planned["unresolved"] if url not in unresolved]
        state = _empty_counts()
        groups.append(("writes", planned, state))
    total = sum(len(planned["steps"]) for _l, planned, _c in groups)
    print(f"  tests by class   {total} runs planned; one class at a time:", file=sys.stderr)

    def show(row: dict[str, Any]) -> None:
        line = f"    {row['class']:<18} {row['checks']:>3} run, {row['positive']} positive, {row['proven']} re-proven"
        if row["held"]:
            line += f", {row['held']} waiting for you"
        print(line, file=sys.stderr)

    reach: dict[Any, Any] = {}
    run_by_class(slug, groups, _known_issues(records), report=show, accounts=usable, reach=reach)
    proven = [
        entry
        for _label, _planned, counts in groups
        for entry in counts.get("findings") or []
        if entry.get("status") == "exploit_verified"
    ]
    if proven:
        queued = queue_siblings(slug, records, proven)
        if queued.get("rows"):
            print(
                f"  sibling leads    {queued.get('created', 0)} new of {queued['rows']} "
                f"from {len(proven)} proven finding(s)",
                file=sys.stderr,
            )
    led = run_leads(
        slug,
        records,
        _known_issues(records),
        done={sweep.step_key(step) for _l, planned, _c in groups for step in planned["steps"]},
        reads=probes,
        writes=state,
        accounts=usable,
        reach=reach,
        known_ids=known_ids,
        state_budget=state_budget,
    )
    if leads is not None:
        leads.update(led)
    if led["open"]:
        print(
            f"  queued leads     {led['open']} open: {led['tested']} tested now in {led['runs']} "
            f"runs ({led['proven']} proven), {led['covered']} already tested by the sweep",
            file=sys.stderr,
        )
        for reason, count in sorted(led["not_tested"].items()):
            print(f"    NOT TESTED       {count} leads: {reason}", file=sys.stderr)
    for counts in (probes, state):
        if counts is not None:
            counts["planned"] = int(counts.get("planned") or 0)
    if probes is not None:
        line = (
            f"{probes['ran']} of {probes['planned']} run, {probes['vulnerable']} positive, "
            f"{probes['verified']} re-proven, {probes['submit']} graded submit"
            + _held(probes, slug)
        )
        if probes["left_out"]:
            line += f" ({probes['left_out']} more left out by the budget; --probe-budget)"
        if probes["error"]:
            line += f"; stopped: {probes['error']}"
        print(f"  logged out       {line}", file=sys.stderr)
    blocked: dict[str, int] = {}
    for _label, _planned, counts in groups:
        for reason, count in (counts.get("blocked_reasons") or {}).items():
            blocked[reason] = blocked.get(reason, 0) + int(count)
    for reason, count in sorted(blocked.items()):
        print(f"    NOT TESTED       {count} runs not sent: {reason}", file=sys.stderr)
    if unresolved:
        print(
            f"    NOT TESTED       {len(unresolved)} templated endpoints have no known "
            f"identifier (e.g. {unresolved[0]}): declare a test account that owns such an "
            "object, or browse there through the proxy",
            file=sys.stderr,
        )
    if state is not None and state["left_out"]:
        print(
            f"    NOT TESTED       {state['left_out']} more write-operation runs left out by "
            "the budget; --state-probe-budget",
            file=sys.stderr,
        )
    if signed_in is not None and deferred:
        mine, writes = signed_in["probes"], signed_in["state"]
        print(
            f"  as the accounts  {mine['ran']} read-only run, {writes['planned']} writes planned: "
            f"{mine['vulnerable'] + writes['vulnerable']} positive, "
            f"{mine['verified'] + writes['verified']} re-proven" + _held(writes, slug),
            file=sys.stderr,
        )
    if state is not None and state["planned"]:
        print(
            f"  write operations {state['planned']} state-changing runs planned from the API "
            f"description: {state['ran'] - state['refused']} sent, {state['vulnerable']} "
            f"positive, {state['verified']} re-proven" + _held(state, slug),
            file=sys.stderr,
        )
    found = [
        *(probes or {}).get("findings", []),
        *((signed_in or {}).get("probes") or {}).get("findings", []),
        *((signed_in or {}).get("state") or {}).get("findings", []),
        *(state or {}).get("findings", []),
    ]
    for entry in found:
        print(
            f"    {entry['id']}  {entry['probe']}  {entry['status']}"
            + (f"/{entry['grade']}" if entry["grade"] else "")
            + f"  {entry['url']}",
            file=sys.stderr,
        )
    if args.non_interactive:
        print(json.dumps({"type": "probe_sweep", **(probes or {})}))
        print(json.dumps({"type": "state_sweep", **(state or {})}))
    return probes, state


def class_coverage(outcome: dict[str, Any], slug: str) -> list[dict[str, Any]]:
    """One row per bug class: was it tested, how many checks, how many proven, and why not.

    A class counts as tested when at least one of its checks was sent. A check
    that waits for approval was not sent. The reason of an untested class is
    the plain cause: held for approval, no test accounts, no input of that
    kind found, or no automatic check exists for the class.
    """
    from buggy.pipeline import sweep  # noqa: PLC0415

    def section_of(source: dict[str, Any], name: str) -> dict[str, Any]:
        value = source.get(name)
        return value if isinstance(value, dict) else {}

    totals: dict[str, dict[str, int]] = {}
    blocked: dict[str, int] = {}
    signed_in = section_of(outcome, "signed_in")
    sections = [outcome.get("probes"), outcome.get("state")]
    sections += [signed_in.get("probes"), signed_in.get("state")]
    for section in sections:
        counted = section.get("by_class") if isinstance(section, dict) else None
        for cls, counts in (counted or {}).items():
            into = totals.setdefault(cls, dict.fromkeys(_CLASS_COUNTS, 0))
            for key in _CLASS_COUNTS:
                into[key] += int(counts.get(key) or 0)
            blocked[cls] = blocked.get(cls, 0) + int(counts.get("blocked") or 0)

    access = section_of(outcome, "access")
    inferred = section_of(signed_in, "inferred")
    objects = int(access.get("objects") or 0) + int(inferred.get("objects") or 0)
    if objects:
        into = totals.setdefault("access_control", dict.fromkeys(_CLASS_COUNTS, 0))
        into["checks"] += objects
        into["positive"] += int(access.get("broken_access") or 0)
        into["positive"] += int(inferred.get("broken_access") or 0)
        into["proven"] += int(access.get("verified") or 0) + int(inferred.get("verified") or 0)

    accounts = bool(signed_in.get("ran"))
    rows: list[dict[str, Any]] = []
    for cls in sweep.CLASS_ORDER:
        counts = totals.get(cls) or dict.fromkeys(_CLASS_COUNTS, 0)
        sent = counts["checks"] - counts["held"]
        reason = ""
        if sent <= 0:
            if blocked.get(cls):
                reason = (
                    f"{blocked[cls]} checks were not sent: the endpoint asked for a login no "
                    "test account has, did not exist, or the target was rate limiting"
                )
            elif counts["held"]:
                reason = (
                    f"{counts['held']} checks wait for your approval "
                    f"(buggy-cli approvals list {slug})"
                )
            elif cls == "access_control":
                reason = str(
                    access.get("reason")
                    or signed_in.get("reason")
                    or "no object was found that only one test account owns"
                )
            elif cls in sweep.NO_AUTOMATIC_CHECK:
                reason = sweep.NO_AUTOMATIC_CHECK[cls]
            elif outcome.get("probes") is None:
                reason = "the probe stages did not run"
            elif not accounts:
                reason = "recon found no input of this kind; nothing behind the login was reached"
            else:
                reason = "no input of this kind was found, signed in or not"
        rows.append(
            {
                "class": cls,
                "tested": sent > 0,
                "checks": max(sent, 0),
                "waiting_for_approval": counts["held"],
                "findings": counts["proven"],
                "reason": reason,
            }
        )
    return rows


def print_coverage(rows: list[dict[str, Any]]) -> None:
    """The class table, one line per class, in testing order."""
    print("\n  bug classes, in the order they were tested", file=sys.stderr)
    for row in rows:
        if row["tested"]:
            line = f"{row['checks']} checks, {row['findings']} proven"
            if row["waiting_for_approval"]:
                line += f", {row['waiting_for_approval']} waiting for approval"
        else:
            line = f"not tested: {row['reason']}"
        print(f"    {row['class']:<17}{line}", file=sys.stderr)


def not_tested(
    slug: str,
    args: argparse.Namespace,
    probes: dict[str, Any] | None,
    access: dict[str, Any] | None,
    *,
    agents_ran: bool = False,
    signed_in: dict[str, Any] | None = None,
    accounts: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """What this run did not test, and what would make it tested. Plain facts for the operator.

    A hunt that only printed scanner results looks finished when it is not;
    this list says which kinds of testing did not happen and the one thing
    that enables each.
    """
    missing: list[dict[str, str]] = []
    if probes is None:
        missing.append(
            {
                "area": "injection, redirect, traversal and CORS probes",
                "reason": "the probe sweep did not run (no evidence gateway here, recon did "
                "not finish, or --no-probes)",
                "enable": "run the full stack without --no-probes",
            }
        )
    walked = int((((signed_in or {}).get("inferred")) or {}).get("objects") or 0)
    if (access is None or not access.get("ran")) and not walked:
        missing.append(
            {
                "area": "access control between users (IDOR)",
                "reason": str(
                    (access or {}).get("reason") or "the access-control sweep did not run"
                ),
                "enable": f"declare two test accounts and what each owns in "
                f"~/.buggy/secrets/{slug}/identities.json",
            }
        )
    if probes is not None and not (signed_in or {}).get("ran"):
        steps = list((accounts or {}).get("your_turn") or [])
        missing.append(
            {
                "area": "everything behind the login",
                "reason": steps[0]
                if steps
                else str((signed_in or {}).get("reason") or "no signed-in crawl or probe ran"),
                "enable": " ".join(steps[1:])
                if steps
                else f"declare test accounts in ~/.buggy/secrets/{slug}/identities.json, or "
                "let Buggy create them with --create-accounts",
            }
        )
    agents_off = bool(getattr(args, "no_agent", False)) or (
        not getattr(args, "force_agent", False) and not model_configured()
    )
    if agents_off and not agents_ran:
        missing.append(
            {
                "area": "business logic, authentication flows, request bodies, chained findings",
                "reason": "these need judgement, which is the agents' job, and no agent run "
                "started (--no-agent, or no model is configured)",
                "enable": f"run `buggy agent {slug}` to use Claude Code on this machine (no "
                "model key), or configure a model with `buggy onboard` and run "
                f"`buggy hunt --resume {slug}`",
            }
        )
    missing.append(
        {
            "area": "anything that changes state (orders, payments, account changes)",
            "reason": "state-changing requests and probe runs wait for a person",
            "enable": f"`buggy-cli approvals list {slug}` then `approvals allow`",
        }
    )
    return missing


def run_stages(  # noqa: PLR0912, PLR0915
    args: argparse.Namespace,
    slug: str,
    scope: dict[str, Any],
    control: Path,
    *,
    since: float,
) -> dict[str, Any]:
    """Recon, report and agents. Returns what happened, for the result file."""
    issues = dict.fromkeys(SEVERITIES, 0)
    agent: dict[str, Any] = {"ran": False, "error": None}
    probes: dict[str, Any] | None = None
    access: dict[str, Any] | None = None
    signed_in: dict[str, Any] | None = None
    writes: dict[str, Any] | None = None
    accounts: dict[str, Any] | None = None
    leads: dict[str, Any] = {}
    state, summary = "skipped", None
    recon_done = False
    if args.mode != "enforce":
        print("\n[2/4] recon skipped: the pipeline only runs in enforce mode", file=sys.stderr)
    elif not recon_available():
        state = "not_watched"
        print(
            "\n[2/4] recon not watched: this shell cannot reach the recon server "
            "(BUGGY_MCP_RECON_URL). The pipeline service still runs on its own.",
            file=sys.stderr,
        )
    elif args.no_recon_wait:
        state = "background"
        print("\n[2/4] recon started in the background (--no-recon-wait)", file=sys.stderr)
    else:
        print("\n[2/4] recon: deterministic pipeline, no LLM", file=sys.stderr)
        summary = wait_for_recon(
            slug,
            timeout=float(args.recon_timeout),
            since=since,
            quiet=args.non_interactive,
        )
        if summary.get("error"):
            state = "unavailable"
            print(f"  recon unavailable: {summary['error']}", file=sys.stderr)
        else:
            recon_done = not summary.get("timed_out")
            if summary.get("timed_out"):
                state = RECON_TIMED_OUT
                print("  recon is still running; continuing with what exists", file=sys.stderr)
            else:
                state = str((summary.get("last_run") or {}).get("status") or "unknown")
            try:
                path, digest = write_report(control, slug, scope, summary)
            except OSError as exc:
                print(f"  could not write the report: {exc}", file=sys.stderr)
            else:
                issues = {severity: int(digest["issues"].get(severity, 0)) for severity in issues}
                listed = ", ".join(f"{n} {s}" for s, n in digest["issues"].items() if n) or "none"
                print("\n[3/4] recon report (no LLM)", file=sys.stderr)
                print(f"  live services    {digest['services']}", file=sys.stderr)
                print(f"  known issues     {listed}", file=sys.stderr)
                print(f"  exposed secrets  {digest['secrets']}", file=sys.stderr)
                print(f"  test candidates  {digest['candidates']}", file=sys.stderr)
                print(f"  report           {_host_path(path)}", file=sys.stderr)
                records = digest.pop("records", {})
                if capture_available():
                    queued = queue_leads(slug, records)
                    if queued.get("error") or queued.get("ok") is False:
                        print(
                            f"  leads            not queued ({queued.get('error') or queued})",
                            file=sys.stderr,
                        )
                    else:
                        print(
                            f"  leads queued     {len(queued.get('ids') or [])} "
                            f"({queued.get('created', 0)} new, {queued.get('merged', 0)} merged, "
                            f"{queued.get('unclassified', 0)} scanner hits without a class left out)",
                            file=sys.stderr,
                        )
                    # 1 accounts, 2 use the app as each account and test access
                    # control (BOLA/IDOR) on what they own, 3 every other test,
                    # one bug class at a time.
                    accounts = _accounts_stage(args, slug, scope, records)
                    signed_in = _signed_in_stage(args, slug, records, defer=True)
                    access = _access_stage(args, slug, records, signed_in)
                    probes, writes = _class_stage(args, slug, records, signed_in, leads)
                print(f"  knowledge graph  {project_graph(slug)}", file=sys.stderr)
                if args.non_interactive:
                    print(json.dumps({"type": "recon_report", "path": str(path), **digest}))
            _notify("recon_event", {**summary, "engagement": slug})
    outcome = {
        "recon": recon_outcome(state, summary),
        "issues": issues,
        "agent": agent,
        "probes": probes,
        "access": access,
        "signed_in": signed_in,
        "state": writes,
        "accounts": accounts,
        "leads": leads,
    }
    outcome["not_tested"] = not_tested(
        slug, args, probes, access, signed_in=signed_in, accounts=accounts
    )
    outcome["coverage"] = class_coverage(outcome, slug)
    if probes is not None:
        print_coverage(outcome["coverage"])

    if args.no_agent:
        print("\n[4/4] agents skipped (--no-agent)", file=sys.stderr)
        return outcome
    if not args.force_agent and not model_configured():
        print(
            "\n[4/4] agents skipped: no model is configured. Run the agent stage with Claude "
            f"Code on this machine (no key needed): `buggy agent {slug}`. Or run `buggy onboard` "
            f"to add a model, then `buggy hunt --resume {slug}`. "
            "(--force-agent starts the built-in agents anyway.)",
            file=sys.stderr,
        )
        return outcome

    print(
        "\n[4/4] agents: choosing what to test, running probes, chaining findings", file=sys.stderr
    )
    agent["ran"] = True
    try:
        result = _stream_kickoff(
            langgraph_url=args.langgraph_url,
            assistant=args.assistant or os.getenv("BUGGY_LANGGRAPH_ASSISTANT", "buggy"),
            engagement_name=slug,
            kickoff=orchestrator_kickoff_text(
                slug, scope, recon_done=recon_done, instruction=args.instruction, probes=probes
            ),
            timeout_seconds=args.timeout,
            non_interactive=args.non_interactive,
        )
    except Exception as exc:  # noqa: BLE001 - recon and the report already stand on their own
        agent["error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
        _notify("failure_event", slug, "agents", agent["error"])
        print(
            f"  the agent run did not complete: {agent['error']}\n"
            + (
                "  Recon and the report above are complete. "
                if recon_done
                else "  Recon continues in the pipeline service. "
            )
            + "Check that a model is configured (`buggy onboard`) and that the langgraph "
            f"service is healthy, then re-run with --engagement-name {slug} to continue.",
            file=sys.stderr,
        )
        return outcome

    print(f"\ndone: {slug} ({result.get('event_count', 0)} agent events)", file=sys.stderr)
    print(f"  findings         {verified_findings_line(slug, control)}", file=sys.stderr)
    print(f"  approvals        buggy-cli approvals list {slug}", file=sys.stderr)
    print(f"  audit ledger     buggy-cli audit {slug}", file=sys.stderr)
    return outcome


_RUNNER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,40}$")
_POINTER_NAME = re.compile(r"^\.hunt-[A-Za-z0-9]{6,40}\.json$")
POINTER_ENV = "BUGGY_HUNT_POINTER"


def agent_cost(audit: Path, slug: str) -> dict[str, Any] | None:
    """Totals of the Claude Code sessions the launcher recorded, with a one-line summary."""
    from buggy import agent_records  # noqa: PLC0415

    summary = agent_records.cost_summary(
        agent_records.read_jsonl(agent_records.runs_file(audit, slug))
    )
    return {**summary, "line": agent_records.cost_line(summary)} if summary else None


def finalize_outcome(control: Path, slug: str, args: argparse.Namespace) -> dict[str, Any]:
    """The outcome of a run whose agent stage happened outside this command.

    Recon, the probe sweep, the access-control check, the signed-in crawl, the
    declared accounts, the state-change sweep and the coverage are taken from the
    result this engagement already has; nothing is run again. Keeping the
    signed-in crawl and the accounts is what stops ``not_tested`` claiming nothing
    behind the login was tested. The findings are read fresh by the caller, so
    what the outside agent proved is counted.
    """
    try:
        prior = json.loads((control / slug / RESULT_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        prior = {}
    prior = prior if isinstance(prior, dict) else {}

    def section(name: str) -> dict[str, Any] | None:
        value = prior.get(name)
        return value if isinstance(value, dict) else None

    recon, access = section("recon"), section("access")
    probes: dict[str, Any] = section("probes") or {}
    state: dict[str, Any] = section("state") or {}
    signed_in, accounts = section("signed_in"), section("accounts")
    coverage = prior.get("coverage")
    issues: dict[str, Any] = section("issues") or {}
    runner = args.agent_runner if _RUNNER_NAME.match(args.agent_runner or "") else "external"
    kept_probes = probes if probes.get("ran_sweep") else None
    # build_result re-runs _probes_result on this, which turns any dict into a
    # ran sweep; pass None so a sweep that did not run stays not-run, as kept_probes does.
    kept_state = state if state.get("ran_sweep") else None
    agent: dict[str, Any] = {"ran": True, "error": None, "runner": runner}
    disprover = getattr(args, "disprover", "")
    if disprover in DISPROVER_STATES:
        agent["disprover"] = disprover
    return {
        "recon": recon or recon_outcome("skipped", None),
        "issues": {severity: int(issues.get(severity) or 0) for severity in SEVERITIES},
        "agent": agent,
        "agent_cost": agent_cost(_paths.audit_root(getattr(args, "audit_root", None)), slug),
        "probes": kept_probes,
        "access": access,
        "signed_in": signed_in,
        "accounts": accounts,
        "state": kept_state,
        "coverage": coverage,
        "not_tested": not_tested(
            slug,
            args,
            kept_probes,
            access,
            agents_ran=True,
            signed_in=signed_in,
            accounts=accounts,
        ),
    }


_DISPROVER_SAID = {
    "ran": "judged the agent-made findings (buggy-cli disprover list {slug})",
    "nothing": "no agent-made finding to judge",
    "skipped": "skipped: the claude command is not available, agent findings are not challenged",
    "failed": "did not finish; findings it did not judge are graded as usual",
}


def _print_agent_review(args: argparse.Namespace, slug: str, result: dict[str, Any]) -> None:
    """After an outside agent: what the disprover did, and the trace review in one line."""
    from buggy import agent_records  # noqa: PLC0415
    from buggy.cli import trace_review  # noqa: PLC0415

    state = str(result["agent"].get("disprover") or "")
    if state in _DISPROVER_SAID:
        print(f"  disprover        {_DISPROVER_SAID[state].format(slug=slug)}", file=sys.stderr)
    audit = _paths.audit_root(getattr(args, "audit_root", None))
    reviewed = trace_review.review(agent_records.calls(audit, slug))
    if reviewed["runs"]:
        print(
            f"  trace review     {trace_review.summary_line(reviewed)} "
            f"(buggy-cli trace-review {slug})",
            file=sys.stderr,
        )


def write_pointer(control: Path, slug: str) -> None:
    """Tell the launcher that started this command which engagement it became.

    The launcher names a one-time file in ``BUGGY_HUNT_POINTER``; the engagement
    name is derived here, so this is how it learns it. Any other name is ignored.
    """
    name = os.environ.get(POINTER_ENV, "")
    if not _POINTER_NAME.match(name):
        return
    try:
        (control / name).write_text(json.dumps({"engagement": slug}) + "\n", encoding="utf-8")
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:  # noqa: PLR0911, PLR0912, PLR0915
    argv = list(sys.argv[1:] if argv is None else argv)
    args = _build_parser().parse_args(argv)
    control = _paths.control_root(args.control_root)
    if args.resume is not None:
        problem = apply_resume(args, argv, control)
        if problem:
            print(f"error: {problem}", file=sys.stderr)
            return EXIT_CONFIG
    if args.fail_on_issues and not args.fail_on:
        print("error: --fail-on-issues needs a threshold: add --fail-on SEVERITY", file=sys.stderr)
        return EXIT_CONFIG
    if args.finalize and args.resume is None:
        print("error: --finalize continues an engagement: add --resume NAME", file=sys.stderr)
        return EXIT_CONFIG
    if not any(target.strip() for target in args.targets):
        print(
            "error: name at least one target, or an engagement to continue with --resume NAME",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    try:
        scope = build_scope(args)
    except RuntimeError as exc:  # unreadable or malformed --scope-file
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    errors = pattern_errors([*scope["in_scope"], *scope["out_of_scope"]])
    errors += _validate_scope_entries(scope["in_scope"], scope["out_of_scope"])
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return EXIT_CONFIG

    slug = _slug(scope["hosts"], args.engagement_name)
    stored_path = control / slug / "roe.json"
    resumed = False
    if args.engagement_name and (stored_path.exists() or stored_path.is_symlink()):
        # An engagement of this name has a scope. Leave it alone when this
        # command line asks for the same one; replace it only after a yes.
        stored, problem = _read_document(stored_path)
        changes = (
            [f"  {problem}; it would be replaced"]
            if problem
            else scope_diff(stored, requested_blocks(scope, args.mode))
        )
        if not changes:
            resumed = True
            print(f"resuming {slug}", file=sys.stderr)
        elif not _confirm_change(slug, changes, args.yes):
            print(
                "not started; the stored scope was not changed and nothing was sent",
                file=sys.stderr,
            )
            return EXIT_CONFIG
    elif not _confirm(scope, args.yes):
        print("not started; nothing was written or sent", file=sys.stderr)
        return EXIT_CONFIG

    started_at = time.time()
    workspace = _paths.workspace_root(args.workspace_root)
    if not resumed:
        try:
            _write_plan_bundle(
                root=workspace,
                slug=slug,
                targets=scope["targets"],
                in_scope=scope["in_scope"],
                out_of_scope=scope["out_of_scope"],
                mode=args.mode,
                forbidden_commands=[],
                instruction=args.instruction,
                control_root=control,
                enforcement_extra=scope["enforcement_extra"],
                document_extra={**scope["document_extra"], "hunt": hunt_settings(args, scope)},
                generated_by="buggy-cli hunt",
            )
        except OSError as exc:
            print(
                f"error: cannot write the scope: {exc}\n"
                "The enforced scope lives under the operator-controlled root. Run this on the "
                "host, or with `docker compose --profile operator run --rm operator buggy-cli "
                "hunt ...`.",
                file=sys.stderr,
            )
            return EXIT_CONFIG

    print(
        f"\n[1/4] scope enforced for engagement {slug}"
        + (" (stored scope unchanged, not rewritten)" if resumed else ""),
        file=sys.stderr,
    )
    for line in _describe(scope, args.mode):
        print(line, file=sys.stderr)
    if args.plan_only:
        print(
            "--plan-only: scope already in place, nothing started"
            if resumed
            else "--plan-only: scope written, nothing started",
            file=sys.stderr,
        )
        return EXIT_OK

    # A resumed engagement continues from the pipeline run that exists: the
    # pipeline starts a new one only for a scope it has not run against.
    if args.finalize:
        if not resumed:
            print("error: --finalize needs an engagement that already ran", file=sys.stderr)
            return EXIT_CONFIG
        print(
            "\n[finalize] agent stage done outside this command; nothing is re-run", file=sys.stderr
        )
        outcome = finalize_outcome(control, slug, args)
    else:
        outcome = run_stages(args, slug, scope, control, since=0.0 if resumed else started_at)
    result = build_result(slug, outcome, status_sections(slug, control), now=time.time())
    code = exit_code(result, fail_on=args.fail_on, fail_on_issues=args.fail_on_issues)
    try:
        path = write_result(control, slug, result)
    except OSError as exc:
        print(f"error: cannot write {control / slug / RESULT_FILE}: {exc}", file=sys.stderr)
        return EXIT_INCOMPLETE
    write_pointer(control, slug)
    print(f"\n  result           {_host_path(path)}", file=sys.stderr)
    cost = result.get("agent_cost") or {}
    if cost.get("line"):
        print(f"  agent cost       {cost['line']}", file=sys.stderr)
    if args.finalize:
        _print_agent_review(args, slug, result)
    if capture_available():
        reports = write_findings_reports(
            control,
            slug,
            {"records": outcome["recon"]["records"]},
            complete=bool(result["complete"]),
            agent_cost=str(cost.get("line") or ""),
        )
        if reports["written"]:
            print(
                f"  findings report  {_host_path(control / slug)}/ "
                f"({', '.join(reports['written'])})",
                file=sys.stderr,
            )
        for problem in reports.get("errors", []):
            print(f"  findings report  not written: {problem}", file=sys.stderr)
        if "report.json" in reports["written"] and args.polish_report:
            from buggy.findings.narrative import ROLE  # noqa: PLC0415
            from buggy.llm import LLMFactory  # noqa: PLC0415

            polished = polish_findings_reports(
                control,
                slug,
                lambda: LLMFactory().get_model(ROLE),
                agent_cost=str(cost.get("line") or ""),
            )
            print(
                f"  narrative        {polished.get('error') or 'added to the reports'}",
                file=sys.stderr,
            )
        if "report.json" in reports["written"]:
            proof = write_proof_and_word(
                control, _paths.audit_root(getattr(args, "audit_root", None)), slug, result
            )
            if proof["word"]:
                print(
                    f"  Word report      {_host_path(control / slug / WORD_REPORT)}",
                    file=sys.stderr,
                )
            if proof["valid"]:
                print(
                    f"  evidence         {proof['valid']} valid bugs: {proof['videos']} videos and "
                    f"{proof['logs']} log bundles under "
                    f"~/.buggy/audit/{slug}/evidence/<finding-id>/",
                    file=sys.stderr,
                )
            else:
                print("  evidence         none recorded: no valid bug was proven", file=sys.stderr)
            if proof["held"]:
                print(
                    f"  not reportable   {proof['held']} proven but held by the grader (listed "
                    "with the reason in the report; no evidence recorded)",
                    file=sys.stderr,
                )
            for problem in proof["errors"][:10]:
                print(f"  proof            {problem}", file=sys.stderr)
    if result.get("not_tested"):
        print("\n  not tested in this run", file=sys.stderr)
        for item in result["not_tested"]:
            print(f"    - {item['area']}", file=sys.stderr)
            print(f"        why: {item['reason']}", file=sys.stderr)
            print(f"        to enable: {item['enable']}", file=sys.stderr)
    if not result["complete"]:
        reasons = []
        if not recon_is_complete(result["recon"]["state"]):
            reasons.append(f"recon {result['recon']['state']}")
        if result["agent"]["error"]:
            reasons.append("the agent run failed")
        print(
            f"  incomplete       {', '.join(reasons)}; continue with "
            f"`buggy-cli hunt --resume {slug}` (exit {code})",
            file=sys.stderr,
        )
    elif code == EXIT_FINDINGS:
        count = gate_count(result, args.fail_on, args.fail_on_issues)
        print(
            f"  gate             {count} at or above {args.fail_on} (exit {code})",
            file=sys.stderr,
        )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
