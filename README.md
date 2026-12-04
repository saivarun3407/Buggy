# Buggy — authorized web app and API testing

Give Buggy the URL of a web app or API you are authorized to test. It enforces
a scope for that target, maps it with a deterministic recon pipeline, signs in
as your test accounts, runs probes class by class through an evidence gateway,
re-proves and grades what it finds, records the proof, and writes reports.

## Install

**Prerequisites**: [Docker](https://docs.docker.com/get-docker/) Desktop, running. Nothing else — `./setup.sh` builds the `buggy` command (with Go, or in a Go container) and every image from the checkout.

```bash
git clone https://github.com/saivarun3407/buggy.git
cd buggy
./setup.sh
buggy
```

`./setup.sh` puts `buggy` on your PATH; the first build is slow (it builds all images). After a `git pull`, run `./setup.sh` again (`BUGGY_SKIP_IMAGES=1 ./setup.sh` rebuilds only the command).

`buggy` then asks: an API key, or your **Claude Code / Codex subscription** (no key stored); an engagement name (Enter for `test`); and a target URL you're authorized to test — or Enter to chat about an earlier engagement. With a subscription it opens the console:

```
   \  _  /    BUGGY
 .-'(_)'-.    engagement  shop
/ .--+--. \   target      https://shop.example
| |  |  | |   agent       Claude Code (your subscription)
\ '--+--' /
 '-.___.-'    › what did recon find so far?
              Recon found 3 live hosts and 41 endpoints; the most promising lead is ...

⠋ recon running 2m14s · crawling https://shop.example/   ctrl+o logs
╭──────────────────────────────────────────────────────────────╮
│ › Ask about the target, the recon or a lead…                 │
╰──────────────────────────────────────────────────────────────╯
```

- Recon (scope, crawl, JavaScript, parameters, probe sweep, reports) runs in a
  background shell while you chat. Click the status line or press `ctrl+o` to
  watch its log; `esc` goes back. Leaving the console keeps it running.
- The chat is Claude Code or Codex with Buggy's tools only: no shell, the
  scope enforced, anything state-changing held for your approval
  (`buggy-cli approvals list <engagement>`).

Only test systems you are authorized to test. Scope is enforced from the program's own scope data, and state-changing requests wait for your approval.

Once a release is cut, a one-line installer will also work:

```bash
# macOS / Linux / WSL2 (after the first release tag)
curl -fsSL https://raw.githubusercontent.com/saivarun3407/Buggy/main/scripts/install.sh | bash
# Windows (PowerShell)
irm https://raw.githubusercontent.com/saivarun3407/Buggy/main/scripts/install.ps1 | iex
```

→ **[Quick start](docs/quickstart.md)** · **[Full setup walkthrough](docs/setup-guide.md)**

### Use it from Claude Code or Codex

Install the plugin so your coding agent picks Buggy up — the **buggy** skill, a `/buggy` command, and the `buggy_*` MCP tools:

```bash
# Claude Code
/plugin marketplace add saivarun3407/buggy
/plugin install buggy@buggy

# Codex
codex plugin marketplace add saivarun3407/buggy
codex plugin add buggy@buggy
```

The MCP tools drive a running Buggy server (`buggy start`) and need `buggy-mcp` on your PATH (`pipx install "buggy[mcp]"`). See **[plugins/buggy](plugins/buggy/README.md)**.

## Status of this repository

This repository (`saivarun3407/Buggy`) is a fork that is being turned into an
**authorized bug-bounty testing system for web apps and APIs**. Tools run as
plain code and write structured results; a model is only used to choose what
to test, chain findings and judge results. Last checked 2026-12-02.

| Part | State |
|---|---|
| Scope enforcement, recon pipeline, recon report | Works, no model needed. Recon covers hosts, live services, web and API recon, pages and forms, JavaScript (lazy chunks and client routes included), hidden parameters and known issues. Run on local practice targets. |
| Automatic probe sweep, re-proof, grading, reports (Markdown, HTML, JSON, SARIF) | Works, no model needed. Probes run class by class, access control first. Each verified finding gets a runnable `poc.py`. See [findings](docs/findings.md). |
| Approval before anything state-changing | Works: one approval per request or probe run, or a standing rule for one class of actions as one test account (`approvals allow-class`). Approving is always a person's step. |
| Agents (choosing tests, chaining) | Run with an API key, or **with no key through the Claude Code or Codex subscription on your machine**: `buggy onboard` asks which (see [Claude Code agent](docs/claude-code-agent.md)). Measured so far: one bounded Claude Code run on the practice apps; the Codex path is tested only without a live session. |
| Releases and the one-line installer | The workflows publish from this repository, but **no release has been cut yet**. Until the first tag, run from source (below). See [releasing](docs/releasing.md). |
| CI | Lint, type check, the test suite, dependency audit and compose validation pass on `main`. |

## How a hunt runs

1. **Scope.** `buggy hunt <url>` enforces a scope of exactly that host (or the
   scope of a bounty program you import). Every request the stack sends is
   checked against it. See [scope enforcement](docs/security/scope-enforcement.md).
2. **Recon.** The deterministic [recon pipeline](docs/pipeline.md) maps the
   target with pinned scanners; no model is involved. In order: subdomains
   (passive sources; guessing only if the program allows it), DNS, live
   services, crawl and archives (forms become inputs), JavaScript (endpoints,
   lazy chunks, client routes, source maps), web recon (robots, sitemaps,
   security headers, sign-in pages), API descriptions and API recon, hidden
   parameters (query names, headers and cookies the site reacts to), then
   known-issue scanning. In-scope hosts found in links get one more round.
3. **Accounts.** With `--create-accounts` (or accounts you declare), Buggy
   signs up to two test accounts and uses the app as each of them, so access
   control can be compared between accounts.
4. **Probes.** Probes run class by class through the
   [evidence gateway](docs/evidence-and-probes.md): access control (BOLA /
   IDOR) first, then injection (SQL, command, template), XSS (reflected,
   stored, blind, DOM), file inclusion, framing, CSRF, SSRF, open redirect
   and the rest. Every request gets a scope check, an approval hold if it can
   change state, a rate limit, and a signed
   [audit ledger](docs/security/audit-ledger.md) entry.
5. **Findings.** Each candidate is re-proved, then a separate disprover pass
   tries to knock it down, then it is graded and stored with its proof and a
   remediation. Reports are written as Markdown, HTML, JSON and SARIF, plus a
   `poc.py` per verified finding. Nothing is submitted to a program without
   you. See [findings](docs/findings.md).
6. **Reasoning.** Choosing what to test next and chaining findings is done
   either by Buggy's built-in agents (the LangGraph runtime, with a model key)
   or by Claude Code through the agent bridge
   (`python -m buggy.agent_bridge`, see [Claude Code agent](docs/claude-code-agent.md)).

## Commands

The launcher (`clients/launcher`, Go):

| Command | What it does |
|---|---|
| `buggy` | Guided start: setup on the first run (an API key, or your Claude Code / Codex subscription), the engagement name (Enter: `test`), then a target URL to hunt, or Enter to chat |
| `buggy hunt <url>` | Scope, recon, probes and reports in one command, then the agents |
| `buggy agent <engagement>` | Run the agent stage with Claude Code or Codex (no model key) |
| `buggy bounty` | List the HackerOne / Bugcrowd programs you can access, import the one you pick as an enforced scope, then hunt it |
| `buggy record <engagement>` | Browse the target yourself, with Claude in Chrome or Playwright, through Buggy's proxy: scope, approvals and recording still apply, and the next `hunt --resume` tests what you browsed |
| `buggy demo` | The lite stack against the local practice apps |
| `buggy doctor` | Check the host and the stack |
| `buggy start` / `stop` / `update` / `onboard` | Manage the full stack (`start` opens Buggy's own terminal app; it needs an API key) |

The headless CLI (`buggy-cli`, also inside the operator image): `hunt`,
`doctor`, `status`, `approvals`, `audit`, `scope`, `program`, `retest`,
`ci-gate`, `tools`, and more — see [CLI reference](docs/cli-reference.md) and
[Buggy in CI](docs/ci.md).

## What the stack runs

| Service | Role |
|---|---|
| `pipeline`, `pipeline-mcp` | Deterministic recon and its read-only MCP server |
| `capture-mcp`, `scope-mcp` | Evidence gateway and scope server |
| `browser-mcp` | Scope-enforced browser for sign-in and client-side checks |
| `egress-guard` | The sandbox's only way out, filtered by scope |
| `operator` (profile) | One-off operator commands (`buggy-cli ...`) |
| `litellm`, `langgraph`, `postgres`, `neo4j`, `skillogy`, `sandbox` | Built-in agent runtime |
| `web`, `cli` (profiles) | Dashboard and terminal client for the built-in agents |

The lite stack (`docker-compose.lite.yml`) runs only the recon pipeline and
the operator image; `docker-compose.lab.yml` adds local practice targets and
`docker-compose.demo.yml` makes those a runnable demo. See
[architecture](docs/architecture.md) and [readiness](docs/readiness.md).

## Agents

The orchestrator (`buggy`) plans and delegates to the agents that test web apps
and APIs: `recon`, `exploit`, `analyst`, and the specialist slate `scout`,
`asvs`, `mitre_attack`, `api_security`, `authn_session`, `business_logic`,
`clientside_security`, `graphql_security`, `llm_security`, `secrets_cicd` and
`ssrf_cloud`. `soundwave` writes the engagement plan for a new engagement.
See [agents](docs/agents.md) and [models](docs/models.md).

## Documentation

| Topic | Doc |
|-------|-----|
| Run a hunt in one command | [Quick Start](docs/quickstart.md) |
| Findings: proof, grading, reports | [Findings](docs/findings.md) |
| Evidence gateway, probes, MCP servers | [Evidence and probes](docs/evidence-and-probes.md) |
| Recon pipeline | [Pipeline](docs/pipeline.md) |
| Running against a bounty program | [Bounty programs](docs/bounty-programs.md) |
| Claude Code as the agent | [Claude Code agent](docs/claude-code-agent.md) |
| Plugin for Claude Code / Codex | [plugins/buggy](plugins/buggy/README.md) |
| Browsing through Buggy (`buggy record`) | [Browser proxy](docs/browser-proxy.md) |
| CI gate and SARIF | [Buggy in CI](docs/ci.md) |
| Security controls | [Security](docs/security/security-controls.md) |
| All CLI commands | [CLI Reference](docs/cli-reference.md) |
| Releasing | [Releasing](docs/releasing.md) |
| What was removed in the scope cut | [Deletion inventory](docs/deletion-inventory.md) |

## Contributing

```bash
git clone https://github.com/saivarun3407/buggy.git
cd Buggy
make dev      # backend hot-reload (compose watch)
```

→ **[Contributing guide](docs/contributing.md)**

## Disclaimer

Do not use this project on any system or network without explicit written authorization from the system owner. Unauthorized access to computer systems is illegal. You are solely responsible for your actions. The authors and contributors assume no liability for misuse.

## License

[Apache-2.0](LICENSE)
