# Quick Start — run a hunt in one command

The fastest path from zero to a running hunt. If you want the full tour
(providers, OAuth, dashboard), see [Getting Started](getting-started.md).

## 1. Install

**From source (until the first release):** you need Docker Desktop, running.

```bash
git clone https://github.com/saivarun3407/Buggy.git && cd Buggy && ./setup.sh
```

Then type `buggy`. Run `./setup.sh` again after `git pull`.

**From a release:** the installer downloads this repository's latest release and pulls its images
from `ghcr.io/saivarun3407/`. Set `BUGGY_REPO=<owner>/<name>` to install from
another fork; see [Releasing](releasing.md) for what a release contains.

**macOS / Linux / WSL2**
```bash
curl -fsSL https://raw.githubusercontent.com/saivarun3407/Buggy/main/scripts/install.sh | bash
```
**Windows (PowerShell)**
```powershell
irm https://raw.githubusercontent.com/saivarun3407/Buggy/main/scripts/install.ps1 | iex
```

## 1b. Try it without a model key

Two commands that need no configuration and no LLM:

```bash
buggy doctor --profile lite     # checks Docker, images, secrets, folders; prints a fix per failure
buggy demo                      # starts a bundled practice target and runs recon against it
```

`buggy demo` brings up OWASP Juice Shop on an internal network, runs the
deterministic recon pipeline and writes
`~/.buggy/control/demo/recon-report.md`. `buggy demo --down` removes it.

For your own target, recon and report only:

```bash
buggy hunt https://example.com --lite
```

`--lite` starts two containers (the scanners and their read-only query
server) instead of the full stack, needs no model key and implies
`--no-agent`. Measured on the lab target here: stack up in about 10 seconds,
report in about 5 minutes.

## 2. Configure once

```bash
buggy onboard
```
The first question is whether you have an API key for Buggy to use.

- **Yes:** pick a provider and paste the key. Buggy's own agents use it.
- **No:** Buggy uses the subscription already on your machine. It checks for
  Claude Code (`claude`) and Codex (`codex`) and whether each is signed in,
  and asks which one to use when both are there. That CLI then runs the agent
  stage of every hunt with your own sign-in; no key is stored in Buggy.

That's the only setup. Config is saved to `~/.buggy/.env`. `buggy doctor`
shows which one a hunt will use.

Running `buggy` on its own does this setup the first time, then asks two
things:

1. **Engagement name.** Press Enter for `test`.
2. **Target URL.** A target you are authorized to test (you confirm that), or
   Enter to chat about an engagement that already has a scope.

With a subscription, the console opens: a chat with Claude Code or Codex,
connected to Buggy's tools for the engagement, and a status line for the
background shells. With a URL, recon runs in one of them (`buggy hunt <url>
--no-agent`, logged to `~/.buggy/logs/`). Click the status line or press
`ctrl+o` to watch the log, `esc` to go back, `ctrl+c` to leave (recon keeps
running; `buggy hunt --resume <engagement>` continues it). With an API key, a
URL runs the hunt in the terminal and Enter opens Buggy's own terminal app.

> You need Docker + Docker Compose v2 installed and running. Everything else
> runs in containers.

## 3. Hunt

Point it at a target you're authorized to test — one command brings the
whole stack up (first run is ~75s cold) and runs the engagement:

```bash
buggy hunt example.com
```

More targets and wider scope, still one command:

```bash
# Several assets at once
buggy hunt api.example.com app.example.com

# Include subdomains explicitly (scope is never widened for you)
buggy hunt example.com --include-subdomains

# A URL, a custom in-scope pattern, an exclusion, and a focus note
buggy hunt https://example.com \
    --scope "*.example.com" \
    --exclude "admin.example.com" \
    --instruction "focus on auth and access control"

# Write the scope/plan bundle and stop — review before anything runs
buggy hunt example.com --plan-only
```

Scope defaults to **exactly the targets you name** — subdomains and extra
hosts are only added when you ask with `--include-subdomains` / `--scope`.
You are asked once to confirm you are authorized (`--yes` skips the prompt).

### What happens after you press enter

| Stage | What | LLM |
|---|---|---|
| 1. Scope | An enforced scope is written for exactly those hosts: enforce mode, 10 requests/second, approval before any state-changing request, and no network path from the agent's shell to the target | no |
| 2. Recon | The pipeline maps hosts, live services, pages and forms, JavaScript (endpoints, lazy chunks, client routes), web and API recon, hidden parameters and known issues with pinned tools. In-scope hosts found in links get one more round. Progress is shown per stage ([what each stage checks](pipeline.md)) | no |
| 3. Report | `~/.buggy/control/<engagement>/recon-report.md`: known issues by severity with fixes, live services, APIs, and what to test next | no |
| 3b. Probe sweep | Read-only probes run class by class on the inputs recon found (query, path, header and cookie parameters, services, GraphQL endpoints): access control first, then injection, XSS, file inclusion, framing, CSRF, SSRF, open redirect and the rest. What they find is re-proven and graded, and lands in `report.md`. 120 runs by default (`--probe-budget N`, `--no-probes`); state-changing probes are planned separately, 15 by default, each waiting for your approval (`--state-probe-budget N`). Full stack only | no |
| 3c. Signed-in tests | With test accounts (declared, or created with `--create-accounts --account-email you+{tag}@your-domain.example`): a signed-in walk of the app as each account, probes as each account, an access-control comparison between accounts, and state-changing checks queued for your approval ([details](findings.md)). Skipped, and listed as not tested, without accounts | no |
| 4. Agents | The agents read the recon data, choose what to test, run the deterministic probes and chain what they find. With no model configured, Claude Code on your machine runs this stage if it is installed ([how](claude-code-agent.md)); otherwise it is skipped. `--no-agent` skips it | yes |

Stages 1–3b need no model at all:

```bash
buggy hunt https://example.com --no-agent
```

State-changing requests wait for you. A probe that can change state is
approved as one run (see [findings.md](findings.md)):

```bash
docker compose --profile operator run --rm operator buggy-cli approvals list <engagement>
```

```bash
docker compose --profile operator run --rm operator buggy-cli approvals allow <engagement> <request-id>
```

To allow a whole class of actions as one test account instead of each run,
for example every `numeric_boundary` run as `alice`:

```bash
docker compose --profile operator run --rm operator buggy-cli approvals allow-class <engagement> numeric_boundary --identity alice
```

Useful switches: `--rps N` (max 50), `--port-scan`, `--crawl-exclude REGEX`,
`--internal` (target on a private network), `--allow-sandbox-network` (lets the
agent's shell reach the target; requests sent that way are not held for
approval), `--lab` (a training target you own: no approval holds). A scope
pattern `*.example.com` covers one label; `**.example.com` covers any depth.

## 3b. Bug bounty (HackerOne / Bugcrowd)

For platform programs, let the Scout pull the scope straight from the
program so you never hand-type it:

```bash
# Export your platform credentials first
export HACKERONE_API_USERNAME=... HACKERONE_API_TOKEN=...
export BUGCROWD_API_TOKEN=...

buggy bounty                     # both platforms
buggy bounty --platform hackerone
```

It authenticates, lists the programs you can access, lets you pick one,
ingests that program's scope + exclusions + reporting policy into the
enforced RoE, and then hunts — no manual scope entry.

## 4. Review results

Findings and evidence land under:

```
~/.buggy/workspace/<engagement>/
  findings/FIND-*.md        # one file per verified finding
  (scope decisions: ~/.buggy/audit/<engagement>/roe-decisions.jsonl)
```

Open the full terminal UI to watch or resume a run, and the attack-graph
sidebar:

```bash
buggy            # interactive UI + engagement picker
```

Verify the audit ledger anytime:

```bash
buggy-cli audit verify --engagement <engagement>
```

## 4b. Watch, resume, gate

```bash
buggy-cli status <engagement>            # scope, recon stage, approvals waiting, findings
buggy hunt --resume <engagement>         # continue with the stored targets and options
buggy hunt example.com --fail-on high    # exit 10 when a verified finding is high or above
```

`hunt` exits 0 (complete, nothing at or above `--fail-on`), 10 (complete, at
or above it), 3 (incomplete: recon or the agent stage did not finish) or 2
(usage). Re-running with the same `--engagement-name` and an unchanged scope
resumes; a changed scope is shown as a diff and needs `--yes`. Every run
writes `~/.buggy/control/<engagement>/hunt-result.json`, and with the full
stack `report.md`, `report.html`, `report.json` and `findings.sarif`. How a
lead becomes a proven finding: [findings.md](findings.md). The dashboard's
**Run status** page shows the same and has Allow / Deny for approvals.

## 5. Stop

```bash
buggy stop       # stop services, keep data
```

---

### Headless / CI

`hunt` and `bounty` are also available without the launcher, against an
already-running stack, via the Python CLI:

```bash
buggy-cli hunt example.com --non-interactive
buggy-cli bounty --print-kickoff        # inspect the Scout kickoff
```

> **Authorization**: only run Buggy against systems you own or have
> explicit written permission to test. See the disclaimer in the README.
