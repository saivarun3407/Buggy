# CLI Reference

## Commands

| Command | Description |
|---------|-------------|
| `buggy` | Start the core services and open the terminal UI |
| `buggy onboard` | Interactive setup wizard (provider, API key, model profile, LangSmith) |
| `buggy onboard --reset` | Reconfigure even if `.env` already exists |
| `buggy stop` | Stop all services |
| `buggy status` | Show service status |
| `buggy logs [service]` | Follow service logs (default: `langgraph`) |
| `buggy kg-health` | Diagnose the Neo4j knowledge graph |
| `buggy update` | Explicitly refresh config files, Docker images, and the launcher binary when a release is available |
| `buggy remove` | Uninstall Buggy completely |
| `buggy --version` | Show installed version |

> **Web dashboard** is *dynamic-spawn* — it does **not** come up with the default stack. Start it from inside the CLI with the `/web` slash command (which runs `docker compose --profile web up -d web`), then open `http://localhost:3000` (configurable via `WEB_PORT` in `.env`). See [Web Dashboard](web-dashboard.md).

### `buggy logs` — Service names

```bash
buggy logs             # langgraph (default)
buggy logs litellm     # LiteLLM proxy
buggy logs postgres    # PostgreSQL
buggy logs neo4j       # Neo4j graph database
buggy logs sandbox     # Kali Linux sandbox
buggy logs web         # Web dashboard
```

### Hunting

| Command | Description |
|---------|-------------|
| `buggy` | Guided start: setup on the first run (an API key, or your Claude Code / Codex subscription), the engagement name (Enter: `test`), then a target URL to hunt, or Enter to chat |
| `buggy hunt <url> [more targets]` | Scope, recon, probes and reports, then the agents |
| `buggy hunt --resume <engagement>` | Continue an engagement with its stored targets and options |
| `buggy agent <engagement> [--driver auto\|claude-code\|codex]` | Run the agent stage with your Claude Code or Codex subscription (no model key) |
| `buggy bounty [--platform hackerone\|bugcrowd]` | List the programs you can access, import the one you pick as an enforced scope, then hunt it |
| `buggy record <engagement> [--port 8899]` | Start the browsing proxy: a browser pointed at it goes through the capture gateway (scope, rate limit, approval holds, recorded); `hunt --resume` then tests what was browsed. See [Browser proxy](browser-proxy.md) |
| `buggy demo` / `buggy demo --down` | Start or remove the local practice target and run recon on it |
| `buggy doctor [--profile lite]` | Check Docker, images, secrets and folders; prints a fix per failure |

`buggy hunt` runs `buggy-cli hunt` in the operator container. Its main options:

| Option | What it does |
|---|---|
| `--plan-only` | Write the scope and stop |
| `--no-agent` | Recon, probes and reports only; no model |
| `--lite` (launcher) | Only the recon containers; implies `--no-agent` |
| `--include-subdomains` | Put every subdomain of each target in scope |
| `--scope PATTERN` / `--exclude PATTERN` / `--scope-file FILE` | Widen or narrow the scope (`*.x` one label, `**.x` any depth) |
| `--instruction TEXT` | Focus and test-account notes for the agents |
| `--rps N` | Requests per second (default 10, max 50) |
| `--port-scan` | Scan the top 100 ports (off by default) |
| `--crawl-exclude REGEX` | A URL pattern the crawler must not follow (logout and delete links are always skipped) |
| `--create-accounts --account-email PATTERN` | Let Buggy register up to two test accounts (an address you control, with `{tag}`) |
| `--probe-budget N` / `--no-probes` | Most read-only probe runs (default 120), or none |
| `--state-probe-budget N` | Most state-changing probe runs planned (default 15); each waits for approval |
| `--polish-report` | A model adds an executive summary, impact and fix examples; IDs, severities, URLs and proofs are not changed |
| `--fail-on SEVERITY` | Exit 10 when a verified finding is at or above it (for CI) |
| `--internal` | The target is on a private network |
| `--lab` | A training target you own: no approval holds |
| `--yes` | You are authorized; do not prompt |

Exit codes: `0` complete, `10` something at or above `--fail-on`, `3`
incomplete (recon timed out, the agent run failed), `2` usage or scope error.

Program options for recon (in the program's `roe.json`, `pipeline` block):
`rate_limit_rps`, `passive_only`, `port_scan`, `crawl_depth`,
`disabled_stages` (for example `["paramguess"]`), `subdomain_guess` (off by
default). See [pipeline](pipeline.md#program-rules).

---

## Interactive Terminal UI

The interactive CLI is built with React 19 + [Ink](https://github.com/vadimdemedes/ink). It streams events from LangGraph in real time.

### Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `Ctrl+O` | Toggle Prompt ↔ Transcript mode |
| `Ctrl+G` | Cycle graph sidebar: Overview → Nodes → Flows |
| `Ctrl+B` | Toggle graph sidebar visibility |
| `Ctrl+C` | Cancel active stream / exit transcript / exit app |
| `Esc` | Exit transcript mode |

### View Modes

**Prompt Mode** (default)
- Compact view suitable for monitoring
- Sub-agent sessions collapsed
- Consecutive tool calls from the same agent are grouped
- Shows current objective and streaming agent output

**Transcript Mode** (`Ctrl+O`)
- Full event history
- Complete tool inputs and outputs
- All sub-agent details expanded
- Useful for debugging and reviewing what the agent actually did

### Graph Sidebar

The right-side panel visualizes the live Neo4j attack graph:

| View | Content |
|------|---------|
| **Overview** | High-level graph summary (node/edge counts, top hosts) |
| **Nodes** | Individual node list with type and properties |
| **Flows** | Attack chain paths discovered so far |

Cycle with `Ctrl+G`, hide/show with `Ctrl+B`. A Web Canvas auto-starts for pan/zoom interaction.

### Slash Commands

Available inside the interactive terminal UI:

| Command | Aliases | Description |
|---------|---------|-------------|
| `/help` | `/?` | Show available commands and shortcuts |
| `/clear` | | Clear conversation history |
| `/file <path>` | `/f` | Load a prompt from a file and send it |
| `/resume [message]` | `/r`, `/continue` | Resume a paused run or continue previous session |
| `/model` | | Show or change the LLM model for this session |
| `/agent` | | Show or switch the active orchestrator for this session |
| `/plugins` | `/plugin` | List or toggle agent plugin bundles |
| `/web [up\|down\|url]` | `/dashboard` | Start, stop, or print the URL of the web dashboard |
| `/quit` | `/exit` | Exit the CLI |

---

## Environment Variables

These can be set in your `.env` file (configure with `buggy onboard`) or as shell environment variables.

### Required (at least one LLM key)

| Variable | Description |
|----------|-------------|
| `ANTHROPIC_API_KEY` | Anthropic Claude API key |
| `OPENAI_API_KEY` | OpenAI API key (fallback) |
| `GEMINI_API_KEY` | Google Gemini API key (fallback) |
| `MINIMAX_API_KEY` | MiniMax API key (fallback) |

### Model Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `BUGGY_MODEL_PROFILE` | `eco` | Tier preset: `eco` (per-agent), `max` (all HIGH), or `test` (all LOW) |
| `BUGGY_AUTH_PRIORITY` | (built-in order; see [Models](models.md)) | Comma-separated AuthMethod priority — first method primary, rest are fallbacks. When unset, the factory's built-in `_DEFAULT_AUTH_PRIORITY` order applies. Methods whose credential isn't configured are skipped at runtime. |
| `BUGGY_AUTH_CLAUDE_CODE` | `false` | Set `true` to route Anthropic models via Claude Code OAuth (`auth/claude-*` in LiteLLM) |
| `BUGGY_AUTH_CHATGPT` | `false` | Set `true` to route OpenAI models via ChatGPT subscription OAuth (`auth/gpt-*`) |
| `BUGGY_AUTH_GEMINI` | `false` | Set `true` to route Google models via Gemini Advanced OAuth (`gemini-sub/*`) |
| `BUGGY_AUTH_COPILOT` | `false` | Set `true` for Microsoft Copilot Pro OAuth (`copilot/*`) |
| `BUGGY_AUTH_GROK` | `false` | Set `true` for xAI SuperGrok OAuth (`grok-sub/*`) |
| `BUGGY_AUTH_PERPLEXITY` | `false` | Set `true` for Perplexity Pro OAuth (`pplx-sub/*`) |
| `OLLAMA_API_BASE` / `OLLAMA_MODEL` | unset | When set, registers `ollama_chat/<OLLAMA_MODEL>` and enables the `ollama_local` AuthMethod |

See [Models](models.md) for the full Tier × AuthMethod matrix and chain examples.

### Infrastructure

| Variable | Default | Description |
|----------|---------|-------------|
| `LITELLM_MASTER_KEY` | `sk-buggy-master` | LiteLLM proxy auth key |
| `LITELLM_SALT_KEY` | `sk-buggy-salt-change-me` | LiteLLM salt (change in production) |
| `POSTGRES_PASSWORD` | `buggy` | PostgreSQL password |
| `NEO4J_PASSWORD` | `buggy-graph` | Neo4j password |

### Ports (optional)

| Variable | Default | Description |
|----------|---------|-------------|
| `LANGGRAPH_PORT` | `2024` | LangGraph API server port |
| `LITELLM_PORT` | `4000` | LiteLLM proxy port |
| `POSTGRES_PORT` | `5432` | PostgreSQL port |
| `WEB_PORT` | `3000` | Web dashboard port |
| `TERMINAL_PORT` | `3003` | Terminal WebSocket bridge for the embedded CLI |

Neo4j ports (`7474` browser, `7687` bolt) are fixed in `docker-compose.yml`.

### C2 Framework

| Variable | Default | Description |
|----------|---------|-------------|
| `COMPOSE_PROFILES` | _(empty)_ | Explicit profile override. Leave empty for normal use; the launcher passes the profiles it needs (`cli`, `operator`). |

### Observability (optional)

| Variable | Description |
|----------|-------------|
| `LANGSMITH_TRACING` | Set to `true` to enable LangSmith tracing |
| `LANGSMITH_API_KEY` | LangSmith API key |
| `LANGSMITH_PROJECT` | LangSmith project name (default: `buggy`) |

### Debug

| Variable | Description |
|----------|-------------|
| `BUGGY_DEBUG` | Set to `true` for verbose debug output |
