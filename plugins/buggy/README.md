# Buggy plugin (Claude Code / Codex)

Drive [Buggy](https://github.com/saivarun3407/buggy) — authorized web and API security
testing — from inside Claude Code or Codex. The plugin bundles:

- the **buggy** skill — the model reads it and picks up Buggy when you ask to hunt, recon,
  or pentest an in-scope target;
- the **/buggy** slash command — explicit `/buggy hunt https://example.com`;
- an **MCP server** (`buggy`) exposing the `buggy_*` tools, which talk to a running Buggy server.

## Install

**Claude Code**
```
/plugin marketplace add saivarun3407/buggy
/plugin install buggy@buggy
```

**Codex**
```
codex plugin marketplace add saivarun3407/buggy
codex plugin add buggy@buggy
```

## Prerequisites

The MCP tools drive a **running Buggy server** (`buggy start`), and the `buggy-mcp` command must
be on your PATH:

```
pipx install "buggy[mcp]"      # or: pip install "buggy[mcp]"
```

Point it at a non-default server with `BUGGY_API_URL` (defaults to `http://localhost:2024`).

Without the server, the skill and command still load, but the `buggy_*` tools report the server
as unreachable. To run Buggy with no server from the terminal, use the `buggy` launcher instead
(`buggy hunt <target>`).

## Use

Ask in plain language — "hunt https://example.com with buggy", "what did buggy find?",
"resume the engagement" — or run `/buggy <target or instruction>`. Only test targets you are
authorized to test; Buggy enforces scope and holds state-changing actions for your approval.
