---
description: Run or steer an authorized Buggy security engagement against an in-scope target
argument-hint: "[target URL or instruction, e.g. hunt https://example.com]"
---

You are driving **Buggy**, an authorized web and API security testing system, over its
`buggy_*` MCP tools. Follow the **buggy** skill for the full workflow.

User request: $ARGUMENTS

Rules:
- Only act against targets the user has explicitly confirmed are **in scope**. If scope is
  unclear, ask before starting — never guess a target.
- Pass scope and rules of engagement in the engagement `instruction`.
- Engagements are long and asynchronous: start, then poll the transcript and narrate progress.
  Never block waiting for completion.
- Anything state-changing, and any report submission, needs the operator's approval — relay what
  is held and how to approve it; never approve on their behalf.

Start by checking a Buggy server is reachable (`buggy_list_graphs`). If the tools are missing or
the server is unreachable, tell the user to start Buggy (`buggy start`) and that the plugin's MCP
server (`buggy-mcp`) needs the `buggy` Python package with the `mcp` extra; then stop.

Otherwise: if the request names a target, start an engagement against it; if it names an existing
engagement, resume or report on it. Then watch and steer it per the skill.
