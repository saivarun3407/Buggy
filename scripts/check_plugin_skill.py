#!/usr/bin/env python3
"""Fail if the bundled plugin skill drifts from the canonical agent-skill.

The Buggy Claude Code / Codex plugin ships real skill files (a marketplace
install does not follow a symlink out of the plugin folder), so the copy under
``plugins/buggy/skills/buggy`` must byte-match the canonical
``integrations/agent-skills/buggy``. Run in CI (`make ci-lint`).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CANON = ROOT / "integrations" / "agent-skills" / "buggy"
PLUGIN = ROOT / "plugins" / "buggy" / "skills" / "buggy"
FILES = ("SKILL.md", "reference.md", "examples.md")


def main() -> int:
    drift: list[str] = []
    for name in FILES:
        a, b = CANON / name, PLUGIN / name
        if not b.exists():
            drift.append(f"missing in plugin: {b.relative_to(ROOT)}")
        elif a.read_bytes() != b.read_bytes():
            drift.append(f"differs from canonical: {b.relative_to(ROOT)} != {a.relative_to(ROOT)}")
    if drift:
        print("Plugin skill is out of sync with integrations/agent-skills/buggy:", file=sys.stderr)
        for line in drift:
            print(f"  - {line}", file=sys.stderr)
        print(
            "\nSync it:  cp integrations/agent-skills/buggy/*.md plugins/buggy/skills/buggy/",
            file=sys.stderr,
        )
        return 1
    print("plugin skill matches integrations/agent-skills/buggy")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
