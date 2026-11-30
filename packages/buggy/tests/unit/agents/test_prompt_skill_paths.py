"""Every skill file a built-in prompt names must be shipped.

A prompt that points at ``/skills/...`` for a skill that was deleted sends the
agent to a ``load_skill`` call that cannot resolve, so deleting a skill
directory without fixing the prompts fails here instead of in a live engagement.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import buggy

_PACKAGE = Path(buggy.__file__).parent
_PROMPTS = sorted((_PACKAGE / "agents" / "prompts").rglob("*.md"))
_SKILL_FILE = re.compile(r"/skills/([A-Za-z0-9_./-]+\.md)")


@pytest.mark.parametrize("prompt", _PROMPTS, ids=lambda path: path.relative_to(_PACKAGE).as_posix())
def test_prompt_only_names_skill_files_that_are_shipped(prompt: Path) -> None:
    named = set(_SKILL_FILE.findall(prompt.read_text(encoding="utf-8")))
    missing = sorted(path for path in named if not (_PACKAGE / "skills" / path).is_file())
    assert not missing, f"{prompt.name} names skill files that are not shipped: {missing}"
