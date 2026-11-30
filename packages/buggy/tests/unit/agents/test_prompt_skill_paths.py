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


# soundwave's threat-profile playbooks still point at the deleted ad / cloud /
# post-exploit / phisher / osint / contracts skills; soundwave itself is DECIDE-K4
# in docs/deletion-inventory.md, so its links are settled with that decision.
_SKILLS = sorted(
    path
    for path in (_PACKAGE / "skills" / "standard").rglob("*.md")
    if "soundwave" not in path.relative_to(_PACKAGE / "skills" / "standard").parts
)
_SKILL_LINK = re.compile(r"(?<![\w/])/?skills/([A-Za-z0-9_./-]+?\.md)")


@pytest.mark.parametrize("skill", _SKILLS, ids=lambda path: path.relative_to(_PACKAGE).as_posix())
def test_skill_only_links_skill_files_that_are_shipped(skill: Path) -> None:
    named = set(_SKILL_LINK.findall(skill.read_text(encoding="utf-8")))
    missing = sorted(path for path in named if not (_PACKAGE / "skills" / path).is_file())
    assert not missing, f"{skill.name} links skill files that are not shipped: {missing}"
