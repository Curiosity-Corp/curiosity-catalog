"""CLAUDE.md is repo-only agent guidance and stays out of the built collection (catalog#226).

collection-verify fails when a top-level file ships that ci/collection-contents.yml
does not allow. CLAUDE.md must be left out by galaxy.yml build_ignore, not allowed
in the policy, so the artifact never carries repo instructions.
"""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_claude_md_is_in_build_ignore() -> None:
    assert (ROOT / "CLAUDE.md").is_file(), "CLAUDE.md is expected at the repository root"
    galaxy = yaml.safe_load((ROOT / "galaxy.yml").read_text(encoding="utf-8"))
    assert "CLAUDE.md" in galaxy["build_ignore"], "galaxy.yml build_ignore lacks CLAUDE.md"


def test_claude_md_is_not_allowed_in_the_contents_policy() -> None:
    policy = yaml.safe_load((ROOT / "ci" / "collection-contents.yml").read_text(encoding="utf-8"))
    assert "CLAUDE.md" not in policy["allowed"], "CLAUDE.md must not be allowed to ship"
