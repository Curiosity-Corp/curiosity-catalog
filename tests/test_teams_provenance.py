"""teams.py is recorded as derived from wee_most.py and stays GPL-3.0-only (catalog#167).

The authorship question was settled from the file itself: teams.py carries
wee_most.py's own request queue, response buffering and config discovery
(same function names, same bodies), so code was adapted from wee_most.py, not
only its patterns. Adapted GPLv3 code cannot be relicensed to Apache-2.0, so
the file keeps GPL-3.0-only for good, credits the upstream author and says it
was modified (GPLv3 section 5). These tests keep the file header, REUSE.toml,
THIRD_PARTY.md and NOTICE in agreement with that record.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "roles/developer_workstation/files"
TEAMS = FILES / "teams.py"
WEE_MOST = FILES / "wee_most.py"
TEAMS_PATH = "roles/developer_workstation/files/teams.py"
UPSTREAM_AUTHOR = "Damien Tardy-Panis"
# Definitions that are wee_most.py's own design, not WeeChat API boilerplate.
# Finding them in teams.py is the evidence that code was adapted.
WEE_MOST_DEFINITIONS = (
    "def enqueue_request(self, method, *params):",
    "def buffered_response_cb(self, data, command, rc, out, err):",
    "def build_buffer_cb_data(url, cb, cb_data):",
    "def handle_queued_request_cb(data, remaining_calls):",
)


def _teams_annotation() -> dict[str, object]:
    config = tomllib.loads((ROOT / "REUSE.toml").read_text(encoding="utf-8"))
    matches = [a for a in config["annotations"] if a.get("path") == TEAMS_PATH]
    assert len(matches) == 1, f"REUSE.toml must list {TEAMS_PATH} exactly once, found {len(matches)}"
    return matches[0]


def _as_list(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    assert isinstance(value, list), f"expected a string or a list, got {type(value).__name__}"
    return [str(item) for item in value]


def _header() -> str:
    lines = TEAMS.read_text(encoding="utf-8").splitlines()
    end = next(i for i, line in enumerate(lines) if line and not line.startswith("#"))
    return "\n".join(lines[:end])


def test_evidence_of_adaptation_is_still_in_both_files() -> None:
    teams, wee = TEAMS.read_text(encoding="utf-8"), WEE_MOST.read_text(encoding="utf-8")
    shared = [d for d in WEE_MOST_DEFINITIONS if d in teams and d in wee]
    assert shared, (
        "teams.py no longer carries wee_most.py's definitions; re-measure the overlap "
        "before changing its recorded derivation (catalog#167)"
    )


def test_header_marks_gpl3_only_with_both_copyrights_and_the_change() -> None:
    header = _header()
    assert "# SPDX-License-Identifier: GPL-3.0-only" in header
    copyrights = re.findall(r"^# SPDX-FileCopyrightText: (.+)$", header, re.MULTILINE)
    assert any(UPSTREAM_AUTHOR in c for c in copyrights), f"header must credit {UPSTREAM_AUTHOR}: {copyrights}"
    assert any("Curiosity Research Corporation" in c for c in copyrights), copyrights
    assert "adapted from wee_most.py" in header, "header must say the code was adapted (GPLv3 section 5)"
    assert 'SCRIPT_LICENSE = "GPL3"' in TEAMS.read_text(encoding="utf-8")


def test_reuse_entry_is_resolved_derived_gpl3_only() -> None:
    entry = _teams_annotation()
    assert entry["SPDX-License-Identifier"] == "GPL-3.0-only"
    assert entry["Curiosity-Kind"] == "derived"
    assert entry["Curiosity-Provenance"] == "resolved"
    assert "Curiosity-Follow-Up" not in entry, "the follow-up closes with the entry"
    copyrights = _as_list(entry["SPDX-FileCopyrightText"])
    assert any(UPSTREAM_AUTHOR in c for c in copyrights), copyrights
    assert "wee-most" in str(entry["Curiosity-Source"])


def test_third_party_row_is_resolved() -> None:
    text = (ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8")
    row = next(line for line in text.splitlines() if line.startswith(f"| `{TEAMS_PATH}`"))
    cells = [cell.strip() for cell in row.strip("|").split("|")]
    assert cells[2] == "GPL-3.0-only", row
    assert cells[4] == "resolved", row
    assert "#167" not in row, row


def test_notice_credits_upstream_author_for_teams() -> None:
    text = (ROOT / "NOTICE").read_text(encoding="utf-8")
    block = text.split(f"teams.py ({TEAMS_PATH})", 1)[1].split("\n\n", 1)[0]
    assert UPSTREAM_AUTHOR in block, block
    assert "GPL-3.0-only" in block or "version 3" in block, block
