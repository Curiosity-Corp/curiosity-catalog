"""Authorship of the Openbox rc.xml and openbox-zone is recorded, not assumed (catalog#168).

rc.xml is recorded as derived from Openbox's stock file and stays
GPL-2.0-or-later. openbox-zone carries a header that states what is and is not
known about its origin, and its inventory entry stays open until the original
author's consent is on record. REUSE.toml, THIRD_PARTY.md, NOTICE and the
upstream inventory must say the same thing.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = "roles/developer_workstation/files/minimal-desktop/"
RC = DESKTOP + "rc.xml"
ZONE = DESKTOP + "openbox-zone"


def _entry(path: str) -> dict:
    data = tomllib.loads((ROOT / "REUSE.toml").read_text(encoding="utf-8"))
    found = [a for a in data["annotations"] if a["path"] == path]
    assert len(found) == 1, f"{path}: expected one REUSE.toml entry, found {len(found)}"
    return found[0]


def _third_party_row(path: str) -> str:
    rows = [r for r in (ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8").splitlines() if f"`{path}`" in r]
    assert len(rows) == 1, path
    return rows[0]


def test_rc_xml_is_recorded_as_derived_and_resolved() -> None:
    entry = _entry(RC)
    assert entry["Curiosity-Kind"] == "derived"
    assert entry["Curiosity-Provenance"] == "resolved"
    assert entry["SPDX-License-Identifier"] == "GPL-2.0-or-later"
    assert "Curiosity-Follow-Up" not in entry
    assert "if derived" not in " ".join(entry["SPDX-FileCopyrightText"]), "the copyright line must not hedge"
    assert "Openbox 3.6.1" in entry["Curiosity-Source"]
    assert "105 of its 246" in entry["Curiosity-Source"]


def test_rc_xml_is_resolved_in_every_inventory() -> None:
    row = _third_party_row(RC)
    assert row.rstrip().endswith("| resolved |"), row
    assert "(assumed)" not in row
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    block = notice.split("rc.xml (", 1)[1].split("\n\n", 1)[0]
    assert "until its authorship is recorded" not in block
    assert "Openbox 3.6.1" in block and "GPL-2.0-or-later" in block
    stewardship = (ROOT / "docs/community/upstream-stewardship.md").read_text(encoding="utf-8")
    line = next(l for l in stewardship.splitlines() if "`rc.xml`" in l)
    assert "`rc.xml` GPL-2.0-or-later" in line and "resolved" in line


def test_openbox_zone_header_states_its_origin_and_licence_status() -> None:
    head = (ROOT / ZONE).read_text(encoding="utf-8").split('"""', 2)[0]
    assert head.startswith("#!/usr/bin/python3")
    for needle in ("SPDX-License-Identifier: Apache-2.0", "SPDX-FileCopyrightText:", "private_01 workstation", "catalog#168"):
        assert needle in head, needle


def test_openbox_zone_stays_open_until_the_author_consents() -> None:
    entry = _entry(ZONE)
    row = _third_party_row(ZONE)
    head = (ROOT / ZONE).read_text(encoding="utf-8").split('"""', 2)[0]
    if re.search(r"^# Consent: \S", head, re.MULTILINE):
        assert entry["Curiosity-Provenance"] == "resolved" and row.rstrip().endswith("| resolved |")
    else:
        assert entry["Curiosity-Provenance"] == "needs-review" and entry["Curiosity-Follow-Up"] == "catalog#168"
        assert row.rstrip().endswith("| needs review, #168 |")
