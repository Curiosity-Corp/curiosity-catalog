"""The literal gate of the public copy (docs/decisions/0013).

The export job adds ci/export-literal-gate.tsv to the public copy: salted
hashes of every private literal, personal name and replaced e-mail address it
removed. This test fails when any of them comes back into a tracked file or
path. The source repository has no gate file, so here it is skipped; the job
runs the same check over every exported commit before it pushes.

A failure names the file and the category, never the value.
"""
from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
GATE = ROOT / "ci" / "export-literal-gate.tsv"

_SPEC = importlib.util.spec_from_file_location("catalog_export_sanitise", ROOT / "scripts" / "catalog_export_sanitise.py")
san = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = san
_SPEC.loader.exec_module(san)

pytestmark = pytest.mark.skipif(not GATE.exists(), reason="only the public copy carries the literal gate")


def _tracked() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    return [p for p in out.decode().split("\0") if p and p != "ci/export-literal-gate.tsv"]


def test_the_gate_is_hashes_only() -> None:
    gate = san.load_literals(GATE)
    assert gate and all(len(digest) == 64 for digest in gate)


def test_no_gated_literal_is_in_a_tracked_file_or_path() -> None:
    gate = san.load_literals(GATE)
    cache: dict = {}
    hits: list[str] = []
    for path in _tracked():
        found = dict(san.find_literals(path, gate, cache))
        data = (ROOT / path).read_bytes() if (ROOT / path).is_file() else b""
        if not san.is_binary(data):
            text = data.decode("utf-8", "replace")
            found.update(san.find_literals(text, gate, cache))
            found.update({
                m.group(0).casefold(): "email"
                for m in san.EMAIL.finditer(text)
                if gate.get(san.literal_hash(m.group(0).casefold())) == "email"
            })
        hits += [f"{path}: {category}" for category in sorted(set(found.values()))]
    assert not hits, "gated literals returned (file: category):\n" + "\n".join(hits)
