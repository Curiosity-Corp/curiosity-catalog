"""The export job's inputs and configuration (docs/decisions/0013, catalog#229).

Checks the parts that must hold before the job runs: the history-only gitleaks
allowlist names no file on main, the export/ inputs carry hashes and written
reasons only, and the job's final-commit helpers behave. Values never appear
here; the fixtures are synthetic.
"""
from __future__ import annotations

import importlib.util
import pathlib
import re
import subprocess
import sys
import tomllib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXPORT = ROOT / "export"
HISTORY_CONFIG = ROOT / "ci" / "gitleaks-history.toml"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


san = _load("catalog_export_sanitise")
run = _load("catalog_export_run")
job = _load("catalog_export_job")

needs_inputs = pytest.mark.skipif(not EXPORT.is_dir(), reason="the public copy carries no export/ inputs")


def _tracked() -> set[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    return {p for p in out.decode().split("\0") if p}


def test_history_config_extends_the_ci_config_and_only_adds_path_allowlists() -> None:
    config = tomllib.loads(HISTORY_CONFIG.read_text())
    assert config["extend"] == {"path": "ci/gitleaks.toml"}
    assert "rules" not in config
    for entry in config["allowlists"]:
        assert set(entry) == {"description", "paths"}, entry.get("description")
        assert re.search(r"catalog#\d+", entry["description"])


def test_history_only_allowlist_paths_match_no_file_on_main() -> None:
    config = tomllib.loads(HISTORY_CONFIG.read_text())
    tracked = _tracked()
    for entry in config["allowlists"]:
        for pattern in entry["paths"]:
            matched = [p for p in tracked if re.search(pattern, p)]
            assert not matched, f"{pattern} matches files on main; it belongs in ci/gitleaks.toml with a review"


@needs_inputs
def test_export_inputs_hold_hashes_and_reasons_only() -> None:
    literals = san.load_literals(EXPORT / "literals.tsv")
    assert {"domain", "host", "name"} <= set(literals.values())
    for name in ("classified-emails.tsv", "drop-paths.tsv"):
        entries = san.load_reasoned(EXPORT / name, "hash")
        assert entries and all(re.fullmatch(r"[0-9a-f]{64}", key) for key in entries), name
    for address in san.load_reasoned(EXPORT / "public-ipv4.tsv", "address"):
        assert san.Ipv4Classifier({}).classify(address, "") == "replace", f"{address} is not a public address"
    tlds = [line for line in (EXPORT / "tlds.txt").read_text().splitlines() if line and not line.startswith("#")]
    assert len(tlds) > 1000 and {"com", "org"} <= set(tlds)


@needs_inputs
def test_the_export_job_inputs_load() -> None:
    inputs = job.load_inputs(EXPORT)
    assert inputs["literals"] and inputs["tlds"]


def test_public_backlog_replaces_the_dated_section_and_keeps_the_rest() -> None:
    doc = "# Title\n\n## How it works\nrules\n\n## The backlog on 2026-01-01\n\n| [#1](https://x/-/issues/1) |\n\n## After\nmore\n"
    out = job.public_backlog(doc)
    assert "/-/issues/" not in out and "no public issue tracker" in " ".join(out.split())
    assert out.startswith("# Title\n\n## How it works\nrules\n\n## Where the backlog lives") and out.endswith("## After\nmore\n")


def test_public_backlog_refuses_a_doc_without_the_section() -> None:
    with pytest.raises(job.JobError):
        job.public_backlog("# Title\n\n## Something else\n")


def test_the_gate_file_lists_categories_and_hashes_only() -> None:
    gate = {san.literal_hash("quuxhost7"): "host", san.literal_hash("plonkett"): "name"}
    text = job.render_gate(gate)
    assert "quuxhost7" not in text and "plonkett" not in text
    body = [line for line in text.splitlines() if not line.startswith("#")]
    assert sorted(body) == sorted(f"{c}\t{h}" for h, c in gate.items())


@pytest.mark.parametrize(
    ("name", "email", "expected"),
    (
        ("Plonkett Zorb", "user-06@example.invalid", ["Plonkett", "Zorb"]),
        ("ci bot", "user-21@example.invalid", ["first", "last"]),
        ("Al", "user-40@example.invalid", []),
        ("seat-plonkett", "user-17@example.invalid", ["plonkett"]),
    ),
)
def test_personal_names_come_from_the_name_and_a_first_last_local_part(name, email, expected) -> None:
    assert job.personal_names(name, email, {"seat"}) == expected


@needs_inputs
def test_not_names_are_public_words_never_listed_literals() -> None:
    literals = san.load_literals(EXPORT / "literals.tsv")
    for word in san.load_reasoned(EXPORT / "not-names.tsv", "word"):
        assert san.literal_hash(word) not in literals
