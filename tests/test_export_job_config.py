"""The export job's inputs and configuration (docs/decisions/0013, catalog#229).

Checks the parts that must hold before the job runs: the history-only gitleaks
allowlist names no file on main, the export/ inputs carry hashes and written
reasons only, and the job's final-commit helpers behave. Values never appear
here; the fixtures are synthetic.
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
import re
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
    return set(san.checkout_files(ROOT))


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
    ("name", "local", "expected"),
    (
        ("Plonkett Zorb", "pz", ["Plonkett", "Zorb"]),
        ("ci bot", "first.last", ["first", "last"]),
        ("Al", "al", []),
        ("seat-plonkett", "x", ["plonkett"]),
    ),
)
def test_personal_names_come_from_the_name_and_a_first_last_local_part(name, local, expected) -> None:
    # The address is joined here: written out, the export would replace it in the public copy of this file.
    assert job.personal_names(name, "@".join((local, "mailhost.com")), {"seat"}) == expected


EXPORT_TESTS = (
    "tests/test_catalog_export_sanitise.py",
    "tests/test_catalog_export_run.py",
    "tests/test_export_job_config.py",
    "tests/test_export_literal_gate.py",
)


@needs_inputs
@pytest.mark.parametrize("path", EXPORT_TESTS)
def test_the_export_leaves_its_own_tests_as_written(path) -> None:
    # A value the export would replace, written into one of these tests, is rewritten in the public copy and the
    # test then checks something else there. The first export showed it: such a value is put together at run time.
    inputs = job.load_inputs(EXPORT)
    sanitiser = san.Sanitiser(inputs["literals"], inputs["tlds"], inputs["public_ipv4"], inputs["kept_emails"])
    assert not sanitiser.scan((ROOT / path).read_text())


@needs_inputs
def test_not_names_are_public_words_never_listed_literals() -> None:
    literals = san.load_literals(EXPORT / "literals.tsv")
    for word in san.load_reasoned(EXPORT / "not-names.tsv", "word"):
        assert san.literal_hash(word) not in literals


class _Done:
    def __init__(self, stdout: str) -> None:
        self.returncode, self.stdout, self.stderr = 0, stdout, ""


def _stub_glab(monkeypatch, visibility: str) -> list[list[str]]:
    calls: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        calls.append(cmd)
        body = {"id": 7} if cmd[3] == "GET" else {"id": 99, "visibility": visibility}
        return _Done(json.dumps(body))

    monkeypatch.setattr(job.subprocess, "run", fake_run)
    return calls


def test_create_project_asks_for_a_private_project_in_the_group(monkeypatch) -> None:
    calls = _stub_glab(monkeypatch, "private")
    assert job.create_project("catalog-copy")["id"] == 99
    post = calls[-1]
    assert post[:5] == ["glab", "api", "--method", "POST", "projects"]
    fields = dict(f.split("=", 1) for f in post[6::2])
    assert fields["path"] == fields["name"] == "catalog-copy"
    assert fields["namespace_id"] == "7" and fields["visibility"] == "private"
    assert {fields[k] for k in ("issues_access_level", "wiki_access_level", "snippets_access_level")} == {"disabled"}


def test_create_project_stops_when_the_project_is_not_private(monkeypatch) -> None:
    _stub_glab(monkeypatch, "internal")
    with pytest.raises(job.JobError):
        job.create_project("catalog-copy")


def test_push_sends_the_refs_once_without_ci_then_starts_one_pipeline(monkeypatch, tmp_path) -> None:
    pushed: list[tuple] = []
    monkeypatch.setattr(job, "git", lambda *args, **kwargs: pushed.append(args) or b"")
    calls = _stub_glab(monkeypatch, "private")
    job.push(tmp_path, {"id": 99, "ssh_url_to_repo": "git@host.example:g/p.git"}, ["refs/heads/main", "refs/tags/v0.1.0"])
    assert len(pushed) == 1 and pushed[0][0] == "push" and "ci.skip" in pushed[0]
    assert not any(arg.startswith(("-f", "--force", "+")) for arg in pushed[0])
    assert pushed[0][-2:] == ("refs/heads/main:refs/heads/main", "refs/tags/v0.1.0:refs/tags/v0.1.0")
    assert calls == [["glab", "api", "--method", "POST", "projects/99/pipeline", "--raw-field", "ref=main"]]


class _Result:
    def __init__(self, returncode: int) -> None:
        self.returncode, self.stdout, self.stderr = returncode, "", "boom"


def test_regenerate_runs_the_repository_generators_in_the_exported_tree(monkeypatch, tmp_path) -> None:
    ran: list[tuple] = []

    def fake_run(cmd, cwd, env, **_kwargs):
        ran.append((tuple(cmd), cwd, env["CARGO_TARGET_DIR"]))
        return _Result(0)

    monkeypatch.setattr(job.subprocess, "run", fake_run)
    tree, work = tmp_path / "tree", tmp_path / "work"
    for path, _command, _cwd in job.GENERATED:
        (tree / path).parent.mkdir(parents=True, exist_ok=True)
        (tree / path).write_text("generated")
    assert job.regenerate(tree, work) == [path for path, _c, _d in job.GENERATED]
    assert [(c, d) for c, d, _t in ran] == [(command, tree / cwd) for _p, command, cwd in job.GENERATED]
    assert all(not pathlib.Path(target).is_relative_to(tree) for _c, _d, target in ran)


def test_generated_files_are_the_ones_ci_checks() -> None:
    assert "docs/reference.md" in {path for path, _c, _d in job.GENERATED}
    assert "reference --root .. --check" in (ROOT / ".gitlab-ci.yml").read_text()


@pytest.mark.parametrize("failure", ("exit", "missing-tool", "no-output"))
def test_regenerate_stops_the_job_when_a_generator_fails(monkeypatch, tmp_path, failure) -> None:
    def fake_run(cmd, **_kwargs):
        if failure == "missing-tool":
            raise FileNotFoundError(cmd[0])
        return _Result(1 if failure == "exit" else 0)

    monkeypatch.setattr(job.subprocess, "run", fake_run)
    with pytest.raises(job.JobError):
        job.regenerate(tmp_path, tmp_path / "work")
