"""Tests for the export runner's pure decisions: scan set, filter-repo args, push gate.

Synthetic values only (reserved example names and documentation addresses).
"""
import importlib.util
import pathlib

_SPEC = importlib.util.spec_from_file_location(
    "catalog_export_run",
    pathlib.Path(__file__).resolve().parents[1] / "scripts" / "catalog_export_run.py",
)
run = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(run)


def test_ship_refs_keeps_main_and_release_tags_only():
    # overview#12 note 755357: work branches, and any branch name carrying a
    # handle or an internal name, never leave the scratch clone.
    refs = [
        "refs/heads/main",
        "refs/heads/feature/x",
        "refs/heads/wip/handle-thing",
        "refs/tags/v0.1.0",
        "refs/tags/v1.2.3-rc.1",
        "refs/tags/scratch-tag",
        "refs/merge-requests/12/head",
        "refs/pipelines/99",
        "refs/keep-around/abc",
    ]
    assert run.ship_refs(refs) == ["refs/heads/main", "refs/tags/v0.1.0", "refs/tags/v1.2.3-rc.1"]


def test_filter_options_read_the_mirror_and_write_a_separate_repository():
    opts = run.filter_repo_options("/s/src.git", "/s/export.git", ["refs/heads/main", "refs/tags/v0.1.0"])
    assert opts[opts.index("--source") + 1] == "/s/src.git"
    assert opts[opts.index("--target") + 1] == "/s/export.git"
    assert opts[opts.index("--refs") + 1 :][:2] == ["refs/heads/main", "refs/tags/v0.1.0"]


def test_filter_options_never_force_or_push():
    opts = run.filter_repo_options("/s/a", "/s/b", ["refs/heads/main"])
    assert "--force" not in opts and "-f" not in opts and "push" not in opts


def test_decide_pushes_only_when_all_zero_and_target_empty():
    counts = {"emails": 0, "ipv4": 0, "literal-hash": 0}
    assert run.decide(counts, target_refs=[]) == ("push", "all checks zero, target empty")


def test_decide_stops_on_any_nonzero_count():
    counts = {"emails": 0, "ipv4": 2}
    action, reason = run.decide(counts, target_refs=[])
    assert action == "stop"
    assert "ipv4" in reason and "2" in reason


def test_decide_stops_when_target_has_refs_even_if_clean():
    counts = {"emails": 0}
    action, reason = run.decide(counts, target_refs=["refs/heads/main"])
    assert action == "stop"
    assert "target" in reason


def test_decide_reason_names_rules_not_values():
    action, reason = run.decide({"emails": 1}, target_refs=[])
    assert action == "stop"
    assert "203.0.113" not in reason
