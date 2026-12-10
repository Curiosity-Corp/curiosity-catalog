#!/usr/bin/env python3
"""The catalog export job (docs/decisions/0013, overview#12).

Builds a sanitised copy of this repository's history and, only when every gate
reads zero, pushes it once into a new, empty, private project:

1. Mirror-clone the source. Only main and release tags are exported.
2. Learn every replacement from the whole exported history: secret-shaped
   values gitleaks reports outside the reviewed allowlists, personal and
   private e-mail addresses, public IPv4 addresses that are not listed public
   services, listed literals (held as salted hashes in export/literals.tsv),
   and the names behind personal commit identities.
3. Rewrite with git filter-repo from the mirror into a separate empty repository
   (never in place): blobs, paths, commit and tag messages, identities; raster
   images lose their metadata blocks; listed paths and export/ are dropped.
4. Add one final commit: the public backlog doc (no tracker links) and the
   literal gate (ci/export-literal-gate.tsv, hashes only).
5. Scan the result: gitleaks over every exported commit, the e-mail and IPv4
   scan, the literal gate and image metadata. Each must read zero.
6. With --push only: create the private project, refuse if it holds any ref,
   push main and the release tags once (no force, CI skipped for the tag push),
   then start one pipeline on main.

Output is counts per label (report.json in the work directory). No value from
the inputs or the history is printed, written outside the work directory or
returned. The work directory is scratch: delete it after the run.

Usage:
  scripts/catalog_export_job.py --work DIR                       # dry run, no push
  scripts/catalog_export_job.py --work DIR --push --project NAME # push when zero
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import catalog_export_run as run  # noqa: E402
import catalog_export_sanitise as san  # noqa: E402

EXPORT_DIR = ROOT / "export"
GROUP = "Curiosity-Corp"
EXPORT_IDENTITY = ("Curiosity Catalog Export", "export@example.invalid")
GATE_FILE = "ci/export-literal-gate.tsv"
BACKLOG_DOC = "docs/community/good-first-issues.md"
PUBLIC_BACKLOG = """## Where the backlog lives

This public copy has no public issue tracker, so it publishes no issue list
and no issue links. Scoped tasks are tracked by the maintainers and offered
to contributors directly. The rules above (labels, shape, the ten-issue
minimum, replies and credit) apply to whichever tracker the maintainers use.

"""
RASTER = re.compile(rb"^(?:\x89PNG\r\n\x1a\n|\xff\xd8)")
NAME_STOPWORDS = {"bot", "the", "and", "dev", "admin", "user", "team", "service", "account", "project", "group"}


class JobError(RuntimeError):
    """A step failed; the message names the step, never a value."""


def git(*args: str, cwd: pathlib.Path | None = None, input_: bytes | None = None) -> bytes:
    proc = subprocess.run(["git", *args], cwd=cwd, input=input_, capture_output=True)
    if proc.returncode != 0:
        raise JobError(f"git {args[0]} failed (exit {proc.returncode}): {proc.stderr.decode(errors='replace')[-400:]}")
    return proc.stdout


# ---------------------------------------------------------------- inputs

def load_inputs(export_dir: pathlib.Path) -> dict:
    tlds = {
        line.strip().casefold()
        for line in (export_dir / "tlds.txt").read_text().splitlines()
        if line.strip() and not line.startswith("#")
    }
    if len(tlds) < 1000:
        raise JobError("export/tlds.txt looks truncated (fewer than 1000 TLDs)")
    return {
        "literals": san.load_literals(export_dir / "literals.tsv"),
        "tlds": tlds,
        "public_ipv4": san.load_reasoned(export_dir / "public-ipv4.tsv", "address"),
        "kept_emails": san.load_reasoned(export_dir / "classified-emails.tsv", "address hash"),
        "drop_paths": san.load_reasoned(export_dir / "drop-paths.tsv", "path hash"),
        "not_names": {w.casefold() for w in san.load_reasoned(export_dir / "not-names.tsv", "word")},
    }


# ---------------------------------------------------------------- history access

def iter_objects(repo: pathlib.Path, refs: list[str]):
    """Yield (type, path, data) for every object reachable from refs."""
    listing = git("rev-list", "--objects", *refs, cwd=repo).decode().splitlines()
    paths = {}
    order = []
    for line in listing:
        oid, _, path = line.partition(" ")
        paths[oid] = path
        order.append(oid)
    batch = git("cat-file", "--batch", cwd=repo, input_=("\n".join(order) + "\n").encode())
    i = 0
    while i < len(batch):
        nl = batch.index(b"\n", i)
        oid, kind, size = batch[i:nl].split()
        size = int(size)
        yield kind.decode(), paths.get(oid.decode(), ""), batch[nl + 1 : nl + 1 + size]
        i = nl + 2 + size


def decode(data: bytes) -> str | None:
    if san.is_binary(data):
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


IDENTITY_LINE = re.compile(rb"^(author|committer|tagger) (.*) <([^>]*)> ", re.MULTILINE)


def identities(repo: pathlib.Path, refs: list[str]) -> set[tuple[str, str]]:
    out = git("log", "--format=%an%x00%ae%n%cn%x00%ce", *refs, cwd=repo).decode("utf-8", "replace")
    found = {tuple(line.split("\0", 1)) for line in out.splitlines() if "\0" in line}
    for kind, _, data in iter_objects(repo, refs):
        if kind == "tag":
            for m in IDENTITY_LINE.finditer(data):
                found.add((m.group(2).decode("utf-8", "replace"), m.group(3).decode("utf-8", "replace")))
    return found


def personal_names(name: str, email: str, not_names: set[str] = frozenset()) -> list[str]:
    """Name tokens of a personal identity, and the parts of a first.last local part.

    not_names (export/not-names.tsv) holds role, organisation and tool words
    that appear in identity names but name no person.
    """
    skip = NAME_STOPWORDS | set(not_names)
    tokens = [t for t in re.split(r"[\s,_-]+", name) if len(t) >= 3 and t.casefold() not in skip]
    local = email.rsplit("@", 1)[0]
    parts = re.split(r"[._-]", local)
    if len(parts) >= 2 and all(p.isalpha() and len(p) >= 3 for p in parts):
        tokens += [p for p in parts if p.casefold() not in skip]
    return tokens


# ---------------------------------------------------------------- gitleaks

def gitleaks(repo: pathlib.Path, refs: list[str], work: pathlib.Path, label: str) -> list[dict]:
    """Run gitleaks over the commits of refs; return findings (values stay in memory)."""
    report = work / f"gitleaks-{label}.json"
    cmd = [
        "gitleaks", "git", str(repo), "--log-opts", " ".join(refs),
        "--config", str(ROOT / "ci" / "gitleaks-history.toml"),
        "--report-format", "json", "--report-path", str(report),
        "--no-banner", "--log-level", "error", "--exit-code", "0",
    ]
    if label != "source":
        cmd.append("--redact")  # only the source pass needs values, to replace them
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True)
    # gitleaks exits 0 with an empty report when git itself fails, so any
    # error line counts as a failed scan, never as zero findings.
    if proc.returncode != 0 or not report.exists() or b"ERR" in proc.stderr:
        raise JobError(f"gitleaks ({label}) failed to run (exit {proc.returncode}); the scan is not counted")
    try:
        return json.loads(report.read_text())
    finally:
        report.unlink()


# ---------------------------------------------------------------- the rewrite

class Rewriter:
    def __init__(self, sanitiser: san.Sanitiser, drop_hashes: dict[str, str], identity_map: dict):
        self.s = sanitiser
        self.drop_hashes = drop_hashes
        self.identity_map = identity_map  # (name, email) -> (name, email)
        self.counts: collections.Counter = collections.Counter()

    def filename(self, name: bytes) -> bytes | None:
        path = name.decode("utf-8", "replace")
        if path.startswith("export/") or san.literal_hash(path) in self.drop_hashes:
            self.counts["paths-dropped"] += 1
            return None
        cleaned = self.s.clean(path)
        if cleaned != path:
            self.counts["paths-renamed"] += 1
        return cleaned.encode("utf-8")

    def blob(self, blob, _metadata) -> None:
        data = blob.data
        if RASTER.match(data):
            self.counts["raster-blobs"] += 1
            if san.image_metadata(data):
                self.counts["raster-metadata-stripped"] += 1
        cleaned = self.s.clean_bytes(data)
        if cleaned != data:
            self.counts["blobs-rewritten"] += 1
            blob.data = cleaned

    def _who(self, name: bytes, email: bytes) -> tuple[bytes, bytes]:
        key = (name.decode("utf-8", "replace"), email.decode("utf-8", "replace"))
        new = self.identity_map.get(key)
        if new is None:
            return name, email
        return new[0].encode(), new[1].encode()

    def commit(self, commit, _metadata) -> None:
        commit.author_name, commit.author_email = self._who(commit.author_name, commit.author_email)
        commit.committer_name, commit.committer_email = self._who(commit.committer_name, commit.committer_email)
        message = commit.message.decode("utf-8", "replace")
        cleaned = self.s.clean(message)
        if cleaned != message:
            self.counts["messages-rewritten"] += 1
            commit.message = cleaned.encode("utf-8")

    def tag(self, tag, _metadata) -> None:
        if tag.tagger_name is not None:
            tag.tagger_name, tag.tagger_email = self._who(tag.tagger_name, tag.tagger_email)
        if tag.message:
            tag.message = self.s.clean(tag.message.decode("utf-8", "replace")).encode("utf-8")


def filter_repo(source: pathlib.Path, target: pathlib.Path, refs: list[str], rewriter: Rewriter) -> None:
    import git_filter_repo as fr  # imported here: only the rewrite step needs it

    args = fr.FilteringOptions.parse_args(run.filter_repo_options(source, target, refs))
    fr.RepoFilter(
        args,
        filename_callback=rewriter.filename,
        blob_callback=rewriter.blob,
        commit_callback=rewriter.commit,
        tag_callback=rewriter.tag,
    ).run()


# ---------------------------------------------------------------- final commit

def public_backlog(text: str) -> str:
    """Replace the dated backlog section (and its issue links) with the public wording."""
    m = re.search(r"^## The backlog on [^\n]*\n.*?(?=^## |\Z)", text, re.MULTILINE | re.DOTALL)
    if not m:
        raise JobError(f"{BACKLOG_DOC}: no 'The backlog on' section to replace; update the job")
    return text[: m.start()] + PUBLIC_BACKLOG + text[m.end() :]


def render_gate(hashes: dict[str, str]) -> str:
    lines = [
        "# Literal gate of the public copy (docs/decisions/0013).",
        "# category<TAB>salted SHA-256 (scripts/catalog_export_sanitise.py, literal_hash).",
        "# tests/test_export_literal_gate.py fails when any listed value returns.",
    ]
    lines += [f"{category}\t{digest}" for digest, category in sorted(hashes.items(), key=lambda kv: (kv[1], kv[0]))]
    return "\n".join(lines) + "\n"


# Files the repository generates from its own sources and checks in CI. A
# replaced name can change a generated file (docs/reference.md sorts its rows
# by name), so the job runs the repository's own generator on the exported
# tree: (file, command, directory the command runs in).
GENERATED = (
    ("docs/reference.md", ("cargo", "run", "--locked", "--quiet", "--", "reference", "--root", ".."), "tools"),
)


def regenerate(tree: pathlib.Path, work: pathlib.Path) -> list[str]:
    """Run each generator in the exported tree; return the generated files."""
    env = {**os.environ, "CARGO_TARGET_DIR": str(work / "cargo-target")}
    for path, command, cwd in GENERATED:
        try:
            proc = subprocess.run(list(command), cwd=tree / cwd, env=env, capture_output=True, text=True)
        except FileNotFoundError as err:
            raise JobError(f"the generator of {path} needs {command[0]} on PATH: {err}") from err
        if proc.returncode != 0:
            raise JobError(f"the generator of {path} failed: {proc.stderr.strip()[-300:]}")
        if not (tree / path).is_file():
            raise JobError(f"the generator of {path} did not write it")
    return [path for path, _command, _cwd in GENERATED]


def final_commit(target: pathlib.Path, work: pathlib.Path, gate: dict[str, str], date: str) -> None:
    tree = work / "final"
    if tree.exists():
        shutil.rmtree(tree)
    git("clone", "--quiet", "--branch", "main", str(target), str(tree))
    doc = tree / BACKLOG_DOC
    doc.write_text(public_backlog(doc.read_text()))
    (tree / GATE_FILE).write_text(render_gate(gate))
    git("add", BACKLOG_DOC, GATE_FILE, *regenerate(tree, work), cwd=tree)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": EXPORT_IDENTITY[0], "GIT_AUTHOR_EMAIL": EXPORT_IDENTITY[1],
        "GIT_COMMITTER_NAME": EXPORT_IDENTITY[0], "GIT_COMMITTER_EMAIL": EXPORT_IDENTITY[1],
        "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date,
    }
    message = (
        "export: public backlog doc, literal gate and generated files\n\n"
        "Added by the export job (docs/decisions/0013): the backlog doc carries no\n"
        "issue tracker links, ci/export-literal-gate.tsv holds the salted hashes\n"
        "that tests/test_export_literal_gate.py checks, and the generated reference\n"
        "is rebuilt from this tree by the repository's own generator.\n"
    )
    proc = subprocess.run(["git", "commit", "--quiet", "--no-gpg-sign", "-m", message], cwd=tree, env=env, capture_output=True)
    if proc.returncode != 0:
        raise JobError(f"final commit failed: {proc.stderr.decode(errors='replace')[-300:]}")
    git("push", "--quiet", "origin", "main", cwd=tree)
    shutil.rmtree(tree)


# ---------------------------------------------------------------- scans

def scan_export(target: pathlib.Path, refs: list[str], sanitiser: san.Sanitiser, gate: dict[str, str], work: pathlib.Path) -> dict:
    counts: collections.Counter = collections.Counter()
    counts["gitleaks"] = len(gitleaks(target, refs, work, "export"))
    gate_cache: dict = {}
    for kind, path, data in iter_objects(target, refs):
        if kind == "blob" and RASTER.match(data) and san.image_metadata(data):
            counts["image-metadata"] += 1
        for text in filter(None, (decode(data) if kind != "tree" else None, path)):
            found = sanitiser.scan(text)
            counts["email"] += found.get("email", 0)
            counts["ipv4"] += found.get("ipv4", 0)
            counts["encoded"] += found.get("encoded", 0)
            hits = san.find_literals(text, gate, gate_cache)
            hits.update({m.group(0).casefold(): "email" for m in san.EMAIL.finditer(text)
                         if gate.get(san.literal_hash(m.group(0).casefold())) == "email"})
            counts["literal-gate"] += len(hits)
    for ref in git("for-each-ref", "--format=%(refname)", cwd=target).decode().split():
        counts["literal-gate"] += len(san.find_literals(ref, gate, gate_cache))
    return {k: counts[k] for k in ("gitleaks", "email", "ipv4", "literal-gate", "encoded", "image-metadata")}


# ---------------------------------------------------------------- push

def api(method: str, endpoint: str, /, **fields: str) -> dict | list:
    """One GitLab API call through glab. The endpoint is positional only, so a
    request field may be called anything, `path` and `name` included."""
    cmd = ["glab", "api", "--method", method, endpoint]
    for key, value in fields.items():
        cmd += ["--raw-field", f"{key}={value}"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise JobError(f"GitLab API {method} {endpoint} failed: {proc.stderr.strip()[-300:]}")
    return json.loads(proc.stdout) if proc.stdout.strip() else {}


def project_refs(path: str) -> list[str] | None:
    """Branch and tag names of an existing project, or None when it does not exist."""
    enc = urllib.parse.quote(path, safe="")
    proc = subprocess.run(["glab", "api", f"projects/{enc}"], capture_output=True, text=True)
    if proc.returncode != 0:
        if "404" in proc.stderr:
            return None
        raise JobError(f"GitLab API lookup of the target failed: {proc.stderr.strip()[-300:]}")
    branches = api("GET", f"projects/{enc}/repository/branches")
    tags = api("GET", f"projects/{enc}/repository/tags")
    return [f"refs/heads/{b['name']}" for b in branches] + [f"refs/tags/{t['name']}" for t in tags]


def create_project(name: str) -> dict:
    group = api("GET", f"groups/{GROUP}")
    project = api(
        "POST", "projects",
        name=name, path=name, namespace_id=str(group["id"]), visibility="private",
        issues_access_level="disabled", wiki_access_level="disabled", snippets_access_level="disabled",
        initialize_with_readme="false",
        description="Sanitised copy of Curiosity-Corp/catalog built by the export job (docs/decisions/0013). Private.",
    )
    if project.get("visibility") != "private":
        raise JobError("the created project is not private; stopping before any push")
    return project


def push(target: pathlib.Path, project: dict, refs: list[str]) -> dict:
    url = project["ssh_url_to_repo"]
    # One push of main and the release tags; CI is skipped for it so no tag
    # pipeline runs, then exactly one pipeline is started on main.
    git("push", "--quiet", "-o", "ci.skip", url, *[f"{r}:{r}" for r in refs], cwd=target)
    return api("POST", f"projects/{project['id']}/pipeline", ref="main")


# ---------------------------------------------------------------- main

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work", required=True, type=pathlib.Path, help="scratch directory (recreated)")
    parser.add_argument("--source", default=None, help="source clone URL (default: this checkout's origin)")
    parser.add_argument("--push", action="store_true", help="create the project and push when every gate reads zero")
    parser.add_argument("--project", default=None, help="new project path in Curiosity-Corp (with --push)")
    opts = parser.parse_args(argv)
    if opts.push and not opts.project:
        parser.error("--push needs --project")

    work = opts.work.resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    os.chmod(work, 0o700)
    report: dict = {"steps": []}

    def step(name: str) -> None:
        report["steps"].append(name)
        print(f"== {name}", flush=True)

    inputs = load_inputs(EXPORT_DIR)
    source_url = opts.source or git("remote", "get-url", "origin", cwd=ROOT).decode().strip()

    step("mirror clone of the source")
    src = work / "src.git"
    git("clone", "--quiet", "--mirror", source_url, str(src))
    all_refs = git("for-each-ref", "--format=%(refname)", cwd=src).decode().split()
    refs = run.ship_refs(all_refs)
    if "refs/heads/main" not in refs:
        raise JobError("the source has no main branch")
    report["refs"] = {"source": len(all_refs), "exported": len(refs), "release_tags": sum(r.startswith("refs/tags/") for r in refs)}

    sanitiser = san.Sanitiser(inputs["literals"], inputs["tlds"], inputs["public_ipv4"], inputs["kept_emails"])

    step("gitleaks on the source history (unclassified values are replaced)")
    pre = gitleaks(src, refs, work, "source")
    for finding in pre:
        sanitiser.plan.add_secret(finding["Secret"])
    report["gitleaks_source"] = {
        "findings_outside_reviewed_allowlists": len(pre),
        "values_replaced": len(sanitiser.plan.secrets),
    }

    step("identities")
    identity_map: dict = {}
    names: set[str] = set()
    people = 0
    people_seen = identities(src, refs)
    for name, email in sorted(people_seen):
        local, _, domain = email.rpartition("@")
        verdict = sanitiser.emails.classify(local, domain) if local else "replace"
        if verdict == "replace":
            people += 1
            names.update(personal_names(name, email, inputs["not_names"]))
            sanitiser.plan.found_emails.add(email.casefold())

    step("learn replacements from the exported history")
    for kind, path, data in iter_objects(src, refs):
        text = decode(data) if kind != "tree" else None
        for piece in filter(None, (text, path)):
            sanitiser.learn(piece, extra_names=())
    for n in names:
        sanitiser.plan.add_literal(n.casefold(), "name")
    sanitiser.plan.finalize()
    for name, email in sorted(people_seen):
        if email.casefold() in sanitiser.plan.emails:
            new_email = sanitiser.plan.emails[email.casefold()]
            number = new_email.split("@")[0].split("-")[1]
            identity_map[(name, email)] = (f"Contributor {number}", new_email)
    plan = sanitiser.plan
    report["identities"] = {"distinct": len(people_seen), "personal_or_private": people, "remapped": len(identity_map)}
    report["replacements"] = {
        "literals_by_category": dict(collections.Counter(c for c in plan.found_literals.values())),
        "emails": len(plan.emails),
        "ipv4": len(plan.ipv4),
        "secret_values": len(plan.secrets),
        "classification_counts": dict(sorted(plan.counts.items())),
    }

    step("rewrite into a new repository (filter-repo, never in place)")
    target = work / "export.git"
    git("init", "--quiet", "--bare", str(target))
    rewriter = Rewriter(sanitiser, inputs["drop_paths"], identity_map)
    filter_repo(src, target, refs, rewriter)
    report["rewrite"] = dict(sorted(rewriter.counts.items()))

    step("final commit: public backlog doc, literal gate and generated files")
    gate = dict(inputs["literals"])
    gate.update({san.literal_hash(n.casefold()): "name" for n in names})
    gate.update({san.literal_hash(e): "email" for e in plan.emails})
    date = git("log", "-1", "--format=%cI", "refs/heads/main", cwd=src).decode().strip()
    final_commit(target, work, gate, date)
    report["gate_entries"] = dict(collections.Counter(gate.values()))

    step("scan the export")
    counts = scan_export(target, refs, sanitiser, gate, work)
    report["gates"] = counts

    target_refs: list[str] = []
    project = None
    if opts.push:
        path = f"{GROUP}/{opts.project}"
        existing = project_refs(path)
        target_refs = existing or []
    action, reason = run.decide(counts, target_refs)
    report["decision"] = {"action": action if opts.push else "dry-run", "reason": reason}

    def write_report() -> None:
        (work / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True))

    write_report()  # the gate counts are on disk even when the push step stops

    if opts.push and action == "push":
        step("create the private project and push once")
        if project_refs(f"{GROUP}/{opts.project}") is None:
            project = create_project(opts.project)
        else:
            project = api("GET", f"projects/{urllib.parse.quote(f'{GROUP}/{opts.project}', safe='')}")
        if project.get("visibility") != "private":
            raise JobError("the target project is not private; stopping before any push")
        pipeline = push(target, project, refs)
        report["pushed"] = {"project_id": project["id"], "path": project["path_with_namespace"], "pipeline_id": pipeline.get("id")}

    shutil.rmtree(src)
    write_report()
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not any(counts.values()) and (action == "push" or not opts.push) else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except JobError as err:
        print(f"export job stopped: {err}", file=sys.stderr)
        sys.exit(1)
