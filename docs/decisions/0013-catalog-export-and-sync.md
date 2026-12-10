# 0013: The public copy is built by one export job, gated at zero, and synced forward

- Status: proposed
- Date: 2026-12-09
- Deciders: catalog maintainers (Claude, as owner of the collection's design);
  the order is in Curiosity-Corp/overview#12 (notes 668931, 669103, 755357,
  756771)
- Affects: `scripts/catalog_export_job.py`, `scripts/catalog_export_sanitise.py`,
  `scripts/catalog_export_run.py`, `scripts/catalog_export.py`, the `export/`
  inputs, `ci/gitleaks-history.toml`. No role, default or variable changes.
- Builds on: [0001](0001-public-and-internal-repositories.md) (public base,
  private downstream) and the history audit (`docs/history-audit.md`).
- Issues: catalog#229, overview#12, catalog#4

## Context

`docs/history-audit.md` found personal e-mail addresses, a home public IPv4
address, a home network name, private host and domain names, two private CA
certificates and screenshots of real calls in the history of this project. It
recommended a sanitised new project, never an in-place rewrite. Two earlier
hand-built candidates were rejected: each was built once by hand, so nobody
could repeat it, and each still failed a gate.

## Decision

1. **One reproducible job.** `scripts/catalog_export_job.py` mirror-clones the
   source, keeps only `main` and release tags (`v` + semver), and rewrites them
   with the git filter-repo library into a separate repository. It never
   rewrites in place, never force-pushes and never changes branch protection.
2. **Classification, not allowlisting.** Every candidate is classified by the
   rules of note 669103 (`scripts/catalog_export_sanitise.py`):
   - e-mail: code-like (`unit@instance.service`), synthetic (reserved
     domains), service or bot, classified (by salted hash, with a written
     reason), else replaced by `user-NN@example.invalid`;
   - IPv4: version strings, non-public ranges, documentation ranges and listed
     public services (with a reason) stay; every other address is replaced by
     a documentation address, the same one for the same input;
   - private literals (domains, domain labels, groups, hosts, markers, network
     and personal names): held only as salted SHA-256 hashes in
     `export/literals.tsv` and replaced by identifier-safe placeholders;
   - secrets that gitleaks finds in history and that no reviewed fixture rule
     covers: replaced by a low-entropy value of the same length and alphabet;
   - armored blocks (PEM, OpenPGP) whose decoded body names a private literal
     or address: replaced by a notice;
   - raster images: metadata chunks (PNG text and time, JPEG APP1+ and COM)
     are stripped; a screenshot that shows a person, a room or a private name
     is dropped by path hash (`export/drop-paths.tsv`) after inspection.
   Anything unclassified is replaced or fails a gate. A value is never added to
   an allowlist just to pass.
3. **Identities.** Every personal or private author, committer and tagger
   becomes `Contributor NN <user-NN@example.invalid>`; service and bot
   identities stay. The parts of each personal name become literals too, so a
   name in a message or file is replaced.
4. **Three gates, all at zero, before any push.** On the exported refs: gitleaks
   with `ci/gitleaks-history.toml` (the CI rules plus path allowlists for
   classified false positives that exist only in history, each tied to an
   issue); the e-mail and IPv4 scan; and the literal gate (every input literal,
   identity name and replaced e-mail, by hash, over blobs, paths, messages,
   identities and ref names). The job also counts encoded leaks and image
   metadata and requires zero.
5. **A final export commit.** The job adds one commit, as the export identity:
   it publishes the backlog rules without links into the private tracker (the
   change proposed on the first candidate's !1) and stores the literal gate as
   hashes in `ci/export-literal-gate.tsv`, which
   `tests/test_export_literal_gate.py` checks on every pipeline of the copy.
   It also rebuilds the generated reference (`docs/reference.md`) with the
   repository's own generator, because a replaced name changes the order of
   its rows; the job needs `cargo` for that.
6. **Push once, to a fresh private project.** The job creates the project
   through the API (private; issues, wiki and snippets off), refuses one that
   already has refs, pushes `main` and the tags once with `ci.skip`, then
   starts one pipeline on `main`. Making it public is a separate owner
   decision.
7. **Sync plan.** The copy is downstream of this project. Today the job only
   creates a fresh copy and refuses a project that already has refs. Syncing
   later changes is a follow-up change to this job under these rules: re-run
   the export from this project's `main` into a scratch repository, check that
   the copy's `main` is an ancestor of the new export's `main`, and push only
   that fast-forward, through the same three gates. When the rewritten history
   diverges (a placeholder or a classification changed), the sync stops; that
   needs a new decision, never a force-push. Changes made on the copy come back here by MR first
   (0001), so this project stays the history of record.

## Safety impact

Nothing changes on any machine the role manages: no task, default or variable
changes, and `export/` is left out of the collection. The job runs only by
hand from a maintainer's checkout. Without `--push` it writes a local report
and touches no remote. With `--push` it creates one private project and pushes
to it once, and refuses a project that already has refs, so it cannot
overwrite anything. What could go wrong is a missed private value in the copy;
the three gates must read zero first, and the copy stays private until its
owner decides otherwise. To turn it off, do not run it.

## Alternatives considered

- Rewrite this project in place and force-push: rejected in the history audit;
  merge request refs, clones and the mirror keep the old objects.
- Build the copy by hand with `--replace-text` files: tried twice and rejected;
  it was not repeatable and put plaintext lists on disk.
- Squash to one commit: loses authorship and blame, and still needs the same
  gates on the tree.

## Consequences

- The private lists, their plaintext and the reasons stay out of every note,
  commit message and log; reports carry counts and categories only.
- Placeholders are numbered in hash order, so the same inputs give the same
  copy and a re-run is comparable.
- `export/` is dropped from the copy. The copy's tests that read the tracker
  (the backlog links) are skipped there; the copy runs the rules test instead.
- Adding a literal changes the rewritten history, so it is done before the
  first push or with a new decision under point 7.
