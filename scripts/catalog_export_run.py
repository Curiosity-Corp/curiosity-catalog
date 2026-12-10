"""Decisions for the catalog export runner: which refs ship, how filter-repo is
invoked, and when a push is allowed.

Pure functions only. The mirror clone, the rewrite and the push are driven by the
job that calls these; nothing here touches a remote. Counts are reported per
check label, never with a matched value.
"""

import re

# overview#12 note 755357: only main and release tags are exported.
SHIPPED = re.compile(r"^refs/heads/main$|^refs/tags/v\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$")


def ship_refs(refs):
    """Only main and release tags leave the scratch clone; every other ref is dropped."""
    return [ref for ref in refs if SHIPPED.match(ref)]


def filter_repo_options(source, target, refs):
    """Options for the git filter-repo library: read the mirror, write a separate
    empty repository, and only the shipped refs. Never in place, never --force.

    Blob, path, message and identity rewriting are callbacks supplied by the job,
    so the inputs never become plain-text replacement files on disk.
    """
    return ["--source", str(source), "--target", str(target), "--refs", *refs, "--quiet"]


def decide(counts, target_refs):
    """Return ("push", reason) only when every check reads zero and the target is empty.

    Otherwise ("stop", reason) naming the failing check labels and their counts.
    """
    if target_refs:
        return ("stop", "target project already has refs; export only into an empty project")
    nonzero = sorted((label, value) for label, value in counts.items() if value)
    if nonzero:
        detail = ", ".join(f"{label}={value}" for label, value in nonzero)
        return ("stop", f"checks not zero: {detail}")
    return ("push", "all checks zero, target empty")
