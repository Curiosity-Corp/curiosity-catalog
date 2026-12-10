"""Classification and rewriting for the catalog export (docs/decisions/0013).

One classifier serves both the rewrite and the scans, so the gate checks the
same rules the rewrite applied (overview#12 note 669103):

- E-mail addresses: reserved example domains, file-name shapes (a TLD that is
  not a real one) and service addresses on public domains are kept; any address
  on a private domain, and any other address, is replaced. Unclassified means
  replaced.
- IPv4 addresses: non-public, documentation and benchmark ranges are kept; a
  public address is kept only when it is a listed public service (with its
  reason) or a version string; every other public address is replaced by a
  documentation address.
- Literals (private domains, machine names, personal names, network names) are
  held only as salted SHA-256 hashes. A token of the history whose hash is
  listed is replaced; the value itself never sits in a file in git.
- Secret-shaped values that gitleaks reports and the reviewed allowlist does
  not cover are replaced by a low-entropy placeholder of the same length.

Every report is a count per label. No function here returns a matched value
except to the rewrite itself, which runs in a scratch clone.
"""
from __future__ import annotations

import base64
import binascii
import collections
import dataclasses
import hashlib
import ipaddress
import pathlib
import re
import struct
from typing import Callable, Iterable

SALT = b"curiosity-catalog-export/v1\0"

# Unicode word runs joined by dots or hyphens: host names, domains, names.
TOKEN = re.compile(r"[^\W_]+(?:[.-][^\W_]+)*")
EMAIL = re.compile(r"(?<![\w.%+-])([\w.%+-]+)@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})(?![\w-])")
# A dotted quad followed by a Debian or PEP 440 suffix ("-1ubuntu2", "+ds",
# "~deb13u1") is a package version, not an address, so it never matches.
IPV4 = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w]|\.\d|[+~]\w|-\d)")
# Text just before a dotted quad that makes it a version: "v", "version = \"",
# a pin operator, "@", "name-", a Debian epoch "1:" or a product token "Chrome/".
VERSION_BEFORE = re.compile(r"(?:\bv|version[\s:=\"']{0,4}|[=<>~]=\s*|@|-|\b\d:|[A-Za-z]/)$", re.IGNORECASE)

SYNTHETIC_EMAIL_TLDS = {"example", "invalid", "test", "localhost"}
SYNTHETIC_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "example.edu"}
SERVICE_LOCALPARTS = re.compile(
    r"^(?:no-?reply|noreply\+.*|.*\[bot\]|.*-bot|bot|renovate.*|dependabot.*|security|support|abuse|"
    r"postmaster|hostmaster|webmaster|info|privacy|legal|git|root|admin|hello|contact|team|packages?)$",
    re.IGNORECASE,
)
# A noreply address whose local part carries a personal handle (GitHub's
# "user-16@example.invalid") is personal, not a service.
PERSONAL_NOREPLY_DOMAINS = ("users.noreply.github.com",)

PLACEHOLDER_SECRET = "AAAABBBBCCCCDDDDEEEEFFFF0000111122223333"

# PEM and OpenPGP armor: base64 that hides names (a certificate subject, a key
# user ID) from a plain-text scan. Each block is decoded and its readable runs
# are checked like any other text.
ARMOR = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.DOTALL)
ARMOR_NOTICE = (
    "-----REMOVED BY THE CATALOG EXPORT-----\n"
    "The encoded {kind} that stood here named a private publisher or person,\n"
    "so this public copy does not carry it. Get it from the release you verify.\n"
    "-----END OF NOTICE-----"
)


def armor_text(body: str) -> str:
    """Readable ASCII runs of one armored block's decoded bytes ('' if not base64)."""
    lines = [
        line.strip() for line in body.splitlines()
        if line.strip() and ":" not in line and not line.startswith("=")
    ]
    try:
        raw = base64.b64decode("".join(lines), validate=True)
    except (binascii.Error, ValueError):
        return ""
    return "\n".join(run.decode("ascii") for run in re.findall(rb"[\x20-\x7e]{3,}", raw))


def literal_hash(value: str) -> str:
    """Salted SHA-256 of a case-folded literal; the form kept in git."""
    return hashlib.sha256(SALT + value.casefold().encode("utf-8")).hexdigest()


def token_candidates(token: str) -> Iterable[str]:
    """A token, each of its dot suffixes of two labels or more, and each part."""
    yield token
    labels = token.split(".")
    for i in range(1, len(labels) - 1):
        yield ".".join(labels[i:])
    for part in re.split(r"[.-]", token):
        if part != token:
            yield part


def load_literals(path: pathlib.Path) -> dict[str, str]:
    """Read 'category<TAB>sha256' lines into {digest: category}."""
    found: dict[str, str] = {}
    for number, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        category, _, digest = line.partition("\t")
        if not category or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"{path.name}:{number}: expected 'category<TAB>sha256'")
        found[digest] = category
    if not found:
        raise ValueError(f"{path.name} holds no literals; refusing an empty gate")
    return found


def load_reasoned(path: pathlib.Path, key: str) -> dict[str, str]:
    """Read '<key><TAB>reason' lines; every entry must carry a written reason."""
    entries: dict[str, str] = {}
    for number, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        value, _, reason = line.partition("\t")
        if not value or len(reason.strip()) < 10:
            raise ValueError(f"{path.name}:{number}: every {key} needs a written reason")
        entries[value] = reason.strip()
    return entries


def find_literals(text: str, hashes: dict[str, str], cache: dict | None = None) -> dict[str, str]:
    """Return {casefolded literal: category} for every listed literal in text.

    cache maps a token to its hits, so a history of millions of tokens hashes
    each distinct token once.
    """
    cache = {} if cache is None else cache
    found: dict[str, str] = {}
    for token in set(TOKEN.findall(text)):
        hits = cache.get(token)
        if hits is None:
            hits = []
            for candidate in token_candidates(token):
                folded = candidate.casefold()
                category = hashes.get(literal_hash(folded))
                if category:
                    hits.append((folded, category))
            cache[token] = hits
        found.update(hits)
    return found


class EmailClassifier:
    def __init__(self, tlds: set[str], is_private_domain: Callable[[str], bool], kept_hashes: dict[str, str]):
        self.tlds = {t.casefold() for t in tlds}
        self.is_private_domain = is_private_domain
        self.kept_hashes = kept_hashes

    def classify(self, local: str, domain: str) -> str:
        domain_f = domain.casefold()
        labels = domain_f.split(".")
        if labels[-1] not in self.tlds and labels[-1] not in SYNTHETIC_EMAIL_TLDS:
            return "code"
        if self.is_private_domain(domain_f):
            return "replace"
        if labels[-1] in SYNTHETIC_EMAIL_TLDS or any(
            domain_f == d or domain_f.endswith("." + d) for d in SYNTHETIC_EMAIL_DOMAINS
        ):
            return "synthetic"
        if literal_hash(f"{local}@{domain}") in self.kept_hashes:
            return "classified"
        if any(domain_f == d or domain_f.endswith("." + d) for d in PERSONAL_NOREPLY_DOMAINS):
            return "replace"
        if SERVICE_LOCALPARTS.match(local):
            return "service"
        return "replace"


class Ipv4Classifier:
    def __init__(self, public_services: dict[str, str]):
        self.public_services = public_services

    def classify(self, address: str, before: str) -> str:
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            return "not-an-address"
        if VERSION_BEFORE.search(before[-12:]):
            return "version"
        documentation = any(
            ip in ipaddress.IPv4Network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
        )
        if documentation:
            return "documentation"
        if not ip.is_global or ip.is_multicast:
            return "non-public"
        if address in self.public_services:
            return "public-service"
        return "replace"


DOC_POOLS = ("203.0.113.", "198.51.100.", "192.0.2.")


def placeholder_secret(length: int) -> str:
    return (PLACEHOLDER_SECRET * (length // len(PLACEHOLDER_SECRET) + 1))[:length]


@dataclasses.dataclass
class Plan:
    """Replacements learned from the whole history, then fixed by finalize().

    Placeholders are numbered in the order of each value's salted hash, so a
    re-run of the job on the same history gives the same export, and the
    numbering says nothing about the values.
    """

    found_literals: dict[str, str] = dataclasses.field(default_factory=dict)  # casefolded -> category
    found_emails: set[str] = dataclasses.field(default_factory=set)
    found_ipv4: set[str] = dataclasses.field(default_factory=set)
    secrets: dict[str, str] = dataclasses.field(default_factory=dict)
    counts: collections.Counter = dataclasses.field(default_factory=collections.Counter)
    literals: dict[str, str] = dataclasses.field(default_factory=dict)  # casefolded form -> placeholder
    emails: dict[str, str] = dataclasses.field(default_factory=dict)
    ipv4: dict[str, str] = dataclasses.field(default_factory=dict)
    literal_re: re.Pattern | None = None
    final: bool = False

    def add_literal(self, folded: str, category: str) -> None:
        self.found_literals.setdefault(folded, category)

    def add_secret(self, value: str) -> None:
        self.secrets.setdefault(value, placeholder_secret(len(value)))

    def finalize(self) -> None:
        by_hash = literal_hash
        # A domain and its bare first label share one number: "label.tld" ->
        # "private-NN.invalid", bare "label" -> "private_NN".
        labels = {f.split(".")[0] for f, c in self.found_literals.items() if c == "domain"}
        labels |= {f for f, c in self.found_literals.items() if c == "domain-label"}
        label_no = {label: i for i, label in enumerate(sorted(labels, key=by_hash), 1)}
        per_category: dict[str, list[str]] = collections.defaultdict(list)
        for folded, category in self.found_literals.items():
            per_category[category].append(folded)
        for category, values in per_category.items():
            for i, folded in enumerate(sorted(values, key=by_hash), 1):
                if category == "domain":
                    placeholder = f"private-{label_no[folded.split('.')[0]]:02d}.invalid"
                    # Regular expressions in tests and configs hold the escaped form.
                    self.literals[folded.replace(".", "\\.")] = placeholder.replace(".", "\\.")
                elif category == "domain-label":
                    # Bare labels and the other literals often sit in code as
                    # identifiers, so their placeholders are identifiers too.
                    placeholder = f"private_{label_no[folded]:02d}"
                else:
                    placeholder = f"{category}_{i:02d}"
                self.literals[folded] = placeholder
        for i, folded in enumerate(sorted(self.found_emails, key=by_hash), 1):
            self.emails[folded] = f"user-{i:02d}@example.invalid"
        for n, address in enumerate(sorted(self.found_ipv4, key=by_hash)):
            pool, index = DOC_POOLS[min(n // 254, 2)], n % 254 + 1
            self.ipv4[address] = f"{pool}{index}"
        if self.literals:
            alternation = "|".join(re.escape(k) for k in sorted(self.literals, key=len, reverse=True))
            self.literal_re = re.compile(rf"(?<![^\W_])(?:{alternation})(?![^\W_])", re.IGNORECASE)
        self.final = True


class Sanitiser:
    def __init__(self, literal_hashes: dict[str, str], tlds: set[str], public_ipv4: dict[str, str], kept_emails: dict[str, str]):
        self.literal_hashes = literal_hashes
        self.emails = EmailClassifier(tlds, self.is_private_domain, kept_emails)
        self.ipv4 = Ipv4Classifier(public_ipv4)
        self.plan = Plan()
        self.token_cache: dict = {}

    def is_private_domain(self, domain: str) -> bool:
        labels = domain.casefold().split(".")
        return any(
            self.literal_hashes.get(literal_hash(".".join(labels[i:]))) == "domain" for i in range(len(labels) - 1)
        )

    # Pass 1: learn every replacement from the full history.
    def learn(self, text: str, extra_names: Iterable[str] = ()) -> None:
        for folded, category in find_literals(text, self.literal_hashes, self.token_cache).items():
            self.plan.add_literal(folded, category)
        for name in extra_names:
            self.plan.add_literal(name.casefold(), "name")
        for m in EMAIL.finditer(text):
            verdict = self.emails.classify(m.group(1), m.group(2))
            self.plan.counts[f"email:{verdict}"] += 1
            if verdict == "replace":
                self.plan.found_emails.add(m.group(0).casefold())
        for m in IPV4.finditer(text):
            verdict = self.ipv4.classify(m.group(1), text[max(0, m.start() - 12) : m.start()])
            self.plan.counts[f"ipv4:{verdict}"] += 1
            if verdict == "replace":
                self.plan.found_ipv4.add(m.group(1))

    def _armor_leaks(self, decoded: str) -> bool:
        if not decoded:
            return False
        if self.scan(decoded):
            return True
        return self.plan.literal_re is not None and self.plan.literal_re.search(decoded) is not None

    # Pass 2: apply. Order: encoded blocks, secrets, e-mail, IPv4, literals.
    def clean(self, text: str) -> str:
        if not self.plan.final:
            self.plan.finalize()
        if "-----BEGIN " in text:
            text = ARMOR.sub(
                lambda m: ARMOR_NOTICE.format(kind=m.group(1).lower())
                if self._armor_leaks(armor_text(m.group(2)))
                else m.group(0),
                text,
            )
        for value, placeholder in self.plan.secrets.items():
            text = text.replace(value, placeholder)
        if self.plan.emails:
            text = EMAIL.sub(lambda m: self.plan.emails.get(m.group(0).casefold(), m.group(0)), text)
        if self.plan.ipv4:
            text = IPV4.sub(
                lambda m: self.plan.ipv4.get(m.group(1), m.group(1))
                if self.ipv4.classify(m.group(1), text[max(0, m.start() - 12) : m.start()]) == "replace"
                else m.group(1),
                text,
            )
        if self.plan.literal_re is not None:
            text = self.plan.literal_re.sub(lambda m: self.plan.literals[m.group(0).casefold()], text)
        return text

    def clean_bytes(self, data: bytes) -> bytes:
        if is_binary(data):
            return strip_image_metadata(data)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return data
        cleaned = self.clean(text)
        return data if cleaned == text else cleaned.encode("utf-8")

    # Scan: what the gate counts on the rewritten history.
    def scan(self, text: str) -> collections.Counter:
        counts: collections.Counter = collections.Counter()
        for m in EMAIL.finditer(text):
            if self.emails.classify(m.group(1), m.group(2)) == "replace":
                counts["email"] += 1
        for m in IPV4.finditer(text):
            if self.ipv4.classify(m.group(1), text[max(0, m.start() - 12) : m.start()]) == "replace":
                counts["ipv4"] += 1
        pattern = _literal_counter(find_literals(text, self.literal_hashes, self.token_cache))
        if pattern is not None:
            for m in pattern[0].finditer(text):
                counts[f"literal:{pattern[1][m.group(0).casefold()]}"] += 1
        if "-----BEGIN " in text:
            for m in ARMOR.finditer(text):
                if self.scan(armor_text(m.group(2))):
                    counts["encoded"] += 1
        return counts


def _literal_counter(found: dict[str, str]):
    if not found:
        return None
    alternation = "|".join(re.escape(k) for k in sorted(found, key=len, reverse=True))
    return re.compile(rf"(?<![^\W_])(?:{alternation})(?![^\W_])", re.IGNORECASE), found


def is_binary(data: bytes) -> bool:
    return b"\0" in data[:8000]


PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_METADATA_CHUNKS = {b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME"}
JPEG_METADATA_MARKERS = {0xE1, 0xED, 0xFE}  # APP1 (Exif, XMP), APP13 (IPTC), COM


def image_metadata(data: bytes) -> list[str]:
    """Names of the metadata blocks an image carries (chunk or marker names)."""
    return [name for name, _, _ in _image_blocks(data) if name]


def strip_image_metadata(data: bytes) -> bytes:
    """Drop text, EXIF, XMP, IPTC, comment and time blocks; pixels are unchanged."""
    blocks = _image_blocks(data)
    if not any(name for name, _, _ in blocks):
        return data
    out = bytearray()
    for name, start, end in blocks:
        if not name:
            out += data[start:end]
    return bytes(out)


def _image_blocks(data: bytes) -> list[tuple[str, int, int]]:
    """Split an image into (metadata name or '', start, end) spans covering all bytes."""
    if data.startswith(PNG_SIGNATURE):
        spans: list[tuple[str, int, int]] = [("", 0, 8)]
        i = 8
        while i + 8 <= len(data):
            (length,) = struct.unpack(">I", data[i : i + 4])
            kind = data[i + 4 : i + 8]
            end = i + 12 + length
            if end > len(data):
                return [("", 0, len(data))]
            spans.append((kind.decode("latin-1") if kind in PNG_METADATA_CHUNKS else "", i, end))
            i = end
            if kind == b"IEND":
                break
        if i < len(data):
            spans.append(("", i, len(data)))
        return spans
    if data.startswith(b"\xff\xd8"):
        spans = [("", 0, 2)]
        i = 2
        while i + 4 <= len(data) and data[i] == 0xFF:
            marker = data[i + 1]
            if marker == 0xDA:  # start of scan: the rest is image data
                break
            (length,) = struct.unpack(">H", data[i + 2 : i + 4])
            end = i + 2 + length
            if end > len(data):
                return [("", 0, len(data))]
            name = ""
            if marker in JPEG_METADATA_MARKERS:
                name = {0xE1: "APP1", 0xED: "APP13", 0xFE: "COM"}[marker]
            spans.append((name, i, end))
            i = end
        spans.append(("", i, len(data)))
        return spans
    return [("", 0, len(data))]


# Top-level directories of a checkout that hold repository content although
# they start with a dot. Every other top-level dot directory is git's own or a
# CI job's (.ci-venv, .ci-collections, ...), never content.
CONTENT_DOT_DIRS = frozenset({".github", ".gitlab"})


def checkout_files(root):
    """Content files of a checkout, as root-relative POSIX paths.

    A walk rather than `git ls-files`: the CI test images carry no git.
    """
    root = pathlib.Path(root)
    found = []
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        top = rel.parts[0]
        if top.startswith(".") and top not in CONTENT_DOT_DIRS and len(rel.parts) > 1:
            continue
        if path.is_file() and not path.is_symlink():
            found.append(rel.as_posix())
    return sorted(found)
