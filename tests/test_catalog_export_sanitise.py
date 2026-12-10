"""Tests for the export classifier and rewrite (docs/decisions/0013).

Synthetic values only: reserved example names, documentation addresses and
made-up words. No real identity, host, address or key appears here.
"""
import base64
import importlib.util
import pathlib
import struct
import sys
import zlib

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "catalog_export_sanitise",
    pathlib.Path(__file__).resolve().parents[1] / "scripts" / "catalog_export_sanitise.py",
)
san = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = san  # dataclasses resolve their module by name
_SPEC.loader.exec_module(san)

TLDS = {"com", "org", "net", "dev", "io"}
LITERALS = {
    san.literal_hash("zorblat.org"): "domain",
    san.literal_hash("quuxhost7"): "host",
    san.literal_hash("wibblenet"): "network",
    san.literal_hash("zorblat"): "domain-label",
}
PUBLIC_IPV4 = {"1.1.1.1": "public resolver documented in a guide"}


def mail(local, domain="mailhost.com"):
    return "@".join((local, domain))


# Values the export replaces are put together at run time. Written out, the export job would replace them in the
# public copy of this file and the tests there would check nothing (test_export_job_config holds this).
PERSONAL = mail("first.last")
PUBLIC_A, PUBLIC_B = (".".join(("45", "33", "12", last)) for last in "89")


def sanitiser(kept_emails=None):
    return san.Sanitiser(LITERALS, TLDS, PUBLIC_IPV4, kept_emails or {})


def learned(text, **kw):
    s = sanitiser(**kw)
    s.learn(text)
    return s


def test_literal_hash_is_salted_and_case_folded():
    assert san.literal_hash("Zorblat.ORG") == san.literal_hash("zorblat.org")
    import hashlib

    assert san.literal_hash("x") != hashlib.sha256(b"x").hexdigest()


def test_listed_domain_and_its_subdomains_are_replaced():
    text = "see https://git.zorblat.org/a and zorblat.org"
    s = learned(text)
    out = s.clean(text)
    assert "zorblat" not in out
    assert "git.private-01.invalid" in out and out.count("private-01.invalid") == 2


def test_escaped_domains_and_bare_labels_share_the_domain_placeholder():
    text = r'zorblat.org in docs; re.compile(r"https://git\.zorblat\.org/x"); ZorBlat/infra'
    out = learned(text).clean(text)
    assert "zorblat" not in out.lower()
    assert r"git\.private-01\.invalid/x" in out and "private_01/infra" in out


def test_placeholders_do_not_depend_on_the_order_values_were_seen():
    a, b = f"x quuxhost7 wibblenet {PUBLIC_A} {PUBLIC_B}", f"y {PUBLIC_B} wibblenet {PUBLIC_A} quuxhost7"
    sa, sb = learned(a), learned(b)
    sa.clean(""), sb.clean("")
    assert sa.plan.literals == sb.plan.literals and sa.plan.ipv4 == sb.plan.ipv4


def test_host_and_network_names_are_replaced_as_whole_words_only():
    text = "ssh quuxhost7; nmcli con up WibbleNet; quuxhost77 stays"
    out = learned(text).clean(text)
    assert "host_01" in out and "network_01" in out
    assert "quuxhost77 stays" in out


def test_extra_names_from_identities_are_replaced():
    text = "Reviewed by Plonkett on seat-plonkett"
    s = sanitiser()
    s.learn(text, extra_names=["Plonkett"])
    out = s.clean(text)
    assert "lonkett" not in out and out.count("name_01") == 2


@pytest.mark.parametrize(
    ("address", "verdict"),
    (
        (mail("ops", "zorblat.org"), "replace"),
        (mail("ops", "git.zorblat.org"), "replace"),
        ("someone@example.org", "synthetic"),
        ("someone@host.example", "synthetic"),
        ("someone@corp.invalid", "synthetic"),
        ("getty@tty1.service", "code"),
        ("noreply@vendor.com", "service"),
        ("renovate[bot]@vendor.com", "service"),
        (mail("123+handle", "users.noreply.github.com"), "replace"),
        (PERSONAL, "replace"),
    ),
)
def test_email_classification(address, verdict):
    local, domain = address.rsplit("@", 1)
    assert sanitiser().emails.classify(local, domain) == verdict


def test_a_classified_email_is_kept_by_its_hash_only():
    kept = {san.literal_hash(mail("author", "upstream.dev")): "upstream licence notice, published by its author"}
    assert sanitiser(kept).emails.classify("author", "upstream.dev") == "classified"


def test_personal_emails_are_replaced_consistently():
    text = f"a {PERSONAL} b {mail('First.Last')} c {mail('other')}"
    out = learned(text).clean(text)
    assert "mailhost" not in out
    first = learned(text).plan
    first.finalize()
    same = first.emails[PERSONAL]
    assert out.count(same) == 2 and len(set(first.emails.values())) == 2


@pytest.mark.parametrize(
    ("text", "verdict"),
    (
        ("addr 10.1.2.3", "non-public"),
        ("addr 100.64.0.9", "non-public"),
        ("addr 203.0.113.7", "documentation"),
        ("addr 1.1.1.1", "public-service"),
        ("pkg==4.5.6.7", "version"),
        ("version 4.5.6.7", "version"),
        ('version = "4.5.6.7"', "version"),
        ('"pkg": "1:4.5.6.7"', "version"),
        ("Agent/145.0.7.9 Safe", "version"),
        ("mdns 224.0.0.251:5353", "non-public"),
        (f"addr {PUBLIC_A}", "replace"),
        ("addr 999.1.1.1", "not-an-address"),
    ),
)
def test_ipv4_classification(text, verdict):
    m = san.IPV4.search(text)
    assert sanitiser().ipv4.classify(m.group(1), text[: m.start()]) == verdict


def test_dotted_longer_versions_are_not_addresses():
    assert san.IPV4.search("release 1.2.3.4.5") is None
    assert san.IPV4.search("tool v4.5.6.7") is None
    for debian_version in ("4.5.6.7-1ubuntu2", "4.5.6.7+ds-1", "45.33.12.8~deb13u1"):
        assert san.IPV4.search(debian_version) is None


def test_public_addresses_become_documentation_addresses():
    text = f"home {PUBLIC_A} exit {PUBLIC_B} dns 1.1.1.1 lan 10.0.0.2 again {PUBLIC_A}"
    out = learned(text).clean(text)
    assert "45.33" not in out
    words = out.split()
    home, exit_, again = words[1], words[3], words[-1]
    assert home == again != exit_ and {home, exit_} == {"203.0.113.1", "203.0.113.2"}
    assert "1.1.1.1" in out and "10.0.0.2" in out


def test_unclassified_secret_becomes_a_low_entropy_placeholder_of_the_same_length():
    s = sanitiser()
    # Built at run time and under a neutral key, so the tree scan sees no secret shape.
    synthetic = "".join(("Zq8Wn2", "Lp5Rt7Yx"))
    s.plan.add_secret(synthetic)
    out = s.clean(f'word = "{synthetic}"')
    assert out == f'word = "{san.placeholder_secret(14)}"' and len(san.placeholder_secret(14)) == 14


def test_scan_counts_only_and_reads_zero_after_clean():
    text = f"x {PERSONAL} {PUBLIC_A} quuxhost7 zorblat.org"
    s = learned(text)
    before = s.scan(text)
    assert before == {"email": 1, "ipv4": 1, "literal:host": 1, "literal:domain": 1}
    assert all(isinstance(v, int) for v in before.values())
    assert not s.scan(s.clean(text))


def test_load_literals_rejects_values_and_empty_lists(tmp_path):
    good = tmp_path / "l.tsv"
    good.write_text(f"# c\nhost\t{san.literal_hash('quuxhost7')}\n")
    assert san.load_literals(good) == {san.literal_hash("quuxhost7"): "host"}
    bad = tmp_path / "b.tsv"
    bad.write_text("host\tquuxhost7\n")
    with pytest.raises(ValueError):
        san.load_literals(bad)
    empty = tmp_path / "e.tsv"
    empty.write_text("# none\n")
    with pytest.raises(ValueError):
        san.load_literals(empty)


def test_reasoned_lists_need_a_written_reason(tmp_path):
    f = tmp_path / "r.tsv"
    f.write_text("1.1.1.1\tok\n")
    with pytest.raises(ValueError):
        san.load_reasoned(f, "address")


def _png(*chunks):
    out = bytearray(san.PNG_SIGNATURE)
    for kind, body in chunks:
        out += struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    return bytes(out)


def test_png_text_and_time_chunks_are_stripped_and_pixels_kept():
    ihdr = (b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
    idat = (b"IDAT", zlib.compress(b"\0\0"))
    png = _png(ihdr, (b"tEXt", b"Author\0someone"), (b"tIME", b"\0" * 7), idat, (b"IEND", b""))
    assert san.image_metadata(png) == ["tEXt", "tIME"]
    clean = san.strip_image_metadata(png)
    assert san.image_metadata(clean) == []
    assert clean == _png(ihdr, idat, (b"IEND", b""))


def test_jpeg_exif_and_comment_are_stripped():
    app0 = b"\xff\xe0" + struct.pack(">H", 6) + b"JFIF"
    app1 = b"\xff\xe1" + struct.pack(">H", 8) + b"Exif\0\0"
    com = b"\xff\xfe" + struct.pack(">H", 5) + b"hey"
    scan = b"\xff\xda" + struct.pack(">H", 4) + b"\0\0" + b"\x12\x34\xff\xd9"
    jpg = b"\xff\xd8" + app0 + app1 + com + scan
    assert san.image_metadata(jpg) == ["APP1", "COM"]
    assert san.strip_image_metadata(jpg) == b"\xff\xd8" + app0 + scan


def test_clean_bytes_leaves_clean_text_and_unknown_binaries_untouched():
    s = sanitiser()
    assert s.clean_bytes(b"plain text\n") == b"plain text\n"
    blob = b"\0\1\2 zorblat.org"
    assert s.clean_bytes(blob) == blob


def _armor(kind, payload):
    body = base64.b64encode(payload).decode()
    return f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----"


def test_an_armored_block_naming_a_private_publisher_is_replaced_by_a_notice():
    leaky = _armor("CERTIFICATE", b"\x30\x82\x01\x0aO=Zorblat.org Signing\x02\x01")
    clean = _armor("CERTIFICATE", b"\x30\x82\x01\x0aO=Example Signing\x02\x01")
    text = f"a\n{leaky}\nb\n{clean}\n"
    s = learned(text)
    assert s.scan(text)["encoded"] == 1
    out = s.clean(text)
    assert "REMOVED BY THE CATALOG EXPORT" in out and "encoded certificate" in out
    assert clean in out and leaky not in out
    assert not s.scan(out)


def test_armor_text_ignores_headers_checksums_and_non_base64():
    body = "Version: Test\n\n" + base64.b64encode(b"\x99\x01uid Someone <a@example.org>").decode() + "\n=abcd\n"
    assert "Someone <a@example.org>" in san.armor_text(body)
    assert san.armor_text("not base64 at all!!") == ""


def test_placeholders_of_identifiers_stay_valid_python():
    import ast
    text = "quuxhost7 = 1\nzorblat_responsive: bool = quuxhost7 == 1\n"
    out = learned(text).clean(text)
    ast.parse(out)
    assert "quuxhost7" not in out and "zorblat" not in out


def test_checkout_files_skip_git_and_ci_state_but_keep_content_dot_dirs(tmp_path):
    for rel in (".git/config", ".ci-venv/lib/x.py", ".gitlab/ci.yml", ".gitlab-ci.yml", "tests/a.py"):
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x")
    assert san.checkout_files(tmp_path) == [".gitlab-ci.yml", ".gitlab/ci.yml", "tests/a.py"]
