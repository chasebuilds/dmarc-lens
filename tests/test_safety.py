import io
import zipfile

import pytest

from dmarc_lens.analysis import load_reports
from dmarc_lens.generate import write_fixtures
from dmarc_lens.ingest import (
    Limits,
    is_absolute_anywhere,
    load_bytes,
    load_inputs,
    safe_member_name,
)
from dmarc_lens.safexml import MalformedXMLError, UnsafeXMLError, safe_fromstring

from .conftest import gz_bytes, report_xml, zip_bytes

SMALL_BOMB = 6 * 1024 * 1024
SMALL_LIMITS = Limits(max_member_bytes=4 * 1024 * 1024, ratio_floor_bytes=512 * 1024)


@pytest.fixture(scope="module")
def fixtures(tmp_path_factory):
    return write_fixtures(tmp_path_factory.mktemp("fixtures"), bomb_bytes=SMALL_BOMB)


def _kinds(issues):
    return [i.kind for i in issues]


def test_billion_laughs_refused(fixtures):
    with pytest.raises(UnsafeXMLError, match="DOCTYPE"):
        safe_fromstring(fixtures["billion_laughs"].read_bytes())
    reports, issues = load_reports([fixtures["billion_laughs"]])
    assert reports == [] and _kinds(issues) == ["unsafe-xml"]


def test_xxe_refused(fixtures):
    with pytest.raises(UnsafeXMLError):
        safe_fromstring(fixtures["xxe"].read_bytes())


def test_internal_entity_without_doctype_is_malformed():
    with pytest.raises(MalformedXMLError):
        safe_fromstring(b"<feedback>&undefined;</feedback>")


def test_xml_size_limit():
    with pytest.raises(UnsafeXMLError, match="limit"):
        safe_fromstring(b"<a>" + b" " * 100 + b"</a>", max_bytes=50)


def test_zip_bomb_stopped_by_declared_size(fixtures):
    payloads, issues = load_inputs([fixtures["zip_bomb"]], SMALL_LIMITS)
    assert payloads == []
    assert _kinds(issues) == ["limit"] and "declares" in issues[0].message


def test_zip_bomb_stopped_by_ratio_while_streaming(fixtures):
    # Declared size allowed, so the streaming ratio check has to catch it.
    limits = Limits(max_member_bytes=64 * 1024 * 1024, ratio_floor_bytes=512 * 1024,
                    max_ratio=100)
    payloads, issues = load_inputs([fixtures["zip_bomb"]], limits)
    assert payloads == []
    assert "expands more than" in issues[0].message


def test_gzip_bomb_stopped(fixtures):
    payloads, issues = load_inputs([fixtures["gzip_bomb"]], SMALL_LIMITS)
    assert payloads == [] and _kinds(issues) == ["limit"]


def test_gzip_bomb_stopped_by_absolute_cap(fixtures):
    limits = Limits(max_member_bytes=1024 * 1024, max_ratio=10**9)
    payloads, issues = load_inputs([fixtures["gzip_bomb"]], limits)
    assert payloads == [] and "byte limit" in issues[0].message


def test_total_budget(tmp_path):
    data = report_xml()
    (tmp_path / "a.xml.gz").write_bytes(gz_bytes(data))
    (tmp_path / "b.xml.gz").write_bytes(gz_bytes(data))
    payloads, issues = load_inputs([tmp_path], Limits(max_total_bytes=len(data) + 10))
    assert len(payloads) == 1 and _kinds(issues) == ["limit"]


def test_zip_slip_members_refused_and_nothing_written(fixtures, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    before = set(fixtures["zip_slip"].parent.parent.rglob("*"))
    reports, issues = load_reports([fixtures["zip_slip"]])
    slips = [i for i in issues if i.kind == "zip-slip"]
    assert len(slips) == 5
    # The one safe member still parses.
    assert [r.report_id for r in reports] == ["slip-test-1"]
    assert set(fixtures["zip_slip"].parent.parent.rglob("*")) == before
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name,ok", [
    ("report.xml", True),
    ("dir/report.xml", True),
    ("../x.xml", False),
    ("a/../../x.xml", False),
    ("a\\..\\..\\x.xml", False),
    ("/etc/x.xml", False),
    ("C:\\x.xml", False),
    ("C:x.xml", False),
    ("\\\\host\\share\\x.xml", False),
    ("", False),
    ("a\x00.xml", False),
])
def test_safe_member_name(name, ok):
    assert safe_member_name(name) is ok


def test_absolute_checks_both_flavours():
    assert is_absolute_anywhere("/home/user/x")
    assert is_absolute_anywhere("D:\\data\\x")
    assert is_absolute_anywhere("\\\\server\\share")
    assert not is_absolute_anywhere("reports/x.xml")


def test_too_many_members():
    data = zip_bytes({f"r{i}.xml": b"<a/>" for i in range(5)})
    payloads, issues = load_bytes("many.zip", data, Limits(max_members=3))
    assert payloads == [] and "members" in issues[0].message


def test_nesting_depth_limit():
    inner = report_xml()
    for i in range(5):
        inner = zip_bytes({f"level{i}.zip" if i else "r.xml": inner})
    payloads, issues = load_bytes("deep.zip", inner, Limits(max_depth=3))
    assert payloads == [] and any("nesting" in i.message for i in issues)


def test_corrupt_gzip_and_zip_reported():
    _, issues = load_bytes("bad.xml.gz", b"\x1f\x8b\x08\x00garbage")
    assert _kinds(issues) == ["corrupt"]
    _, issues = load_bytes("bad.zip", b"PK\x03\x04garbage")
    assert _kinds(issues) == ["corrupt"]


def test_encrypted_member_skipped():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("r.xml", report_xml())
    raw = bytearray(buf.getvalue())
    # Set the encryption bit in the central directory entry.
    cd = raw.rfind(b"PK\x01\x02")
    raw[cd + 8] |= 0x1
    payloads, issues = load_bytes("enc.zip", bytes(raw))
    assert payloads == [] and issues[0].message == "encrypted member"


def test_malformed_xml_reported(fixtures):
    reports, issues = load_reports([fixtures["malformed"]])
    assert reports == [] and _kinds(issues) == ["malformed-xml"]


def test_symlinks_not_followed(tmp_path):
    target = tmp_path / "real.xml"
    target.write_bytes(report_xml())
    link = tmp_path / "link.xml"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted here")
    payloads, _ = load_inputs([tmp_path])
    assert [p.source for p in payloads] == [f"{tmp_path.name}/real.xml"]
