from email.message import EmailMessage

import pytest

from dmarc_lens.analysis import load_reports
from dmarc_lens.ingest import load_inputs
from dmarc_lens.parse import RFC9990_NS, ReportError, parse_report

from .conftest import gz_bytes, record_xml, report_xml, zip_bytes


def test_parse_rfc7489_report():
    rep = parse_report(report_xml(
        [record_xml(reasons=[("forwarded", "arc=pass")]), record_xml(ip="2001:db8::1", count=3)],
        p="quarantine", pct="25", adkim="s"))
    assert rep.schema == "rfc7489"
    assert rep.org_name == "Mailbox Provider A" and rep.report_id == "r-1"
    assert rep.policy.p == "quarantine" and rep.policy.pct == 25 and rep.policy.adkim == "s"
    r0, r1 = rep.records
    assert r0.reasons[0].type == "forwarded" and r0.reasons[0].comment == "arc=pass"
    assert r0.dkim[0].domain == "example.com" and r0.dkim[0].selector == "s1"
    assert r0.spf[0].scope == "mfrom"
    assert r1.source_ip == "2001:db8::1" and r1.count == 3


def test_parse_rfc9990_namespace_and_fields():
    xml = report_xml(ns=RFC9990_NS, pct=None).replace(
        b"<fo>0</fo>", b"<fo>0</fo><np>reject</np><testing>y</testing>"
        b"<discovery_method>treewalk</discovery_method>")
    rep = parse_report(xml)
    assert rep.schema == "rfc9990"
    assert rep.policy.pct is None and rep.policy.np == "reject"
    assert rep.policy.testing == "y" and rep.policy.discovery_method == "treewalk"


def test_case_and_whitespace_normalized():
    rec = record_xml(header_from=" Example.COM. ", dkim=[("EXAMPLE.com", "PASS")])
    rep = parse_report(report_xml([rec]))
    assert rep.records[0].header_from == "example.com"
    assert rep.records[0].dkim[0].result == "pass"


@pytest.mark.parametrize("mutate,msg", [
    (lambda x: x.replace(b"<feedback>", b"<other>").replace(b"</feedback>", b"</other>"),
     "expected <feedback>"),
    (lambda x: x.replace(b"<org_name>Mailbox Provider A</org_name>", b""), "org_name"),
    (lambda x: x.replace(b"<begin>1790812800</begin>", b"<begin>soon</begin>"), "integer"),
    (lambda x: x.replace(b"<end>1790899199</end>", b"<end>1</end>"), "before begin"),
])
def test_bad_reports_raise(mutate, msg):
    with pytest.raises(ReportError, match=msg):
        parse_report(mutate(report_xml()))


def test_bad_records_skipped_with_warning():
    rep = parse_report(report_xml([
        record_xml(), record_xml(ip="not-an-ip"), record_xml(count=-4),
        record_xml().replace("<count>10</count>", "<count>ten</count>"),
    ]))
    assert len(rep.records) == 1
    assert sum("skipped" in w for w in rep.warnings) == 3


def test_report_with_no_usable_records_rejected():
    with pytest.raises(ReportError, match="no usable"):
        parse_report(report_xml([record_xml(ip="999.1.1.1")]))


def test_unknown_enums_warn_not_fail():
    rec = record_xml(dkim=[("example.com", "weird")], reasons=[("made_up", "")])
    rep = parse_report(report_xml([rec]))
    assert any("weird" in w for w in rep.warnings)
    assert any("made_up" in w for w in rep.warnings)


def test_duplicate_reports_dropped(tmp_path):
    (tmp_path / "a.xml").write_bytes(report_xml())
    (tmp_path / "b.xml").write_bytes(report_xml())
    reports, issues = load_reports([tmp_path])
    assert len(reports) == 1 and [i.kind for i in issues] == ["duplicate"]


def _eml(attachment: bytes, filename: str, subtype: str) -> bytes:
    msg = EmailMessage()
    msg["From"] = "Mailbox Provider A <noreply@provider-a.example.com>"
    msg["To"] = "dmarc-rua@example.com"
    msg["Subject"] = "Report Domain: example.com"
    msg.set_content("report attached")
    msg.add_attachment(attachment, maintype="application", subtype=subtype, filename=filename)
    return msg.as_bytes()


def test_all_input_formats(tmp_path):
    d = tmp_path / "in"
    d.mkdir()
    (d / "plain.xml").write_bytes(report_xml(report_id="x1"))
    (d / "packed.xml.gz").write_bytes(gz_bytes(report_xml(report_id="x2")))
    (d / "packed.zip").write_bytes(zip_bytes({"inner.xml": report_xml(report_id="x3")}))
    (d / "mail-gz.eml").write_bytes(_eml(gz_bytes(report_xml(report_id="x4")), "r.xml.gz", "gzip"))
    (d / "mail-zip.eml").write_bytes(
        _eml(zip_bytes({"r.xml": report_xml(report_id="x5")}), "r.zip", "zip"))
    (d / "notes.txt").write_text("ignored", encoding="utf-8")
    reports, issues = load_reports([d])
    assert sorted(r.report_id for r in reports) == ["x1", "x2", "x3", "x4", "x5"]
    assert issues == []
    sources = sorted(r.source for r in reports)
    assert "in/packed.zip!inner.xml" in sources
    assert "in/mail-gz.eml!r.xml" in sources
    # Sources are relative display names, never absolute paths.
    assert all(not s.startswith(("/", "\\")) and ":" not in s.split("!")[0] for s in sources)


def test_eml_without_attachment_reported(tmp_path):
    msg = EmailMessage()
    msg["From"] = "someone@example.com"
    msg.set_content("no report here")
    p = tmp_path / "empty.eml"
    p.write_bytes(msg.as_bytes())
    payloads, issues = load_inputs([p])
    assert payloads == [] and "no report attachment" in issues[0].message


def test_unknown_file_skipped(tmp_path):
    p = tmp_path / "x.zip"
    p.write_bytes(b"\x00\x01binary")
    payloads, issues = load_inputs([p])
    assert payloads == [] and issues[0].kind == "skipped"
