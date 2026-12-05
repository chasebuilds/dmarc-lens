"""Synthetic DMARC aggregate reports with ground truth, plus malicious fixtures.

Everything here is invented: reporting orgs are "Mailbox Provider A" and so on,
policy domains are example.com and example.net, and every source address comes
from the documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and
2001:db8::/32. The generator is written independently of the analyzer's
alignment code (it uses a fixed two-label organizational domain rule that is
correct for the names it emits), but one author wrote both.
"""

from __future__ import annotations

import gzip
import io
import ipaddress
import json
import random
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from email.utils import format_datetime
from pathlib import Path

START = datetime(2026, 10, 1, tzinfo=UTC)
NS_9990 = "urn:ietf:params:xml:ns:dmarc-2.0"

REPORTERS = [
    {"name": "Mailbox Provider A", "slug": "provider-a", "fmt": "gz", "schema": "rfc7489",
     "share": 0.45, "reasons": True},
    {"name": "Mailbox Provider B", "slug": "provider-b", "fmt": "zip", "schema": "rfc7489",
     "share": 0.30, "reasons": False},
    {"name": "Mailbox Provider C", "slug": "provider-c", "fmt": "eml", "schema": "rfc9990",
     "share": 0.15, "reasons": True},
    {"name": "Mailbox Provider D", "slug": "provider-d", "fmt": "xml", "schema": "rfc7489",
     "share": 0.10, "reasons": False},
]

# name, p, pct, misconfigured share of legitimate volume, expected advisor verdict
SCENARIOS = [
    ("broken_none", "none", 100, 0.08, "hold"),
    ("almost_none", "none", 100, 0.01, "advance_to_quarantine_pct25"),
    ("clean_quarantine_pct25", "quarantine", 25, 0.002, "advance_to_quarantine"),
    ("clean_quarantine", "quarantine", 100, 0.0003, "advance_to_reject"),
    ("stuck_quarantine_pct25", "quarantine", 25, 0.03, "hold"),
]
DOMAINS = [
    # domain, base legitimate messages per day, adkim, aspf
    ("example.com", 2500, "r", "r"),
    ("example.net", 1200, "s", "s"),
]

ALIGNED, MISCONF, FWD, SPOOF = (
    "aligned_legitimate", "misconfigured_legitimate", "likely_forwarding", "likely_spoofing",
)


def _org(d: str) -> str:
    return ".".join(d.split(".")[-2:])


def _aligns(a: str, f: str, mode: str) -> bool:
    return a == f if mode == "s" else _org(a) == _org(f)


@dataclass
class Sender:
    key: str
    ips: list[str]
    truth: str
    listed: str | None = None


def _ips(net: str, first: int, n: int) -> list[str]:
    base = ipaddress.ip_network(net)
    return [str(base[first + i]) for i in range(n)]


def _senders(domain: str, seed: int) -> dict[str, Sender]:
    com = domain == "example.com"
    return {
        "gateway": Sender("gateway", [*_ips("192.0.2.0/24", 10 if com else 20, 3),
                                      "2001:db8:1::25" if com else "2001:db8:1::26"],
                          ALIGNED, "Corporate mail gateway"),
        "esp": Sender("esp", _ips("198.51.100.0/24", 10, 4), ALIGNED, "Newsletter service (ESP)"),
        "helpdesk": Sender("helpdesk", _ips("198.51.100.0/24", 40, 2),
                           ALIGNED if com else MISCONF, "Helpdesk platform"),
        "crm": Sender("crm", _ips("198.51.100.0/24", 130, 3), MISCONF,
                      "CRM platform" if seed % 2 == 0 else None),
        "billing": Sender("billing", _ips("192.0.2.0/24", 70, 2), MISCONF, "Billing system"),
        "forwarder": Sender("forwarder", _ips("203.0.113.0/24", 20, 6), FWD),
        "srs_forwarder": Sender("srs_forwarder", _ips("203.0.113.0/24", 40, 2), FWD),
        "mailing_list": Sender("mailing_list", _ips("203.0.113.0/24", 60, 2), FWD),
        "spoofer": Sender("spoofer", _ips("203.0.113.0/24", 150, 40)
                          + [f"2001:db8:bad::{i:x}" for i in range(1, 9)], SPOOF),
        "spoofer_own_spf": Sender("spoofer_own_spf", _ips("203.0.113.0/24", 220, 4), SPOOF),
    }


def sender_map_text(seed: int) -> str:
    lines = ["# Synthetic sender map for dmarc-lens demo data (documentation ranges only)."]
    seen = set()
    for dom, *_ in DOMAINS:
        for s in _senders(dom, seed).values():
            if not s.listed:
                continue
            for ip in s.ips:
                net = f"{ip}/{128 if ':' in ip else 32}"
                if net not in seen:
                    seen.add(net)
                    lines.append(f"{net:<24}{s.listed}")
    return "\n".join(lines) + "\n"


def _auth(kind: str, domain: str, rng: random.Random):
    """Return header_from, envelope_from, dkim [(d, sel, res)], spf [(d, scope, res)], reasons."""
    hf = domain
    if kind == "gateway":
        return hf, hf, [(hf, "s1", "pass")], [(hf, "mfrom", "pass")], []
    if kind == "esp":
        hf = f"news.{domain}" if domain == "example.com" else domain
        return (hf, "bounce.esp-one.example", [(domain, "esp1", "pass")],
                [("bounce.esp-one.example", "mfrom", "pass")], [])
    if kind == "helpdesk":
        sub = f"support.{domain}"
        return hf, sub, [(sub, "hd", "pass")], [(sub, "mfrom", "pass")], []
    if kind == "crm":
        return (hf, "crm-vendor.example", [("crm-vendor.example", "crm", "pass")],
                [("crm-vendor.example", "mfrom", "pass")], [])
    if kind == "billing":
        return hf, hf, [], [(hf, "mfrom", rng.choice(["softfail", "fail"]))], []
    if kind == "forwarder":
        reasons = [("forwarded", "arc=pass" if rng.random() < 0.3 else "")]
        return (hf, hf, [(hf, "s1", "pass")],
                [(hf, "mfrom", rng.choice(["fail", "softfail", "none"]))], reasons)
    if kind == "srs_forwarder":
        return (hf, "srs.relay-host.example", [(hf, "s1", "pass")],
                [("srs.relay-host.example", "mfrom", "pass")], [("forwarded", "")])
    if kind == "mailing_list":
        return (hf, "lists.community.example",
                [(hf, "s1", "fail"), ("lists.community.example", "ml", "pass")],
                [("lists.community.example", "mfrom", "pass")], [("mailing_list", "")])
    if kind == "spoofer":
        dkim = [(hf, "s1", "fail")] if rng.random() < 0.3 else []
        spf = rng.choice([[(hf, "mfrom", "fail")], [(hf, "mfrom", "softfail")],
                          [(f"mx{rng.randint(1, 99)}.bulk-sender.example", "mfrom", "none")]])
        return hf, spf[0][0], dkim, spf, []
    if kind == "spoofer_own_spf":
        own = f"promo{rng.randint(1, 9)}.cheap-offers.example"
        return hf, own, [], [(own, "mfrom", "pass")], []
    raise ValueError(kind)


def _jitter(x: float, rng: random.Random) -> int:
    """Noisy count around x; small expectations become occasional single messages."""
    if x < 5:
        return sum(1 for _ in range(10) if rng.random() < x / 10)
    return max(0, round(x * rng.uniform(0.85, 1.15)))


def _volumes(base: int, mis_share: float, com: bool, rng: random.Random) -> dict[str, int]:
    mis = base * mis_share / (1 - mis_share)
    mis_split = {"crm": 0.5, "billing": 0.5} if com else {"crm": 0.3, "billing": 0.3,
                                                          "helpdesk": 0.4}
    v = {
        "gateway": _jitter(base * (0.70 if com else 0.72), rng),
        "esp": _jitter(base * (0.25 if com else 0.28), rng),
        "helpdesk": _jitter(base * 0.05, rng) if com else 0,
        "forwarder": _jitter(base * 0.010, rng),
        "srs_forwarder": _jitter(base * 0.003, rng),
        "mailing_list": _jitter(base * 0.002, rng),
        "spoofer": _jitter(base * rng.choice([0.0, 0.02, 0.05, 0.3]), rng),
        "spoofer_own_spf": rng.choice([0, 0, 0, 0, 1, 2]),
    }
    for kind, frac in mis_split.items():
        v[kind] = _jitter(mis * frac, rng)
    return v


def _split(total: int, parts: int, rng: random.Random) -> list[int]:
    if total <= 0:
        return [0] * parts
    weights = [rng.random() + 0.2 for _ in range(parts)]
    s = sum(weights)
    out = [int(total * w / s) for w in weights]
    out[rng.randrange(parts)] += total - sum(out)
    return out


def _sub(parent: ET.Element, tag: str, text: str | None = None) -> ET.Element:
    el = ET.SubElement(parent, tag)
    if text is not None:
        el.text = text
    return el


def _report_xml(rep: dict, policy: dict, records: list[dict]) -> bytes:
    is9990 = rep["schema"] == "rfc9990"
    root = ET.Element("feedback")
    if is9990:
        root.set("xmlns", NS_9990)
    _sub(root, "version", "1.0")
    md = _sub(root, "report_metadata")
    _sub(md, "org_name", rep["name"])
    _sub(md, "email", f"noreply-dmarc@{rep['slug']}.example.com")
    _sub(md, "report_id", rep["report_id"])
    dr = _sub(md, "date_range")
    _sub(dr, "begin", str(rep["begin"]))
    _sub(dr, "end", str(rep["end"]))
    pp = _sub(root, "policy_published")
    _sub(pp, "domain", policy["domain"])
    if is9990:
        _sub(pp, "discovery_method", "psl")
    _sub(pp, "adkim", policy["adkim"])
    _sub(pp, "aspf", policy["aspf"])
    _sub(pp, "p", policy["p"])
    _sub(pp, "sp", policy["p"])
    if is9990:
        _sub(pp, "np", policy["p"])
        _sub(pp, "testing", "n")
    else:
        _sub(pp, "pct", str(policy["pct"]))
    _sub(pp, "fo", "0")
    for r in records:
        rec = _sub(root, "record")
        row = _sub(rec, "row")
        _sub(row, "source_ip", r["ip"])
        _sub(row, "count", str(r["count"]))
        pe = _sub(row, "policy_evaluated")
        _sub(pe, "disposition", r["disposition"])
        _sub(pe, "dkim", r["dkim_eval"])
        _sub(pe, "spf", r["spf_eval"])
        for rtype, comment in r["reasons"]:
            reason = _sub(pe, "reason")
            _sub(reason, "type", rtype)
            if comment:
                _sub(reason, "comment", comment)
        ids = _sub(rec, "identifiers")
        if r["envelope_to"]:
            _sub(ids, "envelope_to", r["envelope_to"])
        _sub(ids, "envelope_from", r["envelope_from"])
        _sub(ids, "header_from", r["header_from"])
        ar = _sub(rec, "auth_results")
        for d, sel, res in r["dkim"]:
            dk = _sub(ar, "dkim")
            _sub(dk, "domain", d)
            _sub(dk, "selector", sel)
            _sub(dk, "result", res)
        for d, scope, res in r["spf"]:
            sp = _sub(ar, "spf")
            _sub(sp, "domain", d)
            _sub(sp, "scope", scope)
            _sub(sp, "result", res)
    ET.indent(root)
    return b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="utf-8")


def _gz(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def _zip(members: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members:
            zf.writestr(zipfile.ZipInfo(name, date_time=(2026, 10, 1, 0, 0, 0)), data,
                        compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def _eml(rep: dict, domain: str, filename: str, attachment: bytes, when: datetime) -> bytes:
    msg = EmailMessage()
    msg["From"] = f"{rep['name']} <noreply-dmarc@{rep['slug']}.example.com>"
    msg["To"] = f"dmarc-rua@{domain}"
    msg["Subject"] = (f"Report Domain: {domain} Submitter: {rep['slug']}.example.com "
                      f"Report-ID: {rep['report_id']}")
    msg["Date"] = format_datetime(when)
    msg["Message-ID"] = f"<{rep['report_id']}@{rep['slug']}.example.com>"
    msg.set_content("This is a synthetic DMARC aggregate report generated by dmarc-lens.\n")
    msg.add_attachment(attachment, maintype="application", subtype="gzip", filename=filename)
    msg.set_boundary(f"==dmarc-lens-{rep['report_id']}==")  # deterministic output
    return msg.as_bytes()


def generate(out: Path, seed: int = 1, days: int = 14) -> dict:
    """Write reports/, senders.txt and ground_truth.json under out. Returns the truth dict."""
    rng = random.Random(seed)
    out = Path(out)
    rdir = out / "reports"
    rdir.mkdir(parents=True, exist_ok=True)
    truth: dict = {"seed": seed, "days": days, "synthetic": True, "records": {}, "advice": {},
                   "scenarios": {}}
    files = 0
    for di, (domain, base, adkim, aspf) in enumerate(DOMAINS):
        name, p, pct, mis_share, verdict = SCENARIOS[(seed * 2 + di) % len(SCENARIOS)]
        truth["scenarios"][domain] = name
        truth["advice"][domain] = verdict
        policy = {"domain": domain, "p": p, "pct": pct, "adkim": adkim, "aspf": aspf}
        senders = _senders(domain, seed)
        for day in range(days):
            begin_dt = START + timedelta(days=day)
            begin = int(begin_dt.timestamp())
            vols = _volumes(base, mis_share, domain == "example.com", rng)
            per_rep: list[list[dict]] = [[] for _ in REPORTERS]
            for kind, total in vols.items():
                if total <= 0:
                    continue
                shares = _split(total, len(REPORTERS), rng)
                for ri, rep_total in enumerate(shares):
                    if rep_total <= 0:
                        continue
                    s = senders[kind]
                    ips = rng.sample(s.ips, k=min(len(s.ips), max(1, rep_total // 150 + 1)))
                    for ip, count in zip(ips, _split(rep_total, len(ips), rng), strict=True):
                        if count <= 0:
                            continue
                        per_rep[ri].append(_make_record(kind, s, ip, count, domain, policy,
                                                        REPORTERS[ri], rng))
            for ri, recs in enumerate(per_rep):
                if not recs:
                    continue
                rep = dict(REPORTERS[ri])
                rep["report_id"] = f"{rep['slug']}-{domain}-{begin_dt:%Y%m%d}-s{seed}"
                rep["begin"], rep["end"] = begin, begin + 86399
                for idx, r in enumerate(recs):
                    truth["records"][f"{rep['report_id']}#{idx}"] = r["truth"]
                xml = _report_xml(rep, policy, recs)
                stem = f"{rep['slug']}.example.com!{domain}!{begin}!{begin + 86399}"
                fmt = rep["fmt"]
                if fmt == "gz":
                    (rdir / f"{stem}.xml.gz").write_bytes(_gz(xml))
                elif fmt == "zip":
                    (rdir / f"{stem}.zip").write_bytes(_zip([(f"{stem}.xml", xml)]))
                elif fmt == "eml":
                    when = begin_dt + timedelta(days=1, hours=3)
                    (rdir / f"{stem}.eml").write_bytes(
                        _eml(rep, domain, f"{stem}.xml.gz", _gz(xml), when))
                else:
                    (rdir / f"{stem}.xml").write_bytes(xml)
                files += 1
    (out / "senders.txt").write_text(sender_map_text(seed), encoding="utf-8")
    truth["files"] = files
    (out / "ground_truth.json").write_text(json.dumps(truth, indent=1, sort_keys=True),
                                           encoding="utf-8")
    return truth


def _make_record(kind, s: Sender, ip, count, domain, policy, rep, rng) -> dict:
    hf, env_from, dkim, spf, reasons = _auth(kind, domain, rng)
    dkim_ok = any(res == "pass" and _aligns(d, hf, policy["adkim"]) for d, _, res in dkim)
    spf_ok = any(res == "pass" and _aligns(d, hf, policy["aspf"]) for d, _, res in spf)
    passed = dkim_ok or spf_ok
    rep_reasons = []
    if rep["reasons"]:
        rep_reasons = [r for r in reasons if rep["schema"] == "rfc7489" or r[0] != "forwarded"]
        if rep["schema"] == "rfc9990" and kind == "mailing_list":
            rep_reasons = [("mailing_list", "")]
        if rep["schema"] == "rfc7489" and kind == "mailing_list":
            rep_reasons = []
    if passed:
        disposition = "pass" if rep["schema"] == "rfc9990" else "none"
    elif policy["p"] == "none":
        disposition = "none"
    elif rep["schema"] == "rfc7489" and rng.uniform(0, 100) >= policy["pct"]:
        disposition = "none"
        rep_reasons = [*rep_reasons, ("sampled_out", "")]
    else:
        disposition = policy["p"]
    return {
        "ip": ip, "count": count, "disposition": disposition,
        "dkim_eval": "pass" if dkim_ok else "fail", "spf_eval": "pass" if spf_ok else "fail",
        "reasons": rep_reasons, "header_from": hf, "envelope_from": env_from,
        "envelope_to": domain if rng.random() < 0.5 else "", "dkim": dkim, "spf": spf,
        "truth": s.truth,
    }


# ---------------------------------------------------------------- malicious fixtures

BILLION_LAUGHS = b"""<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
 <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
 <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
 <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
 <!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">
 <!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">
 <!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">
]>
<feedback><report_metadata><org_name>&lol9;</org_name></report_metadata></feedback>
"""

XXE = b"""<?xml version="1.0"?>
<!DOCTYPE feedback [ <!ENTITY xxe SYSTEM "file:///etc/hostname"> ]>
<feedback><report_metadata><org_name>&xxe;</org_name></report_metadata></feedback>
"""

SLIP_NAMES = [
    "../../escaped-report.xml",
    "/var/spool/absolute-report.xml",
    "C:\\Windows\\Temp\\drive-report.xml",
    "nested/../../../up-and-out.xml",
    "\\\\server\\share\\unc-report.xml",
]


def _bomb_payload(size: int) -> bytes:
    head = b"<feedback>"
    return head + b" " * (size - len(head) - len(b"</feedback>")) + b"</feedback>"


def write_fixtures(out: Path, bomb_bytes: int = 80 * 1024 * 1024) -> dict[str, Path]:
    """Write hostile inputs that the safety layer must refuse. Returns name -> path."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    paths = {}
    paths["billion_laughs"] = out / "billion_laughs.xml"
    paths["billion_laughs"].write_bytes(BILLION_LAUGHS)
    paths["xxe"] = out / "xxe.xml"
    paths["xxe"].write_bytes(XXE)

    zpath = out / "zip_bomb.zip"
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        info = zipfile.ZipInfo("report.xml", date_time=(2026, 10, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        with zf.open(info, "w", force_zip64=True) as fh:
            payload = _bomb_payload(bomb_bytes)
            for i in range(0, len(payload), 1 << 20):
                fh.write(payload[i:i + (1 << 20)])
    paths["zip_bomb"] = zpath

    gpath = out / "gzip_bomb.xml.gz"
    with gzip.GzipFile(gpath, "wb", compresslevel=9, mtime=0) as gz:
        payload = _bomb_payload(bomb_bytes)
        for i in range(0, len(payload), 1 << 20):
            gz.write(payload[i:i + (1 << 20)])
    paths["gzip_bomb"] = gpath

    one = _report_xml(
        {"name": "Mailbox Provider A", "slug": "provider-a", "schema": "rfc7489",
         "report_id": "slip-test-1", "begin": int(START.timestamp()),
         "end": int(START.timestamp()) + 86399},
        {"domain": "example.com", "p": "none", "pct": 100, "adkim": "r", "aspf": "r"},
        [{"ip": "192.0.2.10", "count": 5, "disposition": "none", "dkim_eval": "pass",
          "spf_eval": "pass", "reasons": [], "header_from": "example.com",
          "envelope_from": "example.com", "envelope_to": "",
          "dkim": [("example.com", "s1", "pass")],
          "spf": [("example.com", "mfrom", "pass")]}],
    )
    spath = out / "zip_slip.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in SLIP_NAMES:
            zi = zipfile.ZipInfo("placeholder", date_time=(2026, 10, 1, 0, 0, 0))
            zi.filename = name  # bypass ZipInfo's own name cleanup to keep the hostile path
            zf.writestr(zi, one)
        zf.writestr(zipfile.ZipInfo("safe/report.xml", date_time=(2026, 10, 1, 0, 0, 0)), one)
    spath.write_bytes(buf.getvalue())
    paths["zip_slip"] = spath

    paths["malformed"] = out / "malformed.xml"
    paths["malformed"].write_bytes(b"<feedback><report_metadata><org_name>x</org_name>")
    return paths
