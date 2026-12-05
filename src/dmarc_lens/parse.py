"""Parse DMARC aggregate report XML into normalized records.

Follows the RFC 7489 Appendix C schema and accepts the RFC 9990 additions
(urn:ietf:params:xml:ns:dmarc-2.0 namespace, np, testing, discovery_method,
the "pass" disposition and the policy_test_mode override reason). Namespaces are
ignored so either version parses through the same path.
"""

from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET

from dmarc_lens.model import DkimAuth, PolicyPublished, Reason, Record, Report, SpfAuth
from dmarc_lens.safexml import DEFAULT_MAX_XML_BYTES, safe_fromstring

RFC9990_NS = "urn:ietf:params:xml:ns:dmarc-2.0"
DISPOSITIONS = {"none", "quarantine", "reject", "pass"}
DMARC_RESULTS = {"pass", "fail"}
DKIM_RESULTS = {"none", "pass", "fail", "policy", "neutral", "temperror", "permerror"}
SPF_RESULTS = {"none", "neutral", "pass", "fail", "softfail", "policy", "temperror", "permerror"}
OVERRIDE_TYPES = {
    "forwarded", "sampled_out", "trusted_forwarder", "mailing_list", "local_policy", "other",
    "policy_test_mode",
}


class ReportError(ValueError):
    """The XML is safe and well-formed but is not a usable aggregate report."""


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _strip_ns(root: ET.Element) -> str:
    ns = ""
    for el in root.iter():
        if isinstance(el.tag, str) and el.tag.startswith("{"):
            ns = ns or el.tag[1:].split("}", 1)[0]
            el.tag = _local(el.tag)
    return ns


def _txt(el: ET.Element | None, path: str, default: str = "") -> str:
    if el is None:
        return default
    found = el.find(path)
    if found is None or found.text is None:
        return default
    return found.text.strip()


def _req(el: ET.Element, path: str, where: str) -> str:
    value = _txt(el, path)
    if not value:
        raise ReportError(f"missing required <{path}> in {where}")
    return value


def _int(value: str, what: str) -> int:
    try:
        n = int(value.strip())
    except ValueError:
        raise ReportError(f"{what} is not an integer: {value[:40]!r}") from None
    if n < 0:
        raise ReportError(f"{what} is negative")
    return n


def norm_domain(value: str) -> str:
    d = value.strip().strip(".").lower()
    if "@" in d:
        d = d.rsplit("@", 1)[1]
    try:
        return d.encode("idna").decode("ascii") if d and not d.isascii() else d
    except UnicodeError:
        return d


def _record(rec: ET.Element, index: int, warnings: list[str]) -> Record:
    where = f"record {index}"
    row = rec.find("row")
    if row is None:
        raise ReportError(f"{where}: missing <row>")
    ip_text = _req(row, "source_ip", where)
    try:
        ip = str(ipaddress.ip_address(ip_text))
    except ValueError:
        raise ReportError(f"{where}: invalid source_ip {ip_text[:60]!r}") from None
    count = _int(_req(row, "count", where), f"{where} count")
    pe = row.find("policy_evaluated")
    if pe is None:
        raise ReportError(f"{where}: missing <policy_evaluated>")
    disposition = _txt(pe, "disposition").lower()
    if disposition not in DISPOSITIONS:
        warnings.append(f"{where}: unknown disposition {disposition!r}")
    dkim_eval = _txt(pe, "dkim").lower()
    spf_eval = _txt(pe, "spf").lower()
    for name, val in (("dkim", dkim_eval), ("spf", spf_eval)):
        if val and val not in DMARC_RESULTS:
            warnings.append(f"{where}: unknown policy_evaluated {name} result {val!r}")
    reasons = []
    for r in pe.findall("reason"):
        rtype = _txt(r, "type").lower()
        if rtype and rtype not in OVERRIDE_TYPES:
            warnings.append(f"{where}: unknown override reason {rtype!r}")
        reasons.append(Reason(rtype or "other", _txt(r, "comment")))

    ident = rec.find("identifiers")
    header_from = norm_domain(_txt(ident, "header_from"))
    if not header_from:
        warnings.append(f"{where}: no header_from, nothing can align")

    auth = rec.find("auth_results")
    dkims, spfs = [], []
    if auth is not None:
        for d in auth.findall("dkim"):
            res = _txt(d, "result").lower() or "none"
            if res not in DKIM_RESULTS:
                warnings.append(f"{where}: unknown DKIM result {res!r}")
            dkims.append(DkimAuth(norm_domain(_txt(d, "domain")), res, _txt(d, "selector"),
                                  _txt(d, "human_result")))
        for s in auth.findall("spf"):
            res = _txt(s, "result").lower() or "none"
            if res not in SPF_RESULTS:
                warnings.append(f"{where}: unknown SPF result {res!r}")
            spfs.append(SpfAuth(norm_domain(_txt(s, "domain")), res,
                                _txt(s, "scope").lower() or "mfrom"))
    return Record(
        source_ip=ip, count=count, disposition=disposition or "none",
        dkim_eval=dkim_eval, spf_eval=spf_eval, header_from=header_from,
        envelope_from=norm_domain(_txt(ident, "envelope_from")),
        envelope_to=norm_domain(_txt(ident, "envelope_to")),
        reasons=tuple(reasons), dkim=tuple(dkims), spf=tuple(spfs),
    )


def parse_report(data: bytes, source: str = "", max_bytes: int = DEFAULT_MAX_XML_BYTES) -> Report:
    root = safe_fromstring(data, max_bytes=max_bytes)
    ns = _strip_ns(root)
    if root.tag != "feedback":
        raise ReportError(f"root element is <{root.tag}>, expected <feedback>")
    meta = root.find("report_metadata")
    pol = root.find("policy_published")
    if meta is None or pol is None:
        raise ReportError("missing <report_metadata> or <policy_published>")
    dr = meta.find("date_range")
    if dr is None:
        raise ReportError("missing <date_range>")
    begin = _int(_req(dr, "begin", "date_range"), "date_range begin")
    end = _int(_req(dr, "end", "date_range"), "date_range end")
    if end < begin:
        raise ReportError("date_range end is before begin")

    pct_text = _txt(pol, "pct")
    policy = PolicyPublished(
        domain=norm_domain(_req(pol, "domain", "policy_published")),
        p=_txt(pol, "p", "none").lower(),
        sp=_txt(pol, "sp").lower(),
        np=_txt(pol, "np").lower(),
        adkim=(_txt(pol, "adkim", "r").lower() or "r")[:1],
        aspf=(_txt(pol, "aspf", "r").lower() or "r")[:1],
        pct=_int(pct_text, "pct") if pct_text else None,
        testing=_txt(pol, "testing").lower(),
        discovery_method=_txt(pol, "discovery_method").lower(),
        fo=_txt(pol, "fo"),
    )
    warnings: list[str] = []
    if policy.adkim not in {"r", "s"} or policy.aspf not in {"r", "s"}:
        warnings.append("unknown alignment mode, treated as relaxed")
    records = []
    errors = [e.text.strip() for e in meta.findall("error") if e.text and e.text.strip()]
    for i, rec in enumerate(root.findall("record")):
        try:
            records.append(_record(rec, i, warnings))
        except ReportError as exc:
            warnings.append(f"skipped {exc}")
    if not records:
        raise ReportError("report has no usable <record> elements")
    return Report(
        org_name=_req(meta, "org_name", "report_metadata"),
        email=_txt(meta, "email"),
        report_id=_req(meta, "report_id", "report_metadata"),
        begin=begin, end=end, policy=policy, records=records, source=source,
        schema="rfc9990" if ns == RFC9990_NS else "rfc7489",
        errors=errors, warnings=warnings,
    )
