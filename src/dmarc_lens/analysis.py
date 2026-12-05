"""Tie it together: load, parse, align, classify, group and advise."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

from dmarc_lens import __version__
from dmarc_lens.advisor import Advice, advise
from dmarc_lens.alignment import AlignmentResult, evaluate
from dmarc_lens.classify import CLASSES, FORWARDING, LEGITIMATE, SPOOFING, Classification, classify
from dmarc_lens.ingest import Issue, Limits, load_inputs
from dmarc_lens.model import Record, Report
from dmarc_lens.parse import ReportError, parse_report
from dmarc_lens.psl import PublicSuffixList
from dmarc_lens.safexml import MalformedXMLError, UnsafeXMLError
from dmarc_lens.senders import SenderMap, netblock


@dataclass
class Row:
    report: Report
    index: int
    record: Record
    day: date
    alignment: AlignmentResult
    cls: Classification
    sender_key: str
    sender_label: str | None
    netblock: str

    @property
    def domain(self) -> str:
        return self.report.policy.domain

    @property
    def dmarc_pass(self) -> bool:
        return self.alignment.dmarc_pass

    @property
    def reporter_pass(self) -> bool:
        return "pass" in (self.record.dkim_eval, self.record.spf_eval)


@dataclass
class Analysis:
    rows: list[Row]
    reports: list[Report]
    issues: list[Issue]
    psl_label: str
    sender_map_size: int
    window: tuple[date | None, date | None]
    advice: list[Advice] = field(default_factory=list)


def _day(ts: int) -> date:
    return datetime.fromtimestamp(ts, UTC).date()


def load_reports(paths: Iterable[Path], limits: Limits | None = None):
    payloads, issues = load_inputs(paths, limits)
    reports: list[Report] = []
    seen: set[tuple[str, str]] = set()
    lim = limits or Limits()
    for p in payloads:
        try:
            rep = parse_report(p.data, source=p.source, max_bytes=lim.max_member_bytes)
        except UnsafeXMLError as exc:
            issues.append(Issue(p.source, "unsafe-xml", str(exc)))
            continue
        except MalformedXMLError as exc:
            issues.append(Issue(p.source, "malformed-xml", str(exc)))
            continue
        except ReportError as exc:
            issues.append(Issue(p.source, "not-a-report", str(exc)))
            continue
        key = (rep.org_name, rep.report_id)
        if key in seen:
            issues.append(Issue(p.source, "duplicate", f"report {rep.report_id} already loaded"))
            continue
        seen.add(key)
        for w in rep.warnings:
            issues.append(Issue(p.source, "warning", w))
        reports.append(rep)
    return reports, issues


def analyze(
    paths: Iterable[Path],
    psl: PublicSuffixList | None = None,
    sender_map: SenderMap | None = None,
    since: date | None = None,
    until: date | None = None,
    domain: str | None = None,
    limits: Limits | None = None,
) -> Analysis:
    reports, issues = load_reports(paths, limits)
    return analyze_reports(reports, issues, psl, sender_map, since, until, domain)


def analyze_reports(reports, issues, psl=None, sender_map=None, since=None, until=None,
                    domain=None) -> Analysis:
    psl = psl or PublicSuffixList.bundled()
    sender_map = sender_map or SenderMap()
    kept, rows = [], []
    for rep in reports:
        d = _day(rep.begin)
        if (since and d < since) or (until and d > until):
            continue
        if domain and rep.policy.domain != domain.lower():
            continue
        kept.append(rep)
        for i, rec in enumerate(rep.records):
            al = evaluate(rec, rep.policy, psl)
            label = sender_map.label(rec.source_ip)
            nb = netblock(rec.source_ip)
            rows.append(Row(
                report=rep, index=i, record=rec, day=d, alignment=al,
                cls=classify(rec, rep.policy, al, label),
                sender_key=label or f"unlisted {nb}", sender_label=label, netblock=nb,
            ))
    an = Analysis(rows, kept, issues, psl.label, len(sender_map), (since, until))
    an.advice = [_advise_domain(an, dom) for dom in sorted({r.domain for r in rows})]
    return an


def _group(rows: list[Row], keyfn) -> list[dict]:
    groups: dict[str, list[Row]] = defaultdict(list)
    for r in rows:
        for k in keyfn(r):
            groups[k].append(r)
    out = []
    for key, rs in groups.items():
        vol = sum(r.record.count for r in rs)
        passed = sum(r.record.count for r in rs if r.dmarc_pass)
        by_cls: Counter = Counter()
        ev: Counter = Counter()
        ev_fail: Counter = Counter()
        for r in rs:
            by_cls[r.cls.label] += r.record.count
            ev[r.cls.evidence] += r.record.count
            if not r.dmarc_pass:
                ev_fail[r.cls.evidence] += r.record.count
        dominant = max(CLASSES, key=lambda c: (by_cls[c], -CLASSES.index(c)))
        top_ev = ev.most_common(1)[0][0] if ev else ()
        fail_ev = [e for e, _ in ev_fail.most_common(1)]
        out.append({
            "key": key,
            "volume": vol,
            "records": len(rs),
            "dmarc_pass": passed,
            "failing": vol - passed,
            "pass_rate": passed / vol if vol else 0.0,
            "classification": dominant,
            "class_volume": {c: by_cls[c] for c in CLASSES if by_cls[c]},
            "evidence": list(top_ev),
            "failing_evidence": list(fail_ev[0]) if fail_ev else [],
            "ips": len({r.record.source_ip for r in rs}),
            "netblocks": sorted({r.netblock for r in rs}),
            "dkim_domains": sorted({d.domain for r in rs for d in r.record.dkim if d.domain}),
            "header_from": sorted({r.record.header_from for r in rs if r.record.header_from}),
            "policy_domains": sorted({r.domain for r in rs}),
            "reporters": sorted({r.report.org_name for r in rs}),
            "listed": any(r.sender_label for r in rs),
            "first_day": min(r.day for r in rs).isoformat(),
            "last_day": max(r.day for r in rs).isoformat(),
        })
    out.sort(key=lambda g: (-g["volume"], g["key"]))
    return out


def senders(rows: list[Row]) -> list[dict]:
    return _group(rows, lambda r: [r.sender_key])


def by_netblock(rows: list[Row]) -> list[dict]:
    return _group(rows, lambda r: [r.netblock])


def by_dkim_domain(rows: list[Row]) -> list[dict]:
    return _group(rows, lambda r: sorted({d.domain for d in r.record.dkim if d.domain})
                  or ["(no DKIM signature)"])


def daily(rows: list[Row]) -> list[dict]:
    days: dict[date, Counter] = defaultdict(Counter)
    for r in rows:
        c = days[r.day]
        c["volume"] += r.record.count
        c[r.cls.label] += r.record.count
        if r.dmarc_pass:
            c["dmarc_pass"] += r.record.count
    return [
        {"day": d.isoformat(), "volume": c["volume"], "dmarc_pass": c["dmarc_pass"],
         "pass_rate": c["dmarc_pass"] / c["volume"] if c["volume"] else 0.0,
         **{k: c[k] for k in CLASSES}}
        for d, c in sorted(days.items())
    ]


def _why(group: dict) -> str:
    ev = group["failing_evidence"] or group["evidence"]
    return "; ".join(ev[-2:]) if ev else ""


def _advise_domain(an: Analysis, domain: str) -> Advice:
    rows = [r for r in an.rows if r.domain == domain]
    latest = max((r.report for r in rows), key=lambda rep: rep.end)
    vol = sum(r.record.count for r in rows)
    legit = [r for r in rows if r.cls.label in LEGITIMATE]
    fwd = [r for r in rows if r.cls.label == FORWARDING]
    totals = {
        "volume": vol,
        "legit_volume": sum(r.record.count for r in legit),
        "legit_failing": sum(r.record.count for r in legit if not r.dmarc_pass),
        "forwarding_volume": sum(r.record.count for r in fwd),
        "forwarding_failing": sum(r.record.count for r in fwd if not r.dmarc_pass),
        "spoofing_volume": sum(r.record.count for r in rows if r.cls.label == SPOOFING),
    }
    groups = [{**g, "why": _why(g)} for g in senders(rows)]
    pol = latest.policy
    # RFC 9990 reports carry no pct; borrow it from the newest RFC 7489 report with the same p.
    pct = pol.pct
    if pct is None:
        same_p = sorted((r.report for r in rows if r.report.policy.p == pol.p
                         and r.report.policy.pct is not None), key=lambda rep: rep.end)
        pct = same_p[-1].policy.pct if same_p else None
    return advise(domain, pol.p, pct, pol.testing, len({r.day for r in rows}), totals, groups)


def to_dict(an: Analysis) -> dict:
    rows = an.rows
    vol = sum(r.record.count for r in rows)
    passed = sum(r.record.count for r in rows if r.dmarc_pass)
    disagree = [r for r in rows if r.dmarc_pass != r.reporter_pass]
    days = sorted({r.day for r in rows})
    return {
        "tool": "dmarc-lens",
        "version": __version__,
        "heuristic_notice": (
            "Classifications are heuristics from aggregate data (no message content, no ARC "
            "headers, no live DNS). Treat them as leads to verify."
        ),
        "psl": an.psl_label,
        "sender_map_entries": an.sender_map_size,
        "window": {
            "since": an.window[0].isoformat() if an.window[0] else None,
            "until": an.window[1].isoformat() if an.window[1] else None,
            "first_day": days[0].isoformat() if days else None,
            "last_day": days[-1].isoformat() if days else None,
        },
        "summary": {
            "reports": len(an.reports),
            "records": len(rows),
            "volume": vol,
            "dmarc_pass": passed,
            "pass_rate": passed / vol if vol else 0.0,
            "class_volume": {c: sum(r.record.count for r in rows if r.cls.label == c)
                             for c in CLASSES},
            "reporters": sorted({rep.org_name for rep in an.reports}),
            "domains": sorted({rep.policy.domain for rep in an.reports}),
            "schemas": dict(Counter(rep.schema for rep in an.reports)),
            "reporter_disagreements": len(disagree),
        },
        "advice": [asdict(a) for a in an.advice],
        "senders": senders(rows),
        "netblocks": by_netblock(rows),
        "dkim_domains": by_dkim_domain(rows),
        "daily": daily(rows),
        "records": [record_dict(r) for r in rows],
        "issues": [asdict(i) for i in an.issues],
    }


def record_dict(r: Row) -> dict:
    rec = r.record
    return {
        "report_id": r.report.report_id,
        "reporter": r.report.org_name,
        "source": r.report.source,
        "index": r.index,
        "day": r.day.isoformat(),
        "policy_domain": r.domain,
        "source_ip": rec.source_ip,
        "count": rec.count,
        "sender": r.sender_key,
        "netblock": r.netblock,
        "header_from": rec.header_from,
        "envelope_from": rec.envelope_from,
        "disposition": rec.disposition,
        "reported_dkim": rec.dkim_eval,
        "reported_spf": rec.spf_eval,
        "reasons": [{"type": x.type, "comment": x.comment} for x in rec.reasons],
        "dkim": [{"domain": d.domain, "selector": d.selector, "result": d.result}
                 for d in rec.dkim],
        "spf": [{"domain": s.domain, "scope": s.scope, "result": s.result} for s in rec.spf],
        "dkim_aligned_pass": r.alignment.dkim_pass,
        "spf_aligned_pass": r.alignment.spf_pass,
        "dmarc_pass": r.dmarc_pass,
        "classification": r.cls.label,
        "heuristic": r.cls.heuristic,
        "evidence": list(r.cls.evidence),
    }
