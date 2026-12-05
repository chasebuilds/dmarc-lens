"""Text, JSON and CSV output."""

from __future__ import annotations

import csv
import io
import json

from dmarc_lens.classify import CLASSES, LABELS


def pct(x: float, digits: int = 1) -> str:
    return f"{x * 100:.{digits}f}%"


def render_json(d: dict) -> str:
    return json.dumps(d, indent=2, ensure_ascii=False)


def _clean(s: str, width: int | None = None) -> str:
    s = "".join(ch if ch.isprintable() else "?" for ch in str(s))
    if width and len(s) > width:
        s = s[: width - 3] + "..."
    return s


def render_text(d: dict, top: int = 15) -> str:
    s = d["summary"]
    w = d["window"]
    out = [
        f"dmarc-lens {d['version']}: {s['reports']} reports, {s['records']} records, "
        f"{s['volume']:,} messages, {w['first_day']} to {w['last_day']}",
        f"Domains: {', '.join(s['domains']) or '-'}   Reporters: {len(s['reporters'])}   "
        f"Schemas: {', '.join(f'{k} x{v}' for k, v in sorted(s['schemas'].items())) or '-'}",
        f"PSL: {d['psl']}   Sender map entries: {d['sender_map_entries']}",
        f"DMARC pass (recomputed from auth results): {pct(s['pass_rate'])}   "
        f"Records where the reporter's verdict differs: {s['reporter_disagreements']}",
        "",
        "Classes by volume (HEURISTIC, verify before acting):",
    ]
    for c in CLASSES:
        v = s["class_volume"][c]
        out.append(f"  {LABELS[c]:<26}{v:>10,}  {pct(v / s['volume'] if s['volume'] else 0)}")

    for a in d["advice"]:
        out += [
            "",
            f"Rollout advice for {a['domain']}: {a['summary']}",
            f"  Current: {a['current']}   Recommended: {a['recommended']}   "
            f"Days: {a['days']}   Messages: {a['volume']:,}",
            f"  Legitimate: {a['legit_volume']:,}, failing DMARC: {a['legit_failing']:,} "
            f"({pct(a['legit_fail_share'], 2)})   Forwarded failing: {a['forwarding_failing']:,}"
            f"   Spoofing: {a['spoofing_volume']:,}",
            "  Stage                      legit hit  fwd hit  limit   safe",
        ]
        for st in a["stage_impact"]:
            lim = "-" if st["limit"] is None else pct(st["limit"], 1)
            cur = "  <- current" if st["current"] else ""
            safe = "yes" if st["safe"] else "NO"
            out.append(f"  {st['stage']:<26}{st['legit_affected']:>10,}"
                       f"{st['forwarded_affected']:>9,}  {lim:>6}  {safe:>4}{cur}")
        if a["senders_to_fix"]:
            out.append("  Fix these senders first:")
            for f in a["senders_to_fix"][:10]:
                out.append(f"    - {_clean(f['sender'], 40)}: {f['failing']:,} of {f['volume']:,} "
                           f"failing ({pct(f['pass_rate'])} pass). {_clean(f['why'], 160)}")
        for n in a["notes"]:
            out.append(f"  Note: {n}")

    out += ["", f"Senders (top {top} by volume):",
            f"  {'sender':<34}{'volume':>9}{'pass':>8}  class"]
    for g in d["senders"][:top]:
        out.append(f"  {_clean(g['key'], 33):<34}{g['volume']:>9,}{pct(g['pass_rate']):>8}  "
                   f"{LABELS[g['classification']]}")
        if g["evidence"]:
            out.append(f"      why: {_clean('; '.join(g['evidence']), 180)}")
    if d["issues"]:
        out += ["", f"Input issues ({len(d['issues'])}):"]
        for i in d["issues"][:30]:
            out.append(f"  [{i['kind']}] {_clean(i['source'], 70)}: {_clean(i['message'], 140)}")
        if len(d["issues"]) > 30:
            out.append(f"  ... {len(d['issues']) - 30} more (use --format json)")
    out += ["", d["heuristic_notice"]]
    return "\n".join(out) + "\n"


_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def _cell(v) -> str:
    s = "; ".join(map(str, v)) if isinstance(v, list) else str(v)
    return "'" + s if s.startswith(_FORMULA) else s


CSV_FIELDS = [
    "key", "classification", "volume", "dmarc_pass", "failing", "pass_rate", "listed", "ips",
    "netblocks", "dkim_domains", "header_from", "policy_domains", "reporters", "first_day",
    "last_day", "evidence",
]


def render_csv(d: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_FIELDS)
    for g in d["senders"]:
        row = dict(g)
        row["pass_rate"] = f"{g['pass_rate']:.4f}"
        w.writerow([_cell(row[f]) for f in CSV_FIELDS])
    return buf.getvalue()
