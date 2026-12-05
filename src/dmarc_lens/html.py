"""Self-contained HTML dashboard in the frosted-glass style.

No external requests: system font stacks, inline CSS, inline SVG, inline JS.
Every value that came from a report is escaped before it reaches the page, and
the script reads only data attributes and sets textContent, never innerHTML
built from report data.
"""

from __future__ import annotations

import json
from html import escape

from dmarc_lens.classify import CLASSES, LABELS

CLASS_CSS = {
    "aligned_legitimate": "al",
    "misconfigured_legitimate": "mc",
    "likely_forwarding": "fw",
    "likely_spoofing": "sp",
}


def e(x) -> str:
    return escape(str(x), quote=True)


def pct(x: float, d: int = 1) -> str:
    return f"{x * 100:.{d}f}%"


def _pill(cls: str) -> str:
    return f'<span class="pill k-{CLASS_CSS[cls]}">{e(LABELS[cls])}</span>'


def _tip(lines: list[str]) -> str:
    return e("\n".join(lines))


def daily_chart(daily: list[dict]) -> str:
    if not daily:
        return '<p class="note">No records in the selected window.</p>'
    W, H, L, R, T, B = 960, 280, 56, 52, 14, 40
    pw, ph = W - L - R, H - T - B
    n = len(daily)
    vmax = max(d["volume"] for d in daily) or 1
    step = 10 ** (len(str(vmax)) - 1)
    top = ((vmax // step) + 1) * step
    slot = pw / n
    bw = max(4.0, slot * 0.62)
    parts = [f'<svg class="chart" viewBox="0 0 {W} {H}" role="img" '
             f'aria-label="Daily message volume by class with DMARC pass rate line">']
    for i in range(5):
        y = T + ph - ph * i / 4
        parts.append(f'<line class="grid" x1="{L}" x2="{W - R}" y1="{y:.1f}" y2="{y:.1f}"/>')
        parts.append(f'<text class="ax" x="{L - 8}" y="{y + 4:.1f}" text-anchor="end">'
                     f'{int(top * i / 4):,}</text>')
        parts.append(f'<text class="ax" x="{W - R + 8}" y="{y + 4:.1f}">{25 * i}%</text>')
    pts = []
    for i, d in enumerate(daily):
        x = L + slot * i + (slot - bw) / 2
        y = T + ph
        tip = [d["day"], f"{d['volume']:,} messages", f"DMARC pass {pct(d['pass_rate'])}"]
        tip += [f"{LABELS[c]}: {d[c]:,}" for c in CLASSES if d[c]]
        parts.append(f'<g class="day" tabindex="0" data-t="{_tip(tip)}">'
                     f'<rect class="hit" x="{L + slot * i:.1f}" y="{T}" width="{slot:.1f}" '
                     f'height="{ph}"/>')
        for c in CLASSES:
            if not d[c]:
                continue
            h = ph * d[c] / top
            y -= h
            parts.append(f'<rect class="b-{CLASS_CSS[c]}" x="{x:.1f}" y="{y:.1f}" '
                         f'width="{bw:.1f}" height="{h:.1f}" rx="2"/>')
        parts.append("</g>")
        pts.append((L + slot * i + slot / 2, T + ph - ph * d["pass_rate"]))
        if n <= 31 or i % max(1, n // 15) == 0:
            parts.append(f'<text class="ax" x="{L + slot * i + slot / 2:.1f}" y="{H - B + 18}" '
                         f'text-anchor="middle">{e(d["day"][5:])}</text>')
    poly = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    parts.append(f'<polyline class="rate" points="{poly}"/>')
    parts += [f'<circle class="dot" cx="{x:.1f}" cy="{y:.1f}" r="3.5"/>' for x, y in pts]
    parts.append(f'<text class="ax" x="{L}" y="{H - 4}">messages per day (UTC report day)</text>')
    parts.append(f'<text class="ax" x="{W - R}" y="{H - 4}" text-anchor="end">'
                 f'DMARC pass rate</text></svg>')
    return "".join(parts)


def _legend() -> str:
    items = "".join(f'<span><i class="sw k-{CLASS_CSS[c]}"></i>{e(LABELS[c])}</span>'
                    for c in CLASSES)
    return f'<div class="legend">{items}<span><i class="ln"></i>DMARC pass rate</span></div>'


def _tiles(d: dict) -> str:
    s = d["summary"]
    cv = s["class_volume"]
    vol = s["volume"] or 1
    return f"""<div class="tiles">
  <div class="card lift tile solid"><span class="lbl">Messages</span>
    <span class="big num">{s['volume']:,}</span>
    <span class="note">{s['reports']} reports, {len(s['reporters'])} reporters</span></div>
  <div class="card lift tile"><span class="lbl">DMARC pass {_i('pass')}</span>
    <span class="big num">{pct(s['pass_rate'])}</span>
    <span class="pill flat">{s['reporter_disagreements']} reporter disagreements</span></div>
  <div class="card lift tile"><span class="lbl">Needs fixing {_i('misconf')}</span>
    <span class="big num">{cv['misconfigured_legitimate']:,}</span>
    <span class="pill k-mc">{pct(cv['misconfigured_legitimate'] / vol, 2)} of mail</span></div>
  <div class="card lift tile"><span class="lbl">Likely spoofing {_i('spoof')}</span>
    <span class="big num">{cv['likely_spoofing']:,}</span>
    <span class="pill k-sp">{pct(cv['likely_spoofing'] / vol, 1)} of mail</span></div>
</div>"""


def _i(key: str) -> str:
    return f'<span class="i" data-tip="{e(key)}" tabindex="0" aria-label="What does this mean?">?</span>'


VERDICT_TONE = {
    "hold": "bad", "insufficient_data": "flat", "at_reject": "good",
    "advance_to_quarantine_pct25": "good", "advance_to_quarantine": "good",
    "advance_to_reject": "good",
}


def _advice_short(a: dict) -> str:
    tone = VERDICT_TONE.get(a["verdict"], "flat")
    return (f'<div class="adv-row"><b>{e(a["domain"])}</b>'
            f'<span class="pill {tone}">{e(a["summary"])}</span>'
            f'<span class="note num">{e(a["current"])} &rarr; {e(a["recommended"])}</span></div>')


def overview(d: dict) -> str:
    s = d["summary"]
    cv = s["class_volume"]
    vol = s["volume"] or 1
    split = "".join(
        f'<i class="seg k-{CLASS_CSS[c]}" style="width:{100 * cv[c] / vol:.3f}%" tabindex="0" '
        f'data-t="{_tip([LABELS[c], f"{cv[c]:,} messages", pct(cv[c] / vol, 2)])}"></i>'
        for c in CLASSES if cv[c])
    advice = "".join(_advice_short(a) for a in d["advice"]) or '<p class="note">No domains.</p>'
    return f"""<div class="head"><div><h1>DMARC aggregate reports</h1>
  <p class="sub">{s['records']:,} records for {e(', '.join(s['domains']) or 'no domains')}.
  Alignment is recomputed from the raw DKIM and SPF results; classes are heuristics.</p></div>
  <span class="tag">{e(d['window']['first_day'] or '-')} to {e(d['window']['last_day'] or '-')}</span></div>
{_tiles(d)}
<section class="card panel-card"><div class="row-head"><h2>Daily volume and pass rate {_i('daily')}</h2>
  {_legend()}</div>{daily_chart(d['daily'])}<p class="hint">Hover or tap a day for its numbers.</p></section>
<div class="grid2">
  <section class="card panel-card"><h2>Where the mail comes from {_i('heuristic')}</h2>
    <div class="split">{split}</div>
    <ul class="kv">{''.join(f'<li><span>{_pill(c)}</span><span class="num">{cv[c]:,}</span></li>' for c in CLASSES)}</ul></section>
  <section class="card panel-card"><h2>Rollout readiness {_i('ladder')}</h2>{advice}
    <p class="hint">Open the Rollout view for the stage-by-stage impact.</p></section>
</div>"""


def _mix(g: dict) -> str:
    """Small class-mix bar when a group holds more than one class."""
    cv = g["class_volume"]
    if len(cv) < 2:
        return ""
    vol = g["volume"] or 1
    segs = "".join(
        f'<i class="seg k-{CLASS_CSS[c]}" style="width:{100 * cv[c] / vol:.2f}%"></i>'
        for c in CLASSES if cv.get(c))
    tip = ["Class mix in this group"] + [f"{LABELS[c]}: {cv[c]:,}" for c in CLASSES if cv.get(c)]
    return f'<span class="split mini" tabindex="0" data-t="{_tip(tip)}">{segs}</span>'


def _sender_rows(groups: list[dict]) -> str:
    out = []
    for g in groups:
        cls = CLASS_CSS[g["classification"]]
        listed = '<span class="pill flat">listed</span>' if g["listed"] else ""
        why = "; ".join(g["evidence"])
        out.append(
            f'<tr data-class="{cls}" data-q="{e((g["key"] + " " + " ".join(g["dkim_domains"]) + " " + " ".join(g["netblocks"])).lower())}">'
            f'<td><b>{e(g["key"])}</b> {listed}<small>{e(", ".join(g["netblocks"][:3]))}'
            f'{" ..." if len(g["netblocks"]) > 3 else ""} &middot; {g["ips"]} IPs</small></td>'
            f'<td>{_pill(g["classification"])}{_mix(g)}</td>'
            f'<td class="n num">{g["volume"]:,}</td>'
            f'<td class="n"><span class="meter"><i style="width:{100 * g["pass_rate"]:.1f}%"></i></span>'
            f'<span class="num">{pct(g["pass_rate"])}</span></td>'
            f'<td><small>{e(", ".join(g["dkim_domains"]) or "none")}</small></td>'
            f'<td class="why">{e(why)}</td></tr>')
    return "".join(out)


def senders_view(d: dict) -> str:
    chips = "".join(
        f'<button type="button" class="fchip" data-filter="{CLASS_CSS[c]}" aria-pressed="false">'
        f'{e(LABELS[c])}</button>' for c in CLASSES)
    return f"""<div class="head"><div><h1>Sender inventory</h1>
  <p class="sub">Sources grouped by the label in your sender map, otherwise by /24 (IPv4) or /48 (IPv6).
  No reverse DNS or other lookups are made.</p></div><span class="tag">{len(d['senders'])} senders</span></div>
<section class="card panel-card solid-read">
  <div class="filters"><input id="q" type="search" placeholder="Filter by name, netblock or DKIM domain" aria-label="Filter senders">{chips}</div>
  <div class="scroll"><table class="senders"><thead><tr><th>Sender</th><th>Class {_i('heuristic')}</th>
  <th class="n">Volume</th><th class="n">DMARC pass</th><th>DKIM d=</th><th>Evidence</th></tr></thead>
  <tbody>{_sender_rows(d['senders'])}</tbody></table></div>
  <p class="hint" id="shown"></p></section>"""


def _simple_table(groups: list[dict], first: str) -> str:
    rows = "".join(
        f'<tr><td>{e(g["key"])}</td><td>{_pill(g["classification"])}</td>'
        f'<td class="n num">{g["volume"]:,}</td><td class="n num">{pct(g["pass_rate"])}</td></tr>'
        for g in groups[:40])
    return (f'<div class="scroll"><table><thead><tr><th>{e(first)}</th><th>Class</th>'
            f'<th class="n">Volume</th><th class="n">Pass</th></tr></thead><tbody>{rows}</tbody>'
            f'</table></div>')


def inventory_view(d: dict) -> str:
    return f"""<div class="head"><div><h1>Other groupings</h1>
  <p class="sub">The same records grouped by network block and by DKIM signing domain.</p></div></div>
<div class="grid2">
  <section class="card panel-card solid-read"><h2>By netblock</h2>{_simple_table(d['netblocks'], 'Netblock')}</section>
  <section class="card panel-card solid-read"><h2>By DKIM d= domain</h2>{_simple_table(d['dkim_domains'], 'DKIM domain')}</section>
</div>"""


def _ladder(a: dict) -> str:
    cards = []
    for st in a["stage_impact"]:
        if st["current"]:
            state, tone = "current", "flat"
        elif st["safe"]:
            state, tone = "safe", "good"
        else:
            state, tone = "blocks legit mail", "bad"
        lim = "no limit" if st["limit"] is None else f"limit {pct(st['limit'], 1)} failing"
        cards.append(
            f'<div class="card step{" cur" if st["current"] else ""}"><b>{e(st["stage"])}</b>'
            f'<span class="pill {tone}">{state}</span>'
            f'<span class="note num">{st["legit_affected"]:,} legit, {st["forwarded_affected"]:,} '
            f'forwarded acted on</span><span class="note">{lim}</span></div>')
    return f'<div class="flow">{"".join(cards)}</div>'


def rollout_view(d: dict) -> str:
    blocks = []
    for a in d["advice"]:
        tone = VERDICT_TONE.get(a["verdict"], "flat")
        fixes = "".join(
            f'<li><b>{e(f["sender"])}</b>: <span class="num">{f["failing"]:,}</span> of '
            f'<span class="num">{f["volume"]:,}</span> fail ({pct(f["pass_rate"])} pass)'
            f'<small>{e(f["why"])}</small></li>' for f in a["senders_to_fix"][:12])
        fixes = (f'<h3>Fix these senders first</h3><ol class="steps">{fixes}</ol>' if fixes
                 else '<p class="note">No legitimate sender is below the 98% pass bar.</p>')
        notes = "".join(f"<li>{e(n)}</li>" for n in a["notes"])
        blocks.append(f"""<section class="card panel-card solid-read">
  <div class="row-head"><h2>{e(a['domain'])}</h2><span class="pill {tone} big-pill">{e(a['summary'])}</span></div>
  <div class="kpis">
    <div><span class="lbl">Now</span><b class="num">{e(a['current'])}</b></div>
    <div><span class="lbl">Recommended</span><b class="num">{e(a['recommended'])}</b></div>
    <div><span class="lbl">Legit failing {_i('legitfail')}</span><b class="num">{a['legit_failing']:,} ({pct(a['legit_fail_share'], 2)})</b></div>
    <div><span class="lbl">Forwarded failing</span><b class="num">{a['forwarding_failing']:,}</b></div>
    <div><span class="lbl">Spoofing seen</span><b class="num">{a['spoofing_volume']:,}</b></div>
    <div><span class="lbl">Days / messages</span><b class="num">{a['days']} / {a['volume']:,}</b></div>
  </div>
  {_ladder(a)}
  {fixes}
  {f'<ul class="notes">{notes}</ul>' if notes else ''}
</section>""")
    body = "".join(blocks) or '<p class="note">No domains in the selected window.</p>'
    return f"""<div class="head"><div><h1>Rollout advisor</h1>
  <p class="sub">One step at a time: none, quarantine at pct=25, quarantine, reject. A step is safe
  when legitimate mail failing DMARC stays under that step's limit.</p></div>
  <span class="tag">heuristic</span></div>{body}"""


def inputs_view(d: dict) -> str:
    rows = "".join(
        f'<tr><td><span class="pill {"bad" if i["kind"] in ("unsafe-xml", "zip-slip", "limit") else "flat"}">'
        f'{e(i["kind"])}</span></td><td><small>{e(i["source"])}</small></td><td>{e(i["message"])}</td></tr>'
        for i in d["issues"][:300])
    issues = (f'<div class="scroll"><table><thead><tr><th>Kind</th><th>Source</th><th>Detail</th>'
              f'</tr></thead><tbody>{rows}</tbody></table></div>' if rows
              else '<p class="note">Every input parsed cleanly.</p>')
    s = d["summary"]
    return f"""<div class="head"><div><h1>Inputs and method</h1>
  <p class="sub">What was read, what was refused, and how the numbers are made.</p></div></div>
<div class="grid2">
  <section class="card panel-card solid-read"><h2>Input issues ({len(d['issues'])})</h2>{issues}</section>
  <section class="card panel-card"><h2>Method</h2><ol class="steps">
    <li>Reports are read from disk only (XML, .gz, .zip, .eml). Nothing is fetched and no DNS lookup is made.</li>
    <li>Documents with a DOCTYPE are refused; archives are decompressed in memory with size and ratio limits; unsafe member paths are refused.</li>
    <li>Alignment is recomputed: relaxed compares organizational domains, strict needs an exact match. Organizational domains come from: {e(d['psl'])}.</li>
    <li>Schemas seen: {e(', '.join(f'{k} x{v}' for k, v in sorted(s['schemas'].items())) or 'none')}.</li>
    <li>{e(d['heuristic_notice'])}</li>
  </ol></section>
</div>"""


TIPS = {
    "pass": "Share of messages where an aligned DKIM signature or aligned SPF result passed, recomputed from the raw results in the reports.",
    "misconf": "Mail that looks like it comes from a real service you use, but fails DMARC because its DKIM or SPF domain does not align with your From domain.",
    "spoof": "Mail from sources not in your sender map where nothing authenticated. A heuristic: verify before blocking.",
    "daily": "Bars are messages per report day, split by heuristic class. The line is the share that passed DMARC.",
    "heuristic": "Classes come from authentication results, receiver override reasons and your sender map. Aggregate reports have no message content, so these are leads, not proof.",
    "ladder": "Each step is checked against how much legitimate mail it would act on. Steps go one at a time.",
    "legitfail": "Messages from senders classed as legitimate that fail DMARC. These are what a stricter policy would quarantine or reject.",
}

CSS = r"""
:root {
  --wall:#cdb9a3;--wall-2:#e9ddcf;--wood:#6b4a33;--wood-2:#8a6447;--floor:#b89a80;--glow:#fff6e6;--leaf:#6f7f52;--sofa-1:#4a3a30;--sofa-2:#2c221c;--paper:#f7efe3;
  --ink:#2a2019;--ink-2:rgba(42,32,25,.64);--ink-3:rgba(42,32,25,.40);
  --glass:rgba(255,250,244,.20);--glass-edge:rgba(255,255,255,.55);--card:rgba(255,252,248,.52);--card-hi:rgba(255,255,255,.78);--solidcard:rgba(255,252,248,.86);
  --shadow:rgba(70,40,20,.22);--me:#e2583a;--good:#1f8a66;--good-bg:rgba(31,154,114,.14);--bad:#c0412a;--bad-bg:rgba(226,88,58,.14);--warn:#9a5f0e;--warn-bg:rgba(200,130,20,.16);
  --fwd:#3f6f9f;--fwd-bg:rgba(63,111,159,.14);--solid:#2a2019;--solid-fg:#fbf5ee;
  --f-ui:"Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;
  --f-num:"Cascadia Mono","SF Mono",ui-monospace,Consolas,"Liberation Mono",monospace;
  --r-lg:28px;--r-md:18px;--r-pill:999px;color-scheme:light }
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall:#2a1f19;--wall-2:#3b2c22;--wood:#1d140e;--wood-2:#33241a;--floor:#241a14;--glow:#ffb867;--leaf:#2f3a24;--paper:#4a3a2e;
  --ink:#f6ece2;--ink-2:rgba(246,236,226,.68);--ink-3:rgba(246,236,226,.40);
  --glass:rgba(34,24,18,.32);--glass-edge:rgba(255,255,255,.14);--card:rgba(48,36,28,.55);--card-hi:rgba(70,54,42,.75);--solidcard:rgba(40,30,23,.90);
  --shadow:rgba(0,0,0,.45);--me:#ff7a55;--good:#4fd1a1;--good-bg:rgba(79,209,161,.14);--bad:#ff8a6a;--bad-bg:rgba(255,122,85,.16);--warn:#f0b45a;--warn-bg:rgba(240,180,90,.15);
  --fwd:#8db7e6;--fwd-bg:rgba(141,183,230,.15);--solid:#f6ece2;--solid-fg:#2a2019;color-scheme:dark } }
:root[data-theme="dark"] {
  --wall:#2a1f19;--wall-2:#3b2c22;--wood:#1d140e;--wood-2:#33241a;--floor:#241a14;--glow:#ffb867;--leaf:#2f3a24;--paper:#4a3a2e;
  --ink:#f6ece2;--ink-2:rgba(246,236,226,.68);--ink-3:rgba(246,236,226,.40);
  --glass:rgba(34,24,18,.32);--glass-edge:rgba(255,255,255,.14);--card:rgba(48,36,28,.55);--card-hi:rgba(70,54,42,.75);--solidcard:rgba(40,30,23,.90);
  --shadow:rgba(0,0,0,.45);--me:#ff7a55;--good:#4fd1a1;--good-bg:rgba(79,209,161,.14);--bad:#ff8a6a;--bad-bg:rgba(255,122,85,.16);--warn:#f0b45a;--warn-bg:rgba(240,180,90,.15);
  --fwd:#8db7e6;--fwd-bg:rgba(141,183,230,.15);--solid:#f6ece2;--solid-fg:#2a2019;color-scheme:dark }
*{box-sizing:border-box} html,body{min-height:100%;margin:0}
body{background:var(--wall);color:var(--ink);font-family:var(--f-ui);font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
.num{font-family:var(--f-num);font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.room{position:fixed;inset:0;z-index:0;overflow:hidden;background:radial-gradient(60% 50% at 78% 18%,var(--glow),transparent 70%),linear-gradient(180deg,var(--wall-2) 0%,var(--wall) 62%,var(--floor) 62.2%,var(--floor) 100%)}
.room i{position:absolute;display:block}
.room .panel{left:0;top:0;width:13%;height:70%;background:repeating-linear-gradient(90deg,var(--wood) 0 18px,var(--wood-2) 18px 22px)}
.room .shelf{right:6%;top:8%;width:30%;height:46%;border-radius:6px;background:linear-gradient(180deg,var(--wood-2),var(--wood));box-shadow:inset 0 -14px 0 rgba(0,0,0,.18)}
.room .letter{right:10%;top:13%;width:22%;height:28%;border-radius:6px;background:
  linear-gradient(to top right,transparent calc(50% - 2px),var(--wood-2) 50%,transparent calc(50% + 2px)) right top/50% 62% no-repeat,
  linear-gradient(to top left,transparent calc(50% - 2px),var(--wood-2) 50%,transparent calc(50% + 2px)) left top/50% 62% no-repeat,
  linear-gradient(160deg,var(--paper),var(--wall-2));box-shadow:0 10px 24px -12px var(--shadow)}
.room .stamp{right:11.5%;top:15%;width:3.4%;height:6.5%;border-radius:3px;border:2px dashed var(--wall-2);background:var(--me);opacity:.85}
.room .sofa{left:-4%;bottom:8%;width:34%;height:22%;border-radius:40px 40px 12px 12px;background:linear-gradient(180deg,var(--sofa-1),var(--sofa-2))}
.room .lamp{left:26%;top:18%;width:160px;height:160px;border-radius:50%;background:radial-gradient(circle,var(--glow) 0%,transparent 65%)}
.room .plant{right:2%;bottom:14%;width:120px;height:240px;border-radius:60px 60px 20px 20px;background:radial-gradient(ellipse at 50% 30%,var(--leaf),transparent 70%)}
.room .table{left:40%;bottom:4%;width:26%;height:9%;border-radius:50%;background:radial-gradient(ellipse,var(--wood-2),var(--wood) 70%,transparent 72%)}
.glass{background:var(--glass);-webkit-backdrop-filter:blur(26px) saturate(150%);backdrop-filter:blur(26px) saturate(150%);border:1px solid var(--glass-edge);box-shadow:inset 0 1px 0 var(--glass-edge),0 24px 60px -20px var(--shadow)}
.card{background:var(--card);border:1px solid var(--glass-edge);border-radius:var(--r-md);box-shadow:inset 0 1px 0 var(--glass-edge);transition:transform .25s cubic-bezier(.2,.8,.2,1),background .25s}
.card.lift:hover{transform:translateY(-4px);background:var(--card-hi)}
.card.solid-read{background:var(--solidcard)}
.app{position:relative;z-index:1;max-width:1180px;margin:0 auto;display:flex;flex-direction:column;gap:14px;padding:18px 16px 110px}
.bar{display:flex;align-items:center;gap:12px;padding:7px 8px;border-radius:var(--r-pill)}
.who{display:flex;align-items:center;gap:10px;font-weight:600;font-size:13px;white-space:nowrap}
.who b{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;background:var(--solid);color:var(--solid-fg);font-size:11px;letter-spacing:.04em}
.mid{flex:1;min-width:0;display:flex;align-items:center;gap:8px;max-width:460px;margin:0 auto;padding:7px 14px;border-radius:var(--r-pill);background:var(--card);font-size:13px;color:var(--ink-2);overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.mid .orb{flex:none;width:14px;height:14px;border-radius:50%;background:radial-gradient(circle at 35% 35%,#fff,var(--me) 55%,#3f6532)}
.chip{font-size:12px;padding:6px 12px;border-radius:var(--r-pill);background:var(--card);white-space:nowrap;color:var(--ink-2)}
.themebtn{font:inherit;font-size:12px;border:0;cursor:pointer;padding:6px 12px;border-radius:var(--r-pill);background:var(--solid);color:var(--solid-fg)}
.stage{border-radius:var(--r-lg);padding:clamp(18px,3vw,30px);min-height:60vh}
.head{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:12px;margin-bottom:20px}
h1{margin:0;font-size:clamp(24px,3.4vw,32px);font-weight:600;letter-spacing:-.025em}
h3{margin:14px 0 6px;font-size:13px}
.sub{margin:4px 0 0;color:var(--ink-2);max-width:70ch}
.tag{font-family:var(--f-num);font-size:11px;padding:7px 12px;border-radius:var(--r-pill);background:var(--solid);color:var(--solid-fg);white-space:nowrap}
.view{display:none;flex-direction:column;gap:14px}
.view.on{display:flex;animation:unfrost .45s cubic-bezier(.2,.8,.2,1) both}
@keyframes unfrost{from{filter:blur(14px);opacity:.25;transform:scale(.985)}to{filter:none;opacity:1;transform:none}}
.tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.tile{padding:16px 18px;display:flex;flex-direction:column;gap:6px;min-width:0}
.tile .lbl,.kpis .lbl{font-size:12px;color:var(--ink-2);display:flex;align-items:center;gap:6px}
.tile .big{font-size:30px;font-weight:500}
.tile.solid{background:var(--solid);color:var(--solid-fg);border-color:transparent}
.tile.solid .lbl,.tile.solid .note{color:inherit;opacity:.75}
.note{font-size:12px;color:var(--ink-2)}
.pill{display:inline-flex;align-items:center;gap:4px;font-size:11px;font-weight:600;padding:2px 8px;border-radius:var(--r-pill);width:fit-content;white-space:nowrap}
.pill.good,.pill.k-al{background:var(--good-bg);color:var(--good)}
.pill.bad,.pill.k-sp{background:var(--bad-bg);color:var(--bad)}
.pill.warn,.pill.k-mc{background:var(--warn-bg);color:var(--warn)}
.pill.k-fw{background:var(--fwd-bg);color:var(--fwd)}
.pill.flat{background:var(--card);color:var(--ink-2)}
.big-pill{font-size:12.5px;padding:5px 12px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr));gap:14px}
.panel-card{padding:18px 20px;min-width:0}
.panel-card h2{margin:0 0 10px;font-size:15px;font-weight:600;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.row-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:12px}
.row-head h2{margin:0}
.legend{display:flex;gap:14px;font-size:12px;color:var(--ink-2);flex-wrap:wrap}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend .sw{width:14px;height:8px;border-radius:3px}
.legend .ln{width:16px;height:3px;border-radius:2px;background:var(--ink)}
.sw.k-al,.seg.k-al{background:var(--good)} .sw.k-mc,.seg.k-mc{background:var(--warn)} .sw.k-fw,.seg.k-fw{background:var(--fwd)} .sw.k-sp,.seg.k-sp{background:var(--bad)}
.chart{width:100%;height:auto;display:block;overflow:visible}
.chart .grid{stroke:var(--ink-3);stroke-opacity:.35;stroke-width:1}
.chart .ax{fill:var(--ink-2);font:11px var(--f-num)}
.chart .b-al{fill:var(--good)} .chart .b-mc{fill:var(--warn)} .chart .b-fw{fill:var(--fwd)} .chart .b-sp{fill:var(--bad)}
.chart .hit{fill:transparent}
.chart .day:hover .hit,.chart .day:focus-visible .hit{fill:var(--card-hi)}
.chart .day:focus-visible{outline:none}
.chart .rate{fill:none;stroke:var(--ink);stroke-width:2;stroke-linejoin:round}
.chart .dot{fill:var(--ink);stroke:var(--card-hi);stroke-width:2}
.split{display:flex;height:16px;border-radius:8px;overflow:hidden;margin:6px 0 12px;background:var(--card)}
.split .seg{display:block;height:100%}
.split.mini{height:6px;width:96px;margin:6px 0 0;border-radius:3px}
.kv{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:6px}
.kv li{display:flex;justify-content:space-between;align-items:center}
.adv-row{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;padding:8px 0;border-top:1px solid var(--glass-edge)}
.adv-row:first-of-type{border-top:0}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px 16px;margin-bottom:14px}
.kpis b{display:block;font-size:15px;font-weight:500}
.flow{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}
.flow .step{padding:12px 14px;display:flex;flex-direction:column;gap:6px;background:var(--card)}
.flow .step.cur{outline:2px solid var(--ink-3)}
.steps{margin:0;padding-left:20px;display:flex;flex-direction:column;gap:8px;max-width:80ch}
.steps small,td small{display:block;color:var(--ink-2);font-size:11.5px}
.notes{margin:12px 0 0;padding-left:18px;color:var(--ink-2);font-size:12.5px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-weight:500;color:var(--ink-2);font-size:12px;padding:0 10px 10px;white-space:nowrap}
td{padding:9px 10px;border-top:1px solid var(--glass-edge);vertical-align:top}
tbody tr:hover td{background:var(--card)}
td.n,th.n{text-align:right;white-space:nowrap}
td.why{font-size:12px;color:var(--ink-2);min-width:260px}
.scroll{overflow-x:auto}.scroll table{min-width:420px}
table.senders{min-width:900px}
.meter{display:inline-block;width:54px;height:6px;border-radius:3px;background:var(--card);margin-right:8px;vertical-align:middle;overflow:hidden}
.meter i{display:block;height:100%;background:var(--ink-2)}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.filters input{flex:1 1 220px;font:inherit;padding:7px 12px;border-radius:var(--r-pill);border:1px solid var(--glass-edge);background:var(--card);color:var(--ink)}
.fchip{font:inherit;font-size:12px;padding:6px 12px;border-radius:var(--r-pill);border:1px solid var(--glass-edge);background:var(--card);color:var(--ink-2);cursor:pointer}
.fchip[aria-pressed="true"]{background:var(--solid);color:var(--solid-fg)}
.hint{font-size:11.5px;color:var(--ink-3);margin:10px 0 0}
[data-tip],[data-t]{cursor:help}
.i{flex:none;display:inline-grid;place-items:center;width:15px;height:15px;border-radius:50%;font-size:10px;font-weight:700;line-height:1;border:1px solid currentColor;opacity:.7}
.tip{position:fixed;z-index:30;left:0;top:0;max-width:min(300px,calc(100vw - 24px));padding:11px 13px;border-radius:14px;background:var(--solid);color:var(--solid-fg);font-size:12.5px;line-height:1.5;box-shadow:0 14px 34px -10px var(--shadow);pointer-events:none;opacity:0;transform:translateY(4px);transition:opacity .15s,transform .15s;white-space:pre-line}
.tip.on{opacity:1;transform:none}
.dock{position:fixed;z-index:5;left:50%;transform:translateX(-50%);bottom:16px;display:flex;gap:4px;padding:6px;border-radius:var(--r-pill);max-width:calc(100vw - 24px);overflow-x:auto}
.dock button{font:inherit;font-size:13px;font-weight:500;color:var(--ink-2);background:transparent;border:0;padding:9px 15px;border-radius:var(--r-pill);cursor:pointer;white-space:nowrap}
.dock button:hover{color:var(--ink)}
.dock button[aria-current="page"]{background:var(--card-hi);color:var(--ink);box-shadow:0 4px 14px -6px var(--shadow)}
button:focus-visible,[tabindex]:focus-visible,input:focus-visible{outline:2px solid var(--me);outline-offset:2px}
@media (prefers-reduced-motion: reduce){.view.on{animation:none}.card,.tip{transition:none}}
@media (max-width:860px){.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}.bar .chip{display:none}}
@media (max-width:520px){.who span{display:none}.tile .big{font-size:24px}.dock button{padding:9px 10px;font-size:12.5px}}
@media print{.room,.dock{display:none}.view{display:flex!important}.glass{backdrop-filter:none;background:#fff}}
"""

JS = r"""
(() => {
const TIPS = JSON.parse(document.getElementById("tips").textContent);
const tip = document.getElementById("tip");
const views = [...document.querySelectorAll(".view")];
const buttons = [...document.querySelectorAll(".dock button")];
function show(name, keep) {
  if (!views.some(v => v.id === "v-" + name)) name = "overview";
  views.forEach(v => v.classList.toggle("on", v.id === "v-" + name));
  buttons.forEach(b => b.dataset.view === name ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  hide();
  if (!keep) { try { history.replaceState(null, "", "#" + name) } catch (_) {} scrollTo({top: 0}) }
}
buttons.forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1), true));

let tipFor = null;
function text(el) { return el.dataset.t || TIPS[el.dataset.tip] || "" }
function place(el) {
  const s = text(el); if (!s) return hide();
  tipFor = el; tip.textContent = s; tip.classList.add("on");
  const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect(), pad = 12;
  let left = Math.max(pad, Math.min(r.left + r.width / 2 - t.width / 2, innerWidth - t.width - pad));
  let top = r.top - t.height - 10;
  if (top < pad) top = Math.min(r.bottom + 10, innerHeight - t.height - pad);
  tip.style.left = left + "px"; tip.style.top = Math.max(pad, top) + "px";
}
function hide() { tipFor = null; tip.classList.remove("on") }
const SEL = "[data-tip],[data-t]";
document.addEventListener("pointerover", ev => {
  if (ev.pointerType !== "mouse") return;
  const el = ev.target.closest(SEL);
  if (el && el !== tipFor) place(el); else if (!el && tipFor) hide();
});
document.addEventListener("click", ev => { const el = ev.target.closest(SEL); el ? (el === tipFor && ev.pointerType !== "mouse" ? hide() : place(el)) : hide() });
document.addEventListener("focusin", ev => { const el = ev.target.closest(SEL); if (el && ev.target === el) place(el) });
document.addEventListener("focusout", hide);
document.addEventListener("keydown", ev => { if (ev.key === "Escape") hide() });
addEventListener("scroll", hide, {passive: true});

const q = document.getElementById("q"), shown = document.getElementById("shown");
const rows = [...document.querySelectorAll("table.senders tbody tr")];
const chips = [...document.querySelectorAll(".fchip")];
function filter() {
  const term = (q ? q.value : "").trim().toLowerCase();
  const on = chips.filter(c => c.getAttribute("aria-pressed") === "true").map(c => c.dataset.filter);
  let n = 0;
  rows.forEach(r => { const ok = (!term || r.dataset.q.includes(term)) && (!on.length || on.includes(r.dataset.class)); r.hidden = !ok; n += ok });
  if (shown) shown.textContent = n + " of " + rows.length + " senders shown";
}
if (q) q.addEventListener("input", filter);
chips.forEach(c => c.addEventListener("click", () => { c.setAttribute("aria-pressed", c.getAttribute("aria-pressed") === "true" ? "false" : "true"); filter() }));
filter();

const root = document.documentElement, tb = document.getElementById("theme");
const order = ["auto", "light", "dark"];
function applyTheme(m) { if (m === "auto") root.removeAttribute("data-theme"); else root.setAttribute("data-theme", m); tb.textContent = "Theme: " + m }
let mode = "auto";
try { mode = localStorage.getItem("dmarc-lens-theme") || "auto" } catch (_) {}
const forced = new URLSearchParams(location.search).get("theme");
if (order.includes(forced)) mode = forced;
applyTheme(mode);
tb.addEventListener("click", () => { mode = order[(order.indexOf(mode) + 1) % 3]; applyTheme(mode); try { localStorage.setItem("dmarc-lens-theme", mode) } catch (_) {} });
show(location.hash.slice(1), true);
})();
"""


def render_html(d: dict) -> str:
    s = d["summary"]
    tips = json.dumps(TIPS).replace("<", "\\u003c")
    mid = (f"{s['volume']:,} messages from {len(s['reporters'])} reporters, "
           f"{d['window']['first_day'] or '-'} to {d['window']['last_day'] or '-'}")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DMARC Lens Dashboard</title>
<meta name="description" content="Offline DMARC aggregate report dashboard generated by dmarc-lens {e(d['version'])}">
<style>{CSS}</style></head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="letter"></i><i class="stamp"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who"><b>DL</b><span>dmarc-lens</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span>{e(mid)}</div>
    <span class="chip">offline &middot; {e(d['psl'])}</span>
    <button type="button" class="themebtn" id="theme">Theme: auto</button>
  </header>
  <main class="stage glass">
    <div class="view on" id="v-overview">{overview(d)}</div>
    <div class="view" id="v-senders">{senders_view(d)}</div>
    <div class="view" id="v-rollout">{rollout_view(d)}</div>
    <div class="view" id="v-inventory">{inventory_view(d)}</div>
    <div class="view" id="v-inputs">{inputs_view(d)}</div>
  </main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview" aria-current="page">Overview</button>
  <button type="button" data-view="senders">Senders</button>
  <button type="button" data-view="rollout">Rollout</button>
  <button type="button" data-view="inventory">Groupings</button>
  <button type="button" data-view="inputs">Inputs</button>
</nav>
<div class="tip" id="tip" role="tooltip"></div>
<script type="application/json" id="tips">{tips}</script>
<script>{JS}</script>
</body></html>
"""
