"""Rollout advisor: is it safe to tighten the DMARC policy one step?

Ladder: p=none -> p=quarantine pct=25 -> p=quarantine -> p=reject.

For each step the advisor estimates how much legitimate mail would be acted on
(legitimate mail that fails DMARC, times the share of mail the step applies to)
and compares it with that step's limit. Classes come from the heuristic
classifier, so the advice is only as good as that classification.

Note: RFC 9989 (DMARCbis, May 2026) removed the pct tag and added t=y test mode.
Receivers that follow RFC 7489 still honor pct. The pct=25 rung is offered for
those receivers; with DMARCbis receivers, the equivalent cautious step is
p=quarantine with t=y.
"""

from __future__ import annotations

from dataclasses import dataclass, field

STAGES = [
    ("p=none", "none", 0),
    ("p=quarantine pct=25", "quarantine", 25),
    ("p=quarantine", "quarantine", 100),
    ("p=reject", "reject", 100),
]
# Maximum share of legitimate volume that may fail DMARC before each stage is safe.
STAGE_LIMITS = {1: 0.02, 2: 0.005, 3: 0.001}
FORWARD_LIMIT_FOR_REJECT = 0.01
MIN_DAYS = 7
MIN_VOLUME = 200
FIX_PASS_RATE = 0.98

VERDICTS = {
    "insufficient_data": "Not enough data to judge",
    "hold": "Hold: fix the listed senders first",
    "advance_to_quarantine_pct25": "Safe to move to p=quarantine pct=25",
    "advance_to_quarantine": "Safe to move to p=quarantine (100%)",
    "advance_to_reject": "Safe to move to p=reject",
    "at_reject": "Already at p=reject: keep monitoring",
}
_ADVANCE = {1: "advance_to_quarantine_pct25", 2: "advance_to_quarantine", 3: "advance_to_reject"}


def current_stage(p: str, pct: int | None, testing: str = "") -> int:
    pct = 100 if pct is None else pct
    if p == "reject":
        return 3 if pct >= 100 and testing != "y" else 2
    if p == "quarantine":
        return 2 if pct >= 100 and testing != "y" else 1
    return 0


@dataclass
class SenderToFix:
    sender: str
    volume: int
    failing: int
    pass_rate: float
    why: str


@dataclass
class Advice:
    domain: str
    verdict: str
    summary: str
    current: str
    recommended: str
    days: int
    volume: int
    legit_volume: int
    legit_failing: int
    legit_fail_share: float
    forwarding_volume: int
    forwarding_failing: int
    spoofing_volume: int
    stage_impact: list[dict] = field(default_factory=list)
    senders_to_fix: list[SenderToFix] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def advise(domain: str, policy_p: str, policy_pct: int | None, testing: str, days: int,
           totals: dict, senders: list[dict]) -> Advice:
    """totals: volume, legit_volume, legit_failing, forwarding_volume, forwarding_failing,
    spoofing_volume. senders: dicts with key, volume, failing, pass_rate, classification, why."""
    cur = current_stage(policy_p, policy_pct, testing)
    legit = totals["legit_volume"]
    share = totals["legit_failing"] / legit if legit else 0.0
    fwd_share = totals["forwarding_failing"] / legit if legit else 0.0
    impact = []
    for i, (name, action, pct) in enumerate(STAGES):
        affected = round(totals["legit_failing"] * pct / 100)
        if i == 0:
            safe = True
        else:
            safe = share <= STAGE_LIMITS[i]
            if i == 3:
                safe = safe and fwd_share <= FORWARD_LIMIT_FOR_REJECT
        impact.append({
            "stage": name, "action": action, "pct": pct,
            "legit_affected": affected,
            "forwarded_affected": round(totals["forwarding_failing"] * pct / 100),
            "limit": STAGE_LIMITS.get(i), "safe": safe, "current": i == cur,
        })

    to_fix = sorted(
        (
            SenderToFix(s["key"], s["volume"], s["failing"], s["pass_rate"], s["why"])
            for s in senders
            if s["classification"] in ("aligned_legitimate", "misconfigured_legitimate")
            and s["failing"] > 0 and s["pass_rate"] < FIX_PASS_RATE
        ),
        key=lambda s: -s.failing,
    )
    notes = []
    if days < MIN_DAYS or totals["volume"] < MIN_VOLUME:
        verdict = "insufficient_data"
        notes.append(
            f"Need at least {MIN_DAYS} days and {MIN_VOLUME} messages; have {days} days and "
            f"{totals['volume']} messages."
        )
        recommended = STAGES[cur][0]
    elif cur == 3:
        verdict = "at_reject"
        recommended = STAGES[3][0]
    else:
        nxt = cur + 1
        if impact[nxt]["safe"]:
            verdict = _ADVANCE[nxt]
            recommended = STAGES[nxt][0]
        else:
            verdict = "hold"
            recommended = STAGES[cur][0]
            if nxt == 3 and share <= STAGE_LIMITS[3]:
                notes.append(
                    "Forwarded mail that fails DMARC is above 1% of legitimate volume; "
                    "p=reject would bounce it unless receivers apply ARC or local overrides."
                )
    if totals["forwarding_failing"]:
        notes.append(
            f"{totals['forwarding_failing']} forwarded messages failed DMARC. Forwarding is "
            "outside your control; aligned DKIM signing is what keeps it passing."
        )
    if cur in (1, 2) and policy_pct is not None and policy_pct < 100:
        notes.append(
            "pct is honored by RFC 7489 receivers but was removed in RFC 9989; "
            "DMARCbis receivers use t=y for the test step instead."
        )
    return Advice(
        domain=domain, verdict=verdict, summary=VERDICTS[verdict], current=STAGES[cur][0],
        recommended=recommended, days=days, volume=totals["volume"], legit_volume=legit,
        legit_failing=totals["legit_failing"], legit_fail_share=share,
        forwarding_volume=totals["forwarding_volume"],
        forwarding_failing=totals["forwarding_failing"],
        spoofing_volume=totals["spoofing_volume"], stage_impact=impact,
        senders_to_fix=to_fix, notes=notes,
    )
