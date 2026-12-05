"""Heuristic sender classification with the evidence behind each call.

These are heuristics, not verdicts. Aggregate reports carry no message content,
no ARC headers and no reverse DNS, so the classes below are educated guesses from
authentication results, override reasons and the optional local sender map.
"""

from __future__ import annotations

from dataclasses import dataclass

from dmarc_lens.alignment import AlignmentResult
from dmarc_lens.model import PolicyPublished, Record

ALIGNED = "aligned_legitimate"
MISCONFIGURED = "misconfigured_legitimate"
FORWARDING = "likely_forwarding"
SPOOFING = "likely_spoofing"
CLASSES = (ALIGNED, MISCONFIGURED, FORWARDING, SPOOFING)
LEGITIMATE = (ALIGNED, MISCONFIGURED)
LABELS = {
    ALIGNED: "Aligned legitimate",
    MISCONFIGURED: "Misconfigured legitimate",
    FORWARDING: "Likely forwarding",
    SPOOFING: "Likely spoofing",
}
FORWARD_REASONS = {"forwarded", "trusted_forwarder", "mailing_list"}
SPF_NOT_PASS = {"fail", "softfail", "neutral", "none", "temperror", "permerror", "policy"}


@dataclass(frozen=True)
class Classification:
    label: str
    evidence: tuple[str, ...]
    heuristic: bool = True


def _mode(m: str) -> str:
    return "strict" if m == "s" else "relaxed"


def classify(
    record: Record, policy: PolicyPublished, al: AlignmentResult, known_label: str | None
) -> Classification:
    ev: list[str] = []
    hf = record.header_from or "(missing)"
    reasons = {r.type for r in record.reasons}
    arc_hint = any("arc" in r.comment.lower() for r in record.reasons)
    known = known_label is not None
    if known:
        ev.append(f"source is listed in the sender map as '{known_label}'")

    if al.dkim_aligned_pass:
        ev.append(
            f"DKIM pass for d={al.dkim_aligned_pass[0]}, aligned with From {hf} "
            f"({_mode(policy.adkim)})"
        )
    elif al.dkim_unaligned_pass:
        ev.append(
            f"DKIM pass for d={al.dkim_unaligned_pass[0]}, NOT aligned with From {hf} "
            f"({_mode(policy.adkim)})"
        )
    elif al.dkim_aligned_fail:
        ev.append(f"DKIM signature for d={al.dkim_aligned_fail[0]} failed to verify")
    else:
        ev.append("no passing DKIM signature")

    if al.spf_domain:
        state = "aligned" if al.spf_aligned else "NOT aligned"
        ev.append(
            f"SPF {al.spf_result} for {al.spf_domain} ({al.spf_scope}), {state} with From {hf} "
            f"({_mode(policy.aspf)})"
        )
    else:
        ev.append("no SPF result in the report")

    if reasons & FORWARD_REASONS or arc_hint:
        named = sorted(reasons & FORWARD_REASONS) or ["ARC hint in reason comment"]
        ev.append("receiver override reason: " + ", ".join(named))
        return Classification(FORWARDING, tuple(ev))

    if al.dkim_pass and al.spf_pass:
        return Classification(ALIGNED, tuple(ev))

    if al.dkim_pass and al.spf_result in SPF_NOT_PASS:
        if known:
            ev.append("SPF does not pass for a known sender: add this source to the SPF record")
            return Classification(ALIGNED, tuple(ev))
        ev.append(
            "aligned DKIM survived while SPF did not pass from an unlisted source, "
            "the usual pattern of a forwarder relaying the original signed message"
        )
        return Classification(FORWARDING, tuple(ev))

    if al.dkim_pass:
        ev.append("SPF passed for a different domain, typical of a mail service bounce domain")
        return Classification(ALIGNED, tuple(ev))

    if al.spf_pass:
        return Classification(ALIGNED, tuple(ev))

    if al.dkim_aligned_fail and al.any_auth_pass and not known:
        ev.append(
            "an aligned DKIM signature is present but broke in transit while another domain's "
            "authentication passed, the usual pattern of a mailing list that edits messages"
        )
        return Classification(FORWARDING, tuple(ev))

    if al.any_auth_pass:
        ev.append(
            "authentication passed but nothing aligned with the From domain, so DMARC fails: "
            "likely a real service sending as this domain without aligned DKIM or SPF"
        )
        return Classification(MISCONFIGURED, tuple(ev))

    if known:
        ev.append("listed sender but every check failed: fix its SPF entry or DKIM signing")
        return Classification(MISCONFIGURED, tuple(ev))

    ev.append("unlisted source and no authentication passed: treated as spoofing")
    return Classification(SPOOFING, tuple(ev))
