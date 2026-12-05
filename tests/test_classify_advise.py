import pytest

from dmarc_lens.advisor import advise, current_stage
from dmarc_lens.alignment import evaluate
from dmarc_lens.classify import (
    ALIGNED,
    FORWARDING,
    MISCONFIGURED,
    SPOOFING,
    classify,
)
from dmarc_lens.model import DkimAuth, PolicyPublished, Reason, Record, SpfAuth

POL = PolicyPublished("example.com", "none")


def _run(psl, hf="example.com", dkim=(), spf=(), reasons=(), known=None, pol=POL):
    rec = Record("203.0.113.5", 4, "none", "fail", "fail", hf,
                 reasons=tuple(Reason(t, c) for t, c in reasons),
                 dkim=tuple(DkimAuth(d, r) for d, r in dkim),
                 spf=tuple(SpfAuth(d, r, "mfrom") for d, r in spf))
    return classify(rec, pol, evaluate(rec, pol, psl), known)


def test_aligned_both(psl):
    c = _run(psl, dkim=[("example.com", "pass")], spf=[("example.com", "pass")])
    assert c.label == ALIGNED and c.heuristic
    assert any("aligned with From example.com (relaxed)" in e for e in c.evidence)


def test_esp_pattern_is_aligned(psl):
    c = _run(psl, hf="news.example.com", dkim=[("example.com", "pass")],
             spf=[("bounce.esp.example", "pass")])
    assert c.label == ALIGNED
    assert any("bounce domain" in e for e in c.evidence)


def test_misconfigured_unaligned_pass(psl):
    c = _run(psl, dkim=[("vendor.example", "pass")], spf=[("vendor.example", "pass")])
    assert c.label == MISCONFIGURED
    assert any("NOT aligned" in e for e in c.evidence)
    assert any("nothing aligned" in e for e in c.evidence)


def test_known_sender_all_fail_is_misconfigured(psl):
    c = _run(psl, spf=[("example.com", "softfail")], known="Billing system")
    assert c.label == MISCONFIGURED
    assert c.evidence[0] == "source is listed in the sender map as 'Billing system'"


def test_unknown_all_fail_is_spoofing(psl):
    c = _run(psl, dkim=[("example.com", "fail")], spf=[("example.com", "fail")])
    assert c.label == SPOOFING
    assert any("failed to verify" in e for e in c.evidence)
    assert "treated as spoofing" in c.evidence[-1]


def test_forwarding_by_spf_fail_dkim_survives(psl):
    c = _run(psl, dkim=[("example.com", "pass")], spf=[("example.com", "fail")])
    assert c.label == FORWARDING
    assert any("forwarder" in e for e in c.evidence)


def test_known_sender_with_spf_fail_stays_aligned(psl):
    c = _run(psl, dkim=[("example.com", "pass")], spf=[("example.com", "fail")],
             known="Corporate mail gateway")
    assert c.label == ALIGNED
    assert any("add this source to the SPF record" in e for e in c.evidence)


@pytest.mark.parametrize("reason", [("forwarded", ""), ("mailing_list", ""),
                                    ("trusted_forwarder", ""), ("local_policy", "arc=pass")])
def test_forwarding_by_reason_or_arc_hint(psl, reason):
    c = _run(psl, spf=[("example.com", "fail")], reasons=[reason])
    assert c.label == FORWARDING
    assert any("override reason" in e for e in c.evidence)


def test_mailing_list_pattern(psl):
    c = _run(psl, dkim=[("example.com", "fail"), ("lists.community.example", "pass")],
             spf=[("lists.community.example", "pass")])
    assert c.label == FORWARDING
    assert any("mailing list" in e for e in c.evidence)


def test_strict_policy_misconfigured(psl):
    strict = PolicyPublished("example.net", "none", adkim="s", aspf="s")
    c = _run(psl, hf="example.net", dkim=[("support.example.net", "pass")],
             spf=[("support.example.net", "pass")], pol=strict)
    assert c.label == MISCONFIGURED
    assert any("(strict)" in e for e in c.evidence)


@pytest.mark.parametrize("p,pct,t,stage", [
    ("none", None, "", 0), ("quarantine", 25, "", 1), ("quarantine", None, "", 2),
    ("quarantine", 100, "y", 1), ("reject", 100, "", 3), ("reject", 50, "", 2),
])
def test_current_stage(p, pct, t, stage):
    assert current_stage(p, pct, t) == stage


def _totals(volume=10000, legit=9000, failing=0, fwd=100, fwd_fail=0, spoof=900):
    return {"volume": volume, "legit_volume": legit, "legit_failing": failing,
            "forwarding_volume": fwd, "forwarding_failing": fwd_fail, "spoofing_volume": spoof}


SENDER_BAD = {"key": "CRM platform", "volume": 500, "failing": 500, "pass_rate": 0.0,
              "classification": "misconfigured_legitimate", "why": "SPF not aligned"}
SENDER_OK = {"key": "Gateway", "volume": 8500, "failing": 0, "pass_rate": 1.0,
             "classification": "aligned_legitimate", "why": ""}


def test_hold_lists_senders_to_fix():
    a = advise("example.com", "none", None, "", 14, _totals(failing=500), [SENDER_OK, SENDER_BAD])
    assert a.verdict == "hold" and a.recommended == "p=none"
    assert [s.sender for s in a.senders_to_fix] == ["CRM platform"]
    assert a.stage_impact[1]["legit_affected"] == 125  # 25% of 500
    assert not a.stage_impact[1]["safe"]


def test_advance_one_step_from_none():
    a = advise("example.com", "none", None, "", 14, _totals(failing=50), [SENDER_OK])
    assert a.verdict == "advance_to_quarantine_pct25"


def test_advance_to_reject_and_forwarding_gate():
    a = advise("example.com", "quarantine", 100, "", 14, _totals(failing=1), [SENDER_OK])
    assert a.verdict == "advance_to_reject"
    b = advise("example.com", "quarantine", 100, "", 14, _totals(failing=1, fwd_fail=400),
               [SENDER_OK])
    assert b.verdict == "hold"
    assert any("Forwarded mail" in n for n in b.notes)


def test_insufficient_data_and_at_reject():
    a = advise("example.com", "none", None, "", 3, _totals(), [SENDER_OK])
    assert a.verdict == "insufficient_data"
    b = advise("example.com", "reject", 100, "", 30, _totals(), [SENDER_OK])
    assert b.verdict == "at_reject"


def test_pct_note_mentions_dmarcbis():
    a = advise("example.com", "quarantine", 25, "", 14, _totals(failing=10), [SENDER_OK])
    assert any("RFC 9989" in n for n in a.notes)
