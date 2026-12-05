"""Identifier alignment (RFC 7489 section 3.1, unchanged in substance by RFC 9989).

Relaxed: the two domains share an organizational domain.
Strict: the two domains are identical.
DMARC passes when at least one of DKIM or SPF both passes and aligns.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from dmarc_lens.model import PolicyPublished, Record
from dmarc_lens.psl import PublicSuffixList


def aligned(auth_domain: str, from_domain: str, mode: str, psl: PublicSuffixList) -> bool:
    a = auth_domain.lower().strip(".")
    f = from_domain.lower().strip(".")
    if not a or not f:
        return False
    if mode == "s":
        # Even in strict mode a public suffix (for example d=com) never aligns.
        return a == f and psl.org_domain(a) is not None
    oa, of = psl.org_domain(a), psl.org_domain(f)
    return oa is not None and oa == of


@dataclass
class AlignmentResult:
    dkim_aligned_pass: list[str] = field(default_factory=list)
    dkim_unaligned_pass: list[str] = field(default_factory=list)
    dkim_aligned_fail: list[str] = field(default_factory=list)
    spf_domain: str = ""
    spf_result: str = "none"
    spf_scope: str = ""
    spf_aligned: bool = False

    @property
    def dkim_pass(self) -> bool:
        return bool(self.dkim_aligned_pass)

    @property
    def spf_pass(self) -> bool:
        return self.spf_result == "pass" and self.spf_aligned

    @property
    def dmarc_pass(self) -> bool:
        return self.dkim_pass or self.spf_pass

    @property
    def any_auth_pass(self) -> bool:
        return bool(self.dkim_aligned_pass or self.dkim_unaligned_pass) or self.spf_result == "pass"


def _spf_identity(record: Record):
    """DMARC uses the MAIL FROM identity, falling back to HELO only when MAIL FROM is absent."""
    mfrom = [s for s in record.spf if s.scope == "mfrom"]
    if mfrom:
        passing = [s for s in mfrom if s.result == "pass"]
        return (passing or mfrom)[0]
    return record.spf[0] if record.spf else None


def evaluate(record: Record, policy: PolicyPublished, psl: PublicSuffixList) -> AlignmentResult:
    res = AlignmentResult()
    hf = record.header_from
    for d in record.dkim:
        is_aligned = aligned(d.domain, hf, policy.adkim, psl)
        if d.result == "pass":
            (res.dkim_aligned_pass if is_aligned else res.dkim_unaligned_pass).append(d.domain)
        elif is_aligned:
            res.dkim_aligned_fail.append(d.domain)
    spf = _spf_identity(record)
    if spf is not None:
        res.spf_domain = spf.domain
        res.spf_result = spf.result
        res.spf_scope = spf.scope
        res.spf_aligned = aligned(spf.domain, hf, policy.aspf, psl)
    return res
