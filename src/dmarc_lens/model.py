"""Normalized records for DMARC aggregate reports (RFC 7489 Appendix C and RFC 9990)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class DkimAuth:
    domain: str
    result: str
    selector: str = ""
    human_result: str = ""


@dataclass(frozen=True)
class SpfAuth:
    domain: str
    result: str
    scope: str = "mfrom"


@dataclass(frozen=True)
class Reason:
    type: str
    comment: str = ""


@dataclass(frozen=True)
class PolicyPublished:
    domain: str
    p: str
    sp: str = ""
    np: str = ""
    adkim: str = "r"
    aspf: str = "r"
    pct: int | None = None
    testing: str = ""
    discovery_method: str = ""
    fo: str = ""


@dataclass(frozen=True)
class Record:
    source_ip: str
    count: int
    disposition: str
    dkim_eval: str
    spf_eval: str
    header_from: str
    envelope_from: str = ""
    envelope_to: str = ""
    reasons: tuple[Reason, ...] = ()
    dkim: tuple[DkimAuth, ...] = ()
    spf: tuple[SpfAuth, ...] = ()


@dataclass
class Report:
    org_name: str
    email: str
    report_id: str
    begin: int
    end: int
    policy: PolicyPublished
    records: list[Record]
    source: str = ""
    schema: str = "rfc7489"
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
