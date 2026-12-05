from __future__ import annotations

import gzip
import io
import zipfile
from pathlib import Path

import pytest

from dmarc_lens.generate import generate
from dmarc_lens.psl import PublicSuffixList


def record_xml(
    ip="192.0.2.10", count=10, header_from="example.com", dkim=(("example.com", "pass"),),
    spf=(("example.com", "mfrom", "pass"),), disposition="none", reasons=(), pe=("pass", "pass"),
) -> str:
    dk = "".join(
        f"<dkim><domain>{d}</domain><selector>s1</selector><result>{r}</result></dkim>"
        for d, r in dkim)
    sp = "".join(
        f"<spf><domain>{d}</domain><scope>{s}</scope><result>{r}</result></spf>"
        for d, s, r in spf)
    rs = "".join(f"<reason><type>{t}</type><comment>{c}</comment></reason>" for t, c in reasons)
    return (
        f"<record><row><source_ip>{ip}</source_ip><count>{count}</count>"
        f"<policy_evaluated><disposition>{disposition}</disposition><dkim>{pe[0]}</dkim>"
        f"<spf>{pe[1]}</spf>{rs}</policy_evaluated></row>"
        f"<identifiers><envelope_from>{header_from}</envelope_from>"
        f"<header_from>{header_from}</header_from></identifiers>"
        f"<auth_results>{dk}{sp}</auth_results></record>"
    )


def report_xml(
    records: list[str] | None = None, domain="example.com", p="none", pct="100", adkim="r",
    aspf="r", org="Mailbox Provider A", report_id="r-1", begin=1790812800, ns="",
) -> bytes:
    records = records if records is not None else [record_xml()]
    xmlns = f' xmlns="{ns}"' if ns else ""
    pct_el = f"<pct>{pct}</pct>" if pct is not None else ""
    return (
        f'<?xml version="1.0" encoding="UTF-8"?><feedback{xmlns}><version>1.0</version>'
        f"<report_metadata><org_name>{org}</org_name><email>noreply@provider-a.example.com"
        f"</email><report_id>{report_id}</report_id><date_range><begin>{begin}</begin>"
        f"<end>{begin + 86399}</end></date_range></report_metadata>"
        f"<policy_published><domain>{domain}</domain><adkim>{adkim}</adkim><aspf>{aspf}</aspf>"
        f"<p>{p}</p><sp>{p}</sp>{pct_el}<fo>0</fo></policy_published>"
        + "".join(records) + "</feedback>"
    ).encode()


def gz_bytes(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as g:
        g.write(data)
    return buf.getvalue()


def zip_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


@pytest.fixture(scope="session")
def psl() -> PublicSuffixList:
    return PublicSuffixList.bundled()


@pytest.fixture(scope="session")
def corpus(tmp_path_factory) -> tuple[Path, dict]:
    out = tmp_path_factory.mktemp("corpus")
    truth = generate(out, seed=1, days=14)
    return out, truth
