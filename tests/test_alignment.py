import pytest

from dmarc_lens.alignment import aligned, evaluate
from dmarc_lens.model import DkimAuth, PolicyPublished, Record, SpfAuth
from dmarc_lens.psl import PublicSuffixList


@pytest.mark.parametrize("domain,org", [
    ("example.com", "example.com"),
    ("a.b.c.d.example.com", "example.com"),
    ("mail.example.co.uk", "example.co.uk"),
    ("example.co.uk", "example.co.uk"),
    ("deep.sub.example.com.au", "example.com.au"),
    ("foo.bar.ck", "foo.bar.ck"),          # *.ck: bar.ck is a public suffix
    ("www.ck", "www.ck"),                  # !www.ck exception
    ("a.www.ck", "www.ck"),
    ("x.city.kawasaki.jp", "city.kawasaki.jp"),
    ("x.other.kawasaki.jp", "x.other.kawasaki.jp"),
    ("mail.example.test", "example.test"),  # unknown TLD falls back to the implicit * rule
    ("EXAMPLE.COM.", "example.com"),
])
def test_org_domain(psl, domain, org):
    assert psl.org_domain(domain) == org


@pytest.mark.parametrize("domain", ["com", "co.uk", "bar.ck", "", "x.kawasaki.jp"])
def test_public_suffix_has_no_org_domain(psl, domain):
    assert psl.org_domain(domain) is None


def test_relaxed_vs_strict_subdomains(psl):
    assert aligned("example.com", "news.example.com", "r", psl)
    assert not aligned("example.com", "news.example.com", "s", psl)
    assert aligned("bounce.example.com", "example.com", "r", psl)
    assert aligned("news.example.com", "news.example.com", "s", psl)
    assert not aligned("example.net", "example.com", "r", psl)


def test_multi_label_suffix_does_not_align_siblings(psl):
    # Two different registrants under co.uk must not align in relaxed mode.
    assert not aligned("alpha.co.uk", "beta.co.uk", "r", psl)
    assert aligned("mail.alpha.co.uk", "alpha.co.uk", "r", psl)


def test_public_suffix_never_aligns(psl):
    assert not aligned("com", "example.com", "r", psl)
    assert not aligned("com", "com", "s", psl)
    assert not aligned("co.uk", "co.uk", "r", psl)


def test_user_psl_changes_result(tmp_path):
    f = tmp_path / "psl.dat"
    f.write_text("// tiny\ncom\nexample.com\n", encoding="utf-8")
    user = PublicSuffixList.from_file(f)
    # With example.com as a suffix (like a hosting platform), tenants stop aligning.
    assert user.org_domain("a.example.com") == "a.example.com"
    assert not aligned("a.example.com", "b.example.com", "r", user)
    assert "psl.dat" in user.label


def _rec(hf, dkim=(), spf=()):
    return Record("192.0.2.1", 1, "none", "fail", "fail", hf,
                  dkim=tuple(DkimAuth(d, r) for d, r in dkim),
                  spf=tuple(SpfAuth(d, r, s) for d, s, r in spf))


def test_evaluate_prefers_mfrom_and_records_unaligned(psl):
    pol = PolicyPublished("example.com", "none")
    rec = _rec("example.com", dkim=[("other.example", "pass"), ("example.com", "fail")],
               spf=[("helo.example.com", "helo", "pass"),
                    ("bounce.other.example", "mfrom", "pass")])
    al = evaluate(rec, pol, psl)
    assert al.dkim_unaligned_pass == ["other.example"]
    assert al.dkim_aligned_fail == ["example.com"]
    assert al.spf_domain == "bounce.other.example" and not al.spf_aligned
    assert not al.dmarc_pass and al.any_auth_pass


def test_evaluate_helo_used_only_without_mfrom(psl):
    pol = PolicyPublished("example.com", "none")
    al = evaluate(_rec("example.com", spf=[("mx.example.com", "helo", "pass")]), pol, psl)
    assert al.spf_scope == "helo" and al.spf_pass


def test_strict_policy_breaks_subdomain_signature(psl):
    strict = PolicyPublished("example.net", "none", adkim="s", aspf="s")
    relaxed = PolicyPublished("example.net", "none")
    rec = _rec("example.net", dkim=[("support.example.net", "pass")],
               spf=[("support.example.net", "mfrom", "pass")])
    assert not evaluate(rec, strict, psl).dmarc_pass
    assert evaluate(rec, relaxed, psl).dmarc_pass


def test_missing_header_from_never_aligns(psl):
    pol = PolicyPublished("example.com", "none")
    al = evaluate(_rec("", dkim=[("example.com", "pass")]), pol, psl)
    assert not al.dmarc_pass
