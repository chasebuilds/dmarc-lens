import csv
import io
import ipaddress
import json
import re
from pathlib import Path, PurePosixPath, PureWindowsPath

from dmarc_lens.analysis import analyze, to_dict
from dmarc_lens.cli import main
from dmarc_lens.html import render_html
from dmarc_lens.render import render_csv, render_text
from dmarc_lens.senders import SenderMap

from .conftest import record_xml, report_xml

EM_DASH = chr(0x2014)
DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def _analysis(corpus):
    out, _ = corpus
    smap, problems = SenderMap.from_file(out / "senders.txt")
    assert problems == []
    return to_dict(analyze([out / "reports"], sender_map=smap))


def _strings(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)
    elif isinstance(obj, str):
        yield obj


def test_json_has_no_absolute_paths(corpus):
    d = _analysis(corpus)
    json.dumps(d)
    for s in _strings(d):
        for part in s.split("!"):
            assert not PurePosixPath(part).is_absolute(), part
            assert not PureWindowsPath(part).drive, part


def test_summary_and_groupings(corpus):
    d = _analysis(corpus)
    s = d["summary"]
    assert s["reports"] > 50 and s["schemas"].keys() == {"rfc7489", "rfc9990"}
    assert sum(s["class_volume"].values()) == s["volume"]
    assert {g["key"] for g in d["senders"]} >= {"Corporate mail gateway", "Billing system"}
    assert any(g["key"] == "(no DKIM signature)" for g in d["dkim_domains"])
    assert any(g["key"].startswith("2001:db8") for g in d["netblocks"])
    assert len(d["daily"]) == 14 and {a["domain"] for a in d["advice"]} == {
        "example.com", "example.net"}
    for r in d["records"]:
        assert r["heuristic"] is True and r["evidence"]


def test_text_output(corpus):
    text = render_text(_analysis(corpus))
    assert "Rollout advice for example.com" in text
    assert "HEURISTIC" in text and EM_DASH not in text


def test_csv_output_and_formula_guard(tmp_path):
    rec = record_xml(dkim=[("=cmd.example", "pass")], spf=[("=cmd.example", "mfrom", "pass")])
    (tmp_path / "r.xml").write_bytes(report_xml([rec]))
    smap, _ = SenderMap.parse("192.0.2.0/24 =HYPERLINK(1)\n")
    d = to_dict(analyze([tmp_path], sender_map=smap))
    rows = list(csv.reader(io.StringIO(render_csv(d))))
    assert rows[0][0] == "key"
    assert rows[1][0] == "'=HYPERLINK(1)"
    assert all(not cell.startswith("=") for row in rows[1:] for cell in row)


def test_html_is_self_contained_and_escaped(tmp_path):
    hostile = "&lt;img src=x onerror=alert(1)&gt;&lt;script&gt;alert(2)&lt;/script&gt;"
    rec = record_xml(dkim=[(hostile, "pass")])
    (tmp_path / "r.xml").write_bytes(report_xml([rec]))
    smap, _ = SenderMap.parse('192.0.2.0/24 <b onmouseover="x">Gateway</b>')
    d = to_dict(analyze([tmp_path], sender_map=smap))
    assert any("<script>" in g["key"] for g in d["dkim_domains"])  # really in the data
    page = render_html(d)
    assert "&lt;script&gt;alert(2)" in page and "&lt;b onmouseover" in page
    assert "<img src=x" not in page and "<script>alert" not in page and "<b onmouse" not in page
    assert not re.search(r"https?://", page)
    assert "<link" not in page and "@import" not in page and "url(" not in page
    assert not re.search(r"<(img|iframe|link|object|embed)\b", page)
    assert all("src" not in tag for tag in re.findall(r"<script[^>]*>", page))
    assert "prefers-color-scheme: dark" in page and ':root[data-theme="dark"]' in page
    assert "<svg" in page and EM_DASH not in page


def test_html_dashboard_views(corpus):
    page = render_html(_analysis(corpus))
    for view in ("v-overview", "v-senders", "v-rollout", "v-inventory", "v-inputs"):
        assert f'id="{view}"' in page
    assert "Fix these senders first" in page


def test_generated_data_is_documentation_only(corpus):
    out, truth = corpus
    d = _analysis(corpus)
    for r in d["records"]:
        ip = ipaddress.ip_address(r["source_ip"])
        assert any(ip in n for n in DOC_NETS), ip
    assert set(d["summary"]["reporters"]) == {f"Mailbox Provider {x}" for x in "ABCD"}
    for path in (out / "reports").iterdir():
        assert "example" in path.name
    assert truth["synthetic"] is True


def test_cli_analyze_formats(corpus, tmp_path, capsys):
    out, _ = corpus
    for fmt in ("json", "csv", "html", "text"):
        dest = tmp_path / f"out.{fmt}"
        rc = main(["analyze", str(out / "reports"), "--senders", str(out / "senders.txt"),
                   "-f", fmt, "-o", str(dest)])
        assert rc == 0 and dest.stat().st_size > 500
    err = capsys.readouterr().err
    assert str(tmp_path) not in err


def test_cli_window_and_domain(corpus, capsys):
    out, _ = corpus
    rc = main(["analyze", str(out / "reports"), "--since", "2026-10-03", "--until", "2026-10-04",
               "--domain", "example.net", "-f", "json"])
    d = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert {r["day"] for r in d["records"]} == {"2026-10-03", "2026-10-04"}
    assert d["summary"]["domains"] == ["example.net"]
    assert d["advice"][0]["verdict"] == "insufficient_data"


def test_cli_missing_path_and_empty(tmp_path, capsys):
    assert main(["analyze", str(tmp_path / "nope")]) == 2
    assert main(["analyze", str(tmp_path)]) == 1
    capsys.readouterr()


def test_cli_generate_with_fixtures(tmp_path, capsys):
    assert main(["generate", str(tmp_path / "g"), "--seed", "4", "--days", "8",
                 "--fixtures"]) == 0
    assert (tmp_path / "g" / "fixtures" / "zip_slip.zip").exists()
    assert "synthetic" in capsys.readouterr().out


def test_cli_psl_option(tmp_path, capsys):
    psl = tmp_path / "full.dat"
    psl.write_text("com\nnet\n", encoding="utf-8")
    (tmp_path / "r.xml").write_bytes(report_xml())
    assert main(["analyze", str(tmp_path / "r.xml"), "--psl", str(psl), "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["psl"] == "user file full.dat"


def test_sender_map_parse_errors():
    smap, problems = SenderMap.parse("# c\n192.0.2.0/28 Gateway\nbogus\n192.0.2.0/33 x\n")
    assert len(smap) == 1 and len(problems) == 2
    assert smap.label("192.0.2.3") == "Gateway" and smap.label("2001:db8::1") is None


def test_repo_has_no_em_dash_or_local_paths():
    root = Path(__file__).resolve().parents[1]
    user_dir = "C:" + "\\" + "Users"
    for p in root.rglob("*"):
        if not p.is_file() or any(x in p.parts for x in (".git", "__pycache__", ".ruff_cache",
                                                         ".pytest_cache", "build")):
            continue
        if p.suffix in {".png", ".gz", ".zip"} or ".egg-info" in str(p):
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        assert EM_DASH not in text, p.name
        assert user_dir not in text, p.name
