import json

from dmarc_lens.classify import CLASSES
from dmarc_lens.evaluate import format_eval, prf, run_eval
from dmarc_lens.generate import generate


def test_generator_is_deterministic(tmp_path):
    a = generate(tmp_path / "a", seed=7, days=3)
    b = generate(tmp_path / "b", seed=7, days=3)
    assert a == b
    names = sorted(p.name for p in (tmp_path / "a" / "reports").iterdir())
    assert names == sorted(p.name for p in (tmp_path / "b" / "reports").iterdir())
    for n in names:
        assert (tmp_path / "a" / "reports" / n).read_bytes() == \
            (tmp_path / "b" / "reports" / n).read_bytes()


def test_generator_covers_every_class_and_format(corpus):
    out, truth = corpus
    assert set(truth["records"].values()) == set(CLASSES)
    suffixes = {p.name.split(".")[-1] for p in (out / "reports").iterdir()}
    assert suffixes == {"gz", "zip", "eml", "xml"}
    saved = json.loads((out / "ground_truth.json").read_text(encoding="utf-8"))
    assert saved["synthetic"] is True and saved["advice"] == truth["advice"]


def test_prf():
    m = prf([
        ("aligned_legitimate", "aligned_legitimate"),
        ("aligned_legitimate", "likely_spoofing"),
        ("likely_spoofing", "likely_spoofing"),
    ])
    assert m["aligned_legitimate"]["recall"] == 0.5
    assert m["likely_spoofing"]["precision"] == 0.5
    assert m["likely_forwarding"]["precision"] is None


def test_eval_runs_and_advisor_matches(tmp_path):
    res = run_eval(seeds=(1,), workdir=tmp_path)
    assert res["advice_total"] == 2 and res["advice_correct"] == 2
    for c in CLASSES:
        assert res["overall"][c]["support"] > 0
    assert res["overall"]["aligned_legitimate"]["recall"] == 1.0
    text = format_eval(res)
    assert "SYNTHETIC" in text and "Rollout advisor: 2 of 2" in text
