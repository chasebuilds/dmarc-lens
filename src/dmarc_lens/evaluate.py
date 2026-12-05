"""Score the classifier and the rollout advisor against generator ground truth.

The data is synthetic and the same author wrote the generator and the analyzer,
so these numbers show the heuristics behave as designed on the patterns the
generator knows about. They are not evidence of accuracy on real reports.
"""

from __future__ import annotations

import json
import tempfile
from collections import Counter
from pathlib import Path

from dmarc_lens.analysis import analyze, record_dict
from dmarc_lens.classify import CLASSES
from dmarc_lens.generate import generate
from dmarc_lens.senders import SenderMap


def score_seed(seed: int, workdir: Path, days: int = 14) -> dict:
    out = Path(workdir) / f"seed{seed}"
    truth = generate(out, seed=seed, days=days)
    smap, _ = SenderMap.from_file(out / "senders.txt")
    an = analyze([out / "reports"], sender_map=smap)
    pairs = []
    for row in an.rows:
        rd = record_dict(row)
        pairs.append((truth["records"][f"{rd['report_id']}#{rd['index']}"], rd["classification"]))
    advice = [
        {"seed": seed, "domain": a.domain, "scenario": truth["scenarios"][a.domain],
         "expected": truth["advice"][a.domain], "got": a.verdict,
         "ok": truth["advice"][a.domain] == a.verdict,
         "legit_fail_share": round(a.legit_fail_share, 5)}
        for a in an.advice
    ]
    return {"seed": seed, "pairs": pairs, "advice": advice}


def prf(pairs: list[tuple[str, str]]) -> dict[str, dict]:
    out = {}
    for c in CLASSES:
        tp = sum(1 for t, p in pairs if t == c and p == c)
        fp = sum(1 for t, p in pairs if t != c and p == c)
        fn = sum(1 for t, p in pairs if t == c and p != c)
        out[c] = {
            "support": tp + fn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
        }
    return out


def run_eval(seeds=(1, 2, 3), workdir: Path | None = None, days: int = 14) -> dict:
    if workdir is None:
        with tempfile.TemporaryDirectory(prefix="dmarc-lens-eval-") as tmp:
            return run_eval(seeds, Path(tmp), days)
    per_seed = [score_seed(s, workdir, days) for s in seeds]
    all_pairs = [p for r in per_seed for p in r["pairs"]]
    confusion = Counter(all_pairs)
    return {
        "synthetic": True,
        "seeds": list(seeds),
        "records": len(all_pairs),
        "per_seed": {r["seed"]: prf(r["pairs"]) for r in per_seed},
        "overall": prf(all_pairs),
        "confusion": [{"truth": t, "predicted": p, "records": n}
                      for (t, p), n in sorted(confusion.items())],
        "advice": [a for r in per_seed for a in r["advice"]],
        "advice_correct": sum(a["ok"] for r in per_seed for a in r["advice"]),
        "advice_total": sum(len(r["advice"]) for r in per_seed),
    }


def _f(x) -> str:
    return "n/a" if x is None else f"{x:.3f}"


def format_eval(res: dict) -> str:
    lines = [
        "dmarc-lens eval (SYNTHETIC data; generator and analyzer share one author)",
        f"seeds: {', '.join(map(str, res['seeds']))}   records scored: {res['records']}",
        "",
        "Classification, record level (precision / recall, support):",
        f"{'class':<26}" + "".join(f"{'seed ' + str(s):>22}" for s in res["seeds"])
        + f"{'all seeds':>22}",
    ]
    for c in CLASSES:
        cells = []
        for s in res["seeds"]:
            m = res["per_seed"][s][c]
            cells.append(f"{_f(m['precision'])} / {_f(m['recall'])} ({m['support']})")
        m = res["overall"][c]
        cells.append(f"{_f(m['precision'])} / {_f(m['recall'])} ({m['support']})")
        lines.append(f"{c:<26}" + "".join(f"{x:>22}" for x in cells))
    lines += ["", "Confusion (truth -> predicted, records):"]
    lines += [f"  {x['truth']:<26} -> {x['predicted']:<26} {x['records']}"
              for x in res["confusion"]]
    lines += ["", f"Rollout advisor: {res['advice_correct']} of {res['advice_total']} verdicts "
              "match ground truth"]
    for a in res["advice"]:
        mark = "ok " if a["ok"] else "MISS"
        lines.append(f"  [{mark}] seed {a['seed']} {a['domain']:<12} {a['scenario']:<24} "
                     f"expected {a['expected']:<28} got {a['got']}")
    return "\n".join(lines)


def to_json(res: dict) -> str:
    return json.dumps(res, indent=2)
