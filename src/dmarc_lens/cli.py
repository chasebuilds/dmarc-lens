"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from dmarc_lens import __version__
from dmarc_lens.analysis import analyze, to_dict
from dmarc_lens.html import render_html
from dmarc_lens.ingest import Limits
from dmarc_lens.psl import PublicSuffixList
from dmarc_lens.render import render_csv, render_json, render_text
from dmarc_lens.senders import SenderMap

RENDERERS = {"text": render_text, "json": render_json, "csv": render_csv, "html": render_html}


def _date(s: str) -> date:
    try:
        return date.fromisoformat(s)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected YYYY-MM-DD, got {s!r}") from None


def _mib(s: str) -> int:
    try:
        n = float(s)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a number of MiB") from None
    if n <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return int(n * 1024 * 1024)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dmarc-lens",
        description="Offline DMARC aggregate report analyzer. Reads files from disk only; "
        "never fetches mail and never queries DNS.",
    )
    p.add_argument("--version", action="version", version=f"dmarc-lens {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="analyze report files or folders")
    a.add_argument("paths", nargs="+", type=Path, help="files or folders (.xml, .gz, .zip, .eml)")
    a.add_argument("-f", "--format", choices=sorted(RENDERERS), default="text")
    a.add_argument("-o", "--output", type=Path, help="write to this file instead of stdout")
    a.add_argument("--psl", type=Path,
                   help="full public_suffix_list.dat you downloaded (default: bundled subset)")
    a.add_argument("--senders", type=Path, help="sender map file: 'CIDR label' per line")
    a.add_argument("--since", type=_date, help="first report day to include (UTC, YYYY-MM-DD)")
    a.add_argument("--until", type=_date, help="last report day to include (UTC, YYYY-MM-DD)")
    a.add_argument("--domain", help="only reports for this policy domain")
    a.add_argument("--max-member-mib", type=_mib, default=Limits.max_member_bytes,
                   help="decompressed size limit per file or archive member (default 64)")
    a.add_argument("--top", type=int, default=15, help="senders shown in text output")

    g = sub.add_parser("generate", help="write synthetic reports with ground truth")
    g.add_argument("out", type=Path)
    g.add_argument("--seed", type=int, default=1)
    g.add_argument("--days", type=int, default=14)
    g.add_argument("--fixtures", action="store_true",
                   help="also write malicious fixtures (billion laughs, zip bomb, zip slip)")

    e = sub.add_parser("eval", help="score classification and advice on synthetic data")
    e.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3])
    e.add_argument("--days", type=int, default=14)
    e.add_argument("--json", action="store_true")
    return p


def _emit(text: str, out: Path | None) -> None:
    if out is None:
        sys.stdout.write(text)
        return
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {out.name}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if args.cmd == "generate":
        from dmarc_lens.generate import generate, write_fixtures

        truth = generate(args.out, seed=args.seed, days=args.days)
        print(f"wrote {truth['files']} report files, senders.txt and ground_truth.json "
              f"(seed {args.seed}, {args.days} days, synthetic data)")
        if args.fixtures:
            fx = write_fixtures(args.out / "fixtures")
            print(f"wrote {len(fx)} malicious fixtures under fixtures/")
        return 0

    if args.cmd == "eval":
        from dmarc_lens.evaluate import format_eval, run_eval, to_json

        res = run_eval(seeds=tuple(args.seeds), days=args.days)
        print(to_json(res) if args.json else format_eval(res))
        return 0

    for path in args.paths:
        if not path.exists():
            print(f"error: {path.name} does not exist", file=sys.stderr)
            return 2
    psl = PublicSuffixList.from_file(args.psl) if args.psl else PublicSuffixList.bundled()
    smap = None
    if args.senders:
        smap, problems = SenderMap.from_file(args.senders)
        for prob in problems:
            print(f"sender map: {prob}", file=sys.stderr)
    limits = Limits(max_member_bytes=args.max_member_mib)
    an = analyze(args.paths, psl=psl, sender_map=smap, since=args.since, until=args.until,
                 domain=args.domain, limits=limits)
    d = to_dict(an)
    text = render_text(d, top=args.top) if args.format == "text" else RENDERERS[args.format](d)
    _emit(text, args.output)
    return 0 if an.rows else 1


if __name__ == "__main__":
    raise SystemExit(main())
