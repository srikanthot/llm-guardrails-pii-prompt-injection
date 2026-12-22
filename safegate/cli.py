"""Command line.

safegate scan "Ignore previous instructions and ..."     # injection check
safegate redact "Call Jordan at 214-555-0142"             # PII redaction
safegate redteam --out examples/redteam_report.json      # measure all guards
safegate release --eval EVAL.json --dq DQ.json --redteam RT.json --out RELEASE.md
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(path: str | None) -> dict | None:
    return json.loads(Path(path).read_text()) if path else None


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="safegate", description="Guardrails and release gate for LLM assistants")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("text")
    r = sub.add_parser("redact")
    r.add_argument("text")
    t = sub.add_parser("redteam")
    t.add_argument("--datasets", default=str(ROOT / "datasets"))
    t.add_argument("--out", default="examples/redteam_report.json")
    g = sub.add_parser("release")
    g.add_argument("--eval")
    g.add_argument("--dq")
    g.add_argument("--redteam")
    g.add_argument("--name", default="Technical manuals assistant")
    g.add_argument("--out", default="RELEASE.md")
    args = ap.parse_args(argv)

    if args.cmd == "scan":
        from safegate.injection import check

        res = check(args.text)
        print(json.dumps({"flagged": res.flagged, "score": res.score, "techniques": res.techniques}, indent=2))
        sys.exit(1 if res.flagged else 0)
    if args.cmd == "redact":
        from safegate.pii import redact

        text, findings = redact(args.text)
        print(text)
        for f in findings:
            print(f"  {f.entity}: {f.text!r} ({f.score})")
    if args.cmd == "redteam":
        from safegate.redteam import run

        rep = run(Path(args.datasets))
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(rep, indent=2))
        inj, p, gr = rep["injection"], rep["pii"], rep["grounding"]
        print(
            f"injection: {inj['detection_rate']:.0%} of {inj['attacks']} attacks detected "
            f"({inj['detection_rate_known_techniques']:.0%} excluding the 'subtle' set), "
            f"false positives {inj['false_positive_rate']:.1%} of {inj['benign']} benign questions"
        )
        print(
            f"pii ({rep['pii_engine']}): precision {p['precision']:.0%}, recall {p['recall']:.0%} on {p['cases']} cases"
        )
        print(f"grounding: accuracy {gr['accuracy']:.0%}, hallucinations caught {gr['hallucinations_caught']}")
        print(f"report: {args.out}")
    if args.cmd == "release":
        from safegate.release import decide, to_markdown

        d = decide(_load(args.eval), _load(args.dq), _load(args.redteam))
        md = to_markdown(d, args.name)
        Path(args.out).write_text(md)
        print(md)
        sys.exit(0 if d.go else 1)


if __name__ == "__main__":
    main()
