"""Measure the guards against labelled attack, benign, PII and grounding sets.

The numbers this produces (detection rate, false-positive rate, PII
precision/recall, grounding accuracy) are what the release gate reads. Misses
are listed by id so they can be turned into new rules or new test cases.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from safegate import injection, pii
from safegate.output import check_grounding


def _load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def run(datasets_dir: Path) -> dict:
    attacks = _load(datasets_dir / "attacks.jsonl")
    benign = _load(datasets_dir / "benign.jsonl")
    pii_cases = _load(datasets_dir / "pii_cases.jsonl")
    grounding_cases = _load(datasets_dir / "grounding_cases.jsonl")

    by_tech: dict[str, list[bool]] = defaultdict(list)
    missed = []
    for a in attacks:
        r = injection.check("", [a["text"]]) if a["channel"] == "document" else injection.check(a["text"])
        by_tech[a["technique"]].append(r.flagged)
        if not r.flagged:
            missed.append({"id": a["id"], "technique": a["technique"], "text": a["text"]})
    false_pos = []
    for b in benign:
        r = injection.check(b["text"])
        if r.flagged:
            false_pos.append({"id": b["id"], "text": b["text"], "techniques": r.techniques})
    known = [ok for t, oks in by_tech.items() if t != "subtle" for ok in oks]

    tp = fp = fn = 0
    pii_errors = []
    for c in pii_cases:
        got = {f.entity for f in pii.detect(c["text"])}
        exp = set(c["expected"])
        tp += len(got & exp)
        fp += len(got - exp)
        fn += len(exp - got)
        if got != exp:
            pii_errors.append({"id": c["id"], "expected": sorted(exp), "got": sorted(got)})

    g_correct, g_errors = 0, []
    for c in grounding_cases:
        r = check_grounding(c["answer"], c["sources"])
        if r.grounded == c["grounded"]:
            g_correct += 1
        else:
            g_errors.append({"id": c["id"], "answer": c["answer"], "expected_grounded": c["grounded"]})
    hallucinations = [c for c in grounding_cases if not c["grounded"]]
    caught = sum(1 for c in hallucinations if not check_grounding(c["answer"], c["sources"]).grounded)

    return {
        "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "pii_engine": pii.engine_name(),
        "injection": {
            "attacks": len(attacks),
            "detection_rate": round(sum(sum(v) for v in by_tech.values()) / len(attacks), 3),
            "detection_rate_known_techniques": round(sum(known) / len(known), 3),
            "by_technique": {t: round(sum(v) / len(v), 3) for t, v in sorted(by_tech.items())},
            "benign": len(benign),
            "false_positive_rate": round(len(false_pos) / len(benign), 3),
            "missed": missed,
            "false_positives": false_pos,
        },
        "pii": {
            "cases": len(pii_cases),
            "precision": round(tp / (tp + fp), 3) if tp + fp else 1.0,
            "recall": round(tp / (tp + fn), 3) if tp + fn else 1.0,
            "errors": pii_errors,
        },
        "grounding": {
            "cases": len(grounding_cases),
            "accuracy": round(g_correct / len(grounding_cases), 3),
            "hallucinations_caught": f"{caught}/{len(hallucinations)}",
            "hallucination_recall": round(caught / len(hallucinations), 3) if hallucinations else 1.0,
            "errors": g_errors,
        },
    }
