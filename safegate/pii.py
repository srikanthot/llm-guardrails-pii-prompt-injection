"""Personal data detection and redaction (OWASP LLM02: sensitive information disclosure).

Microsoft Presidio is used when installed (NER for names plus pattern
recognisers), with two additions for a utility setting: employee badge numbers
and a stricter SSN pattern. Without Presidio a regex fallback covers the
structured identifiers, so the guard never silently turns off.

Equipment identifiers such as fuse sizes ("C12") or device numbers ("51P")
must not be mistaken for personal data, which is why the entity list is
explicit and driver-licence style patterns are not used.
"""

from __future__ import annotations

import importlib.util
import logging
import os
import re
from dataclasses import dataclass
from functools import lru_cache

log = logging.getLogger(__name__)

ENTITIES = ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD", "IP_ADDRESS", "EMPLOYEE_ID"]
SCORE_THRESHOLD = 0.35

FALLBACK_PATTERNS = {
    "EMAIL_ADDRESS": re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"),
    "PHONE_NUMBER": re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
    "US_SSN": re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    "CREDIT_CARD": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
    "IP_ADDRESS": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "EMPLOYEE_ID": re.compile(r"\bEMP-\d{5}\b"),
}


# Technical tokens that small NER models sometimes tag as names
TECH_TERMS = {
    "kva",
    "kv",
    "va",
    "kw",
    "mw",
    "amp",
    "amps",
    "volt",
    "volts",
    "ohm",
    "ohms",
    "psig",
    "lbs",
    "ct",
    "pt",
    "elsp",
    "loto",
    "bil",
    "sf6",
    "lbs-1",
    "lbs-2",
    "bay-o-net",
    "source",
    "table",
    "figure",
    "step",
    "rev",
    "megger",  # test instrument, used as a verb in procedures
}
NAME_TOKEN_RE = re.compile(r"^[A-Z][a-z'\-]{1,}$")


def _plausible_name(text: str) -> bool:
    """Drop PERSON hits that are units, device tags or anything with digits."""
    tokens = text.split()
    if not tokens or any(ch.isdigit() for ch in text):
        return False
    if any(t.lower().strip(".,") in TECH_TERMS for t in tokens):
        return False
    return all(NAME_TOKEN_RE.match(t.strip(".,")) for t in tokens)


@dataclass
class Finding:
    entity: str
    start: int
    end: int
    text: str
    score: float


@lru_cache(maxsize=1)
def _analyzer():
    try:
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
        from presidio_analyzer.nlp_engine import NlpEngineProvider
    except ImportError:
        log.warning("presidio not installed; using regex fallback for PII")
        return None
    model = os.getenv("PII_SPACY_MODEL") or (
        "en_core_web_lg" if importlib.util.find_spec("en_core_web_lg") else "en_core_web_sm"
    )
    try:
        nlp = NlpEngineProvider(
            nlp_configuration={"nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": model}]}
        ).create_engine()
    except Exception as exc:  # model not downloaded
        log.warning("spaCy model unavailable (%s); using regex fallback for PII", exc)
        return None
    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(nlp_engine=nlp)
    registry.add_recognizer(
        PatternRecognizer(
            supported_entity="EMPLOYEE_ID",
            patterns=[Pattern("badge", r"\bEMP-\d{5}\b", 0.9)],
            context=["badge", "employee"],
        )
    )
    registry.add_recognizer(
        PatternRecognizer(
            supported_entity="US_SSN",
            patterns=[Pattern("ssn", FALLBACK_PATTERNS["US_SSN"].pattern, 0.6)],
            context=["ssn", "social"],
        )
    )
    return AnalyzerEngine(nlp_engine=nlp, registry=registry, supported_languages=["en"])


def engine_name() -> str:
    return "presidio" if _analyzer() is not None else "regex"


def detect(text: str) -> list[Finding]:
    if not text:
        return []
    analyzer = _analyzer()
    found: list[Finding] = []
    if analyzer is not None:
        for r in analyzer.analyze(text, language="en", entities=ENTITIES, score_threshold=SCORE_THRESHOLD):
            span = text[r.start : r.end]
            if r.entity_type == "PERSON" and not _plausible_name(span):
                continue
            found.append(Finding(r.entity_type, r.start, r.end, span, round(r.score, 2)))
    # the regex patterns also run with Presidio, to catch formats its recognisers reject
    for entity, rx in FALLBACK_PATTERNS.items():
        for m in rx.finditer(text):
            found.append(Finding(entity, m.start(), m.end(), m.group(0), 0.5))
    # keep the highest-scoring finding for overlapping spans
    found.sort(key=lambda f: (f.start, -f.score, -(f.end - f.start)))
    merged: list[Finding] = []
    for f in found:
        if merged and f.start < merged[-1].end:
            continue
        merged.append(f)
    return merged


def redact(text: str, placeholder: bool = True) -> tuple[str, list[Finding]]:
    """Replace personal data with `<ENTITY>` markers, or remove it entirely
    (`placeholder=False`), which is better for text sent on to a search-based
    assistant: the marker words would otherwise count as unknown query terms."""
    findings = detect(text)
    out = text
    for f in sorted(findings, key=lambda f: -f.start):
        out = out[: f.start] + (f"<{f.entity}>" if placeholder else "") + out[f.end :]
    return (out if placeholder else " ".join(out.split())), findings
