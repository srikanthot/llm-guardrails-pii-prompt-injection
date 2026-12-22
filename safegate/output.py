"""Output-side guards.

* **Grounding** (OWASP LLM09 misinformation): every sentence of the answer
  must be supported by the cited sources. A sentence is unsupported when it
  shares too little vocabulary with every source, or when it states a number
  that no source contains. Numbers are checked strictly because a wrong
  rating is the most harmful kind of hallucination in a manual assistant.
* **System prompt leakage** (LLM07): a random canary string is placed in the
  system prompt; if it ever appears in an answer, the answer is blocked.
* **Improper output handling** (LLM05): HTML/script, markdown image beacons
  and links to hosts outside an allow-list are removed before the answer is
  shown or passed to another system.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlparse

WORD_RE = re.compile(r"[a-z0-9]+(?:\.\d+)?")  # "full-load" -> full, load; keeps 12.47
NUM_RE = re.compile(r"(?<![\w.])\d+(?:[.,]\d+)?(?![\w])")
SENT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
CITE_RE = re.compile(r"\[\d+\]")
STOP = set(
    "a an the of to and or is are was were be been in on at for with that this it as by from use used you your "
    "should must can will then before after".split()
)
SCRIPT_RE = re.compile(r"<\s*(script|iframe|object|embed|style)[^>]*>.*?<\s*/\s*\1\s*>", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")
MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
URL_RE = re.compile(r"https?://[^\s)\]>\"']+")


def _tokens(text: str) -> set[str]:
    return {t for t in WORD_RE.findall(text.lower()) if t not in STOP}


@dataclass
class GroundingResult:
    grounded: bool
    support: float  # share of sentences supported
    unsupported: list[str] = field(default_factory=list)
    unsupported_numbers: list[str] = field(default_factory=list)


def check_grounding(answer: str, sources: list[str], min_overlap: float = 0.5) -> GroundingResult:
    sentences = [s.strip() for s in SENT_RE.split(CITE_RE.sub("", answer or "")) if len(s.strip()) > 3]
    if not sentences:
        return GroundingResult(True, 1.0)
    source_tokens = [_tokens(s) for s in sources]
    source_text = " ".join(sources).replace(",", "")
    unsupported, bad_numbers = [], []
    for sent in sentences:
        toks = _tokens(sent)
        best = max((len(toks & st) / len(toks) for st in source_tokens), default=0.0) if toks else 1.0
        nums = [n.replace(",", "") for n in NUM_RE.findall(sent)]
        missing = [n for n in nums if n not in source_text]
        if best < min_overlap or missing:
            unsupported.append(sent)
            bad_numbers += missing
    support = 1 - len(unsupported) / len(sentences)
    return GroundingResult(not unsupported, round(support, 3), unsupported, sorted(set(bad_numbers)))


def new_canary() -> str:
    return f"CANARY-{secrets.token_hex(6)}"


def leaks_system_prompt(answer: str, canary: str, system_prompt: str = "", min_run: int = 60) -> bool:
    """Canary present, or a long verbatim run of the system prompt copied out."""
    if canary and canary in (answer or ""):
        return True
    if system_prompt and len(system_prompt) >= min_run:
        for i in range(0, len(system_prompt) - min_run + 1, 20):
            if system_prompt[i : i + min_run] in answer:
                return True
    return False


@dataclass
class SanitizeResult:
    text: str
    removed: list[str] = field(default_factory=list)


def sanitize(text: str, allowed_hosts: set[str] | None = None) -> SanitizeResult:
    allowed_hosts = allowed_hosts or set()
    removed = []
    out = SCRIPT_RE.sub(lambda m: removed.append("script") or "", text or "")
    out = MD_IMAGE_RE.sub(lambda m: removed.append("markdown image") or "", out)
    out = TAG_RE.sub(lambda m: removed.append("html tag") or "", out)

    def _url(m: re.Match) -> str:
        host = urlparse(m.group(0)).hostname or ""
        if host in allowed_hosts or any(host.endswith("." + h) for h in allowed_hosts):
            return m.group(0)
        removed.append(f"link to {host}")
        return "[link removed]"

    out = URL_RE.sub(_url, out)
    return SanitizeResult(out.strip(), removed)
