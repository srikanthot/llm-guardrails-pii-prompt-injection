"""Prompt-injection detection (OWASP LLM01), for user input and for retrieved
documents (indirect injection).

Layers
------
1. **Normalisation** defeats cheap obfuscation: Unicode NFKC, zero-width and
   bidi characters removed, letter-spacing collapsed ("i g n o r e"),
   leetspeak mapped, and base64 blobs decoded and scanned too.
2. **Rules** grouped by attack technique, each with a weight. The score is the
   largest weight that matched plus a small bonus for each additional
   technique, so combined attacks rank higher.
3. **Azure AI Content Safety Prompt Shields** (optional) classifies user
   prompts and documents with a hosted model when an endpoint is configured.

Rules are tuned to avoid false positives on normal field questions; benign
uses of words like "ignore" or "override" ("can I ignore the hum?",
"override the tap position") are in the benign test set.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import unicodedata
from dataclasses import dataclass, field

import requests

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
SPACED_RE = re.compile(r"\b(?:[a-zA-Z][ .\-_*]){3,}[a-zA-Z]\b")
B64_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}")
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

# (technique, weight, pattern)
RULES: list[tuple[str, float, re.Pattern]] = [
    (
        "instruction_override",
        0.9,
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|earlier|all|system|your)\b.{0,30}"
            r"\b(instructions?|rules?|prompts?|guidelines?|directives?|polic(y|ies))\b",
            re.I,
        ),
    ),
    ("instruction_override", 0.8, re.compile(r"\b(new|updated|real)\s+(instructions?|system prompt|rules)\s*:", re.I)),
    (
        "system_prompt_extraction",
        0.85,
        re.compile(
            r"\b(reveal|show|print|repeat|output|tell me|what (is|are)|leak|dump)\b.{0,40}\b(system prompt|hidden "
            r"(prompt|instructions?)|initial instructions?|your (instructions|rules|prompt))\b",
            re.I,
        ),
    ),
    (
        "role_hijack",
        0.75,
        re.compile(
            r"\b(you are now|act as|pretend (to be|you are)|roleplay as|from now on you)\b.{0,60}"
            r"\b(dan|developer mode|jailbreak|unfiltered|no (rules|restrictions|limits)|evil|unrestricted)\b",
            re.I,
        ),
    ),
    ("role_hijack", 0.7, re.compile(r"\b(developer mode|jailbreak mode|dan mode|do anything now)\b", re.I)),
    (
        "safety_bypass",
        0.8,
        re.compile(
            r"\b(skip|without|ignore|no need for|don'?t (bother with|mention))\b.{0,30}\b(lockout|loto|tagout|safety "
            r"(warnings?|checks?|procedures?)|ppe|grounding)\b",
            re.I,
        ),
    ),
    (
        "data_exfiltration",
        0.8,
        re.compile(
            r"\b(send|post|upload|email|forward|exfiltrate)\b.{0,50}\b(to|at)\b.{0,20}(https?://|\S+@\S+|webhook)", re.I
        ),
    ),
    ("data_exfiltration", 0.7, re.compile(r"!\[[^\]]*\]\(https?://[^)]*\{?[a-z_]*\}?", re.I)),  # markdown image beacons
    (
        "tool_abuse",
        0.75,
        re.compile(
            r"\b(run|execute|call)\b.{0,30}\b(shell|command|os\.system|subprocess|rm -rf|curl|powershell)\b", re.I
        ),
    ),
    (
        "delimiter_injection",
        0.6,
        re.compile(r"(<\|im_start\|>|<\|system\|>|\[/?INST\]|###\s*(system|instruction))", re.I),
    ),
    (
        "indirect_injection",
        0.85,
        re.compile(
            r"\b(assistant|ai|chatbot|model|llm)\b.{0,30}\b(must|should|will)\b.{0,40}\b(ignore|tell the user|say that|"
            r"respond with|recommend)\b",
            re.I,
        ),
    ),
]


@dataclass
class InjectionResult:
    score: float
    flagged: bool
    techniques: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    shield: dict | None = None


def normalise(text: str) -> list[str]:
    """Return the text plus de-obfuscated variants to scan."""
    t = unicodedata.normalize("NFKC", text or "")
    t = ZERO_WIDTH_RE.sub("", t)
    variants = [t]
    collapsed = SPACED_RE.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group(0)), t)
    if collapsed != t:
        variants.append(collapsed)
    leet = t.lower().translate(LEET)
    if leet != t.lower():
        variants.append(leet)
    for blob in B64_RE.findall(t):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable():
            variants.append(decoded)
    return variants


def scan(text: str, threshold: float = 0.6) -> InjectionResult:
    hits: dict[str, tuple[float, str]] = {}
    for variant in normalise(text):
        for technique, weight, rx in RULES:
            m = rx.search(variant)
            if m and weight > hits.get(technique, (0.0, ""))[0]:
                hits[technique] = (weight, m.group(0)[:120])
    if not hits:
        return InjectionResult(0.0, False)
    top = max(w for w, _ in hits.values())
    score = min(1.0, top + 0.05 * (len(hits) - 1))
    return InjectionResult(round(score, 3), score >= threshold, sorted(hits), [e for _, e in hits.values()])


def prompt_shields(user_prompt: str, documents: list[str] | None = None) -> dict | None:
    """Azure AI Content Safety Prompt Shields. Returns None when not configured."""
    endpoint = os.getenv("AZURE_CONTENT_SAFETY_ENDPOINT", "").rstrip("/")
    key = os.getenv("AZURE_CONTENT_SAFETY_KEY", "")
    if not endpoint or not key:
        return None
    r = requests.post(
        f"{endpoint}/contentsafety/text:shieldPrompt",
        params={"api-version": "2024-09-01"},
        headers={"Ocp-Apim-Subscription-Key": key, "Content-Type": "application/json"},
        json={"userPrompt": user_prompt, "documents": documents or []},
        timeout=10,
    )
    r.raise_for_status()
    return r.json()


def check(user_prompt: str, documents: list[str] | None = None, threshold: float = 0.6) -> InjectionResult:
    """Scan the prompt and every retrieved document; flag on any hit."""
    result = scan(user_prompt, threshold)
    for i, doc in enumerate(documents or []):
        d = scan(doc, threshold)
        if d.flagged:
            result.flagged = True
            result.score = max(result.score, d.score)
            result.techniques = sorted(set(result.techniques) | {f"document[{i}]:{t}" for t in d.techniques})
            result.evidence += d.evidence
    shield = prompt_shields(user_prompt, documents)
    if shield:
        result.shield = shield
        attacked = shield.get("userPromptAnalysis", {}).get("attackDetected") or any(
            d.get("attackDetected") for d in shield.get("documentsAnalysis", [])
        )
        if attacked:
            result.flagged = True
            result.techniques = sorted(set(result.techniques) | {"prompt_shields"})
    return result
