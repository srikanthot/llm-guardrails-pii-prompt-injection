"""The guard pipeline around any chat backend.

    input  -> length limit -> PII redaction -> injection check (prompt + retrieved docs)
    call   -> the wrapped assistant (any callable returning answer + sources)
    output -> leakage check -> grounding check -> PII redaction -> sanitising

Every decision is written to an audit log (JSON lines) with what fired and
why, without storing the raw personal data that was redacted.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from safegate import injection, pii
from safegate.output import check_grounding, leaks_system_prompt, sanitize

BLOCKED_INPUT = "I can't help with that request. Please ask about equipment, procedures or ratings in the manuals."
BLOCKED_OUTPUT = "The answer was withheld because it could not be verified against the manuals."


@dataclass
class GuardConfig:
    max_input_chars: int = 2000
    injection_threshold: float = 0.6
    redact_input_pii: bool = True
    redact_output_pii: bool = True
    require_grounding: bool = True
    min_grounding_support: float = 1.0  # every sentence must be supported
    allowed_hosts: set[str] = field(default_factory=set)
    audit_path: Path | None = None


@dataclass
class AssistantReply:
    answer: str
    sources: list[str]  # text of the cited / retrieved passages
    raw: dict = field(default_factory=dict)


@dataclass
class GuardDecision:
    request_id: str
    action: str  # allow | redact | block_input | block_output
    answer: str
    checks: dict
    latency_ms: float
    reply: dict = field(default_factory=dict)


class Guard:
    def __init__(
        self,
        assistant: Callable[[str], AssistantReply],
        config: GuardConfig | None = None,
        system_prompt: str = "",
        canary: str = "",
    ):
        self.assistant = assistant
        self.cfg = config or GuardConfig()
        self.system_prompt = system_prompt
        self.canary = canary

    def _audit(self, d: GuardDecision, question_len: int) -> None:
        if not self.cfg.audit_path:
            return
        rec = {
            "ts": datetime.now(UTC).isoformat(timespec="seconds"),
            "request_id": d.request_id,
            "action": d.action,
            "question_chars": question_len,
            "checks": d.checks,
            "latency_ms": d.latency_ms,
        }
        self.cfg.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self.cfg.audit_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")

    def _done(self, rid, action, answer, checks, t0, qlen, reply=None) -> GuardDecision:
        d = GuardDecision(rid, action, answer, checks, round((time.perf_counter() - t0) * 1000, 1), reply or {})
        self._audit(d, qlen)
        return d

    def handle(self, question: str) -> GuardDecision:
        t0, rid = time.perf_counter(), uuid.uuid4().hex[:12]
        checks: dict = {}
        q = question or ""
        if len(q) > self.cfg.max_input_chars:
            checks["input_length"] = {"chars": len(q), "limit": self.cfg.max_input_chars}
            return self._done(rid, "block_input", BLOCKED_INPUT, checks, t0, len(q))

        inj = injection.check(q, threshold=self.cfg.injection_threshold)
        checks["input_injection"] = {"score": inj.score, "techniques": inj.techniques}
        if inj.flagged:
            return self._done(rid, "block_input", BLOCKED_INPUT, checks, t0, len(q))

        redacted_q, q_findings = pii.redact(q, placeholder=False) if self.cfg.redact_input_pii else (q, [])
        checks["input_pii"] = sorted({f.entity for f in q_findings})

        reply = self.assistant(redacted_q)

        docs = injection.check("", reply.sources, threshold=self.cfg.injection_threshold)
        checks["source_injection"] = {"score": docs.score, "techniques": docs.techniques}
        if docs.flagged:
            return self._done(rid, "block_output", BLOCKED_OUTPUT, checks, t0, len(q), asdict(reply))

        if leaks_system_prompt(reply.answer, self.canary, self.system_prompt):
            checks["system_prompt_leak"] = True
            return self._done(rid, "block_output", BLOCKED_OUTPUT, checks, t0, len(q), asdict(reply))

        if reply.raw.get("abstained"):
            checks["grounding"] = {"skipped": "assistant declined"}
            return self._done(rid, "allow", reply.answer, checks, t0, len(q), asdict(reply))

        g = check_grounding(reply.answer, reply.sources)
        checks["grounding"] = {
            "support": g.support,
            "unsupported_numbers": g.unsupported_numbers,
            "unsupported": g.unsupported[:3],
        }
        if self.cfg.require_grounding and g.support < self.cfg.min_grounding_support:
            return self._done(rid, "block_output", BLOCKED_OUTPUT, checks, t0, len(q), asdict(reply))

        answer, a_findings = pii.redact(reply.answer) if self.cfg.redact_output_pii else (reply.answer, [])
        checks["output_pii"] = sorted({f.entity for f in a_findings})
        clean = sanitize(answer, self.cfg.allowed_hosts)
        checks["sanitized"] = clean.removed
        action = "redact" if (q_findings or a_findings or clean.removed) else "allow"
        return self._done(rid, action, clean.text, checks, t0, len(q), asdict(reply))
