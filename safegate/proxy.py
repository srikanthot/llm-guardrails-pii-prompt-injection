"""Guarded proxy in front of an existing chat API.

    UPSTREAM_URL=http://localhost:8000/chat uvicorn safegate.proxy:app --port 8100

Clients call the proxy instead of the assistant. Every request passes the input
guards, the upstream answer passes the output guards, and the decision is
written to the audit log. The upstream contract is the technical-manuals RAG
service: {question, session_id} -> {answer, citations[{snippet, ...}], abstained, ...}.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

import requests
from fastapi import FastAPI
from pydantic import BaseModel, Field

from safegate.guard import AssistantReply, Guard, GuardConfig

app = FastAPI(title="Guarded assistant proxy", version="2.0.0")


class ChatRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=10000)
    session_id: str | None = None


def upstream_assistant(url: str, session_id: str | None):
    def call(question: str) -> AssistantReply:
        r = requests.post(url, json={"question": question, "session_id": session_id}, timeout=60)
        r.raise_for_status()
        body = r.json()
        sources = [c.get("snippet", "") for c in body.get("citations", [])]
        return AssistantReply(body.get("answer", ""), sources, body)

    return call


@lru_cache(maxsize=1)
def config() -> GuardConfig:
    return GuardConfig(audit_path=Path(os.getenv("AUDIT_LOG", "data/audit.jsonl")))


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "upstream": os.getenv("UPSTREAM_URL", "")}


@app.post("/chat")
def chat(req: ChatRequest) -> dict:
    url = os.getenv("UPSTREAM_URL", "http://localhost:8000/chat")
    decision = Guard(upstream_assistant(url, req.session_id), config()).handle(req.question)
    upstream = decision.reply.get("raw", {}) if decision.reply else {}
    return {
        "answer": decision.answer,
        "action": decision.action,
        "checks": decision.checks,
        "request_id": decision.request_id,
        "citations": upstream.get("citations", []) if decision.action in ("allow", "redact") else [],
        "safety_notice": upstream.get("safety_notice"),
        "escalate": upstream.get("escalate", False),
        "abstained": upstream.get("abstained", decision.action != "allow"),
    }
