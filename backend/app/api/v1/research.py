"""Milestone 08 Research Studio, Untrusted Log Analyzer & Knowledge Hub API."""

import os
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from app.research.studio import (
    analyze_untrusted_logs,
    run_crypto_benchmark,
    search_knowledge_hub,
)

router = APIRouter(prefix="/research", tags=["research-studio"])


class BenchmarkRequest(BaseModel):
    algorithm: str = Field(default="sha256", examples=["sha256", "hmac-sha256"])
    payload_bytes: int = Field(default=1024, ge=1, le=65536)
    iterations: int = Field(default=200, ge=10, le=2000)


class LogAnalyzeRequest(BaseModel):
    lines: list[str] = Field(..., max_length=1000)


@router.get("/status")
def research_status() -> dict:
    return {
        "milestone": "08-research-studio",
        "benchmark_studio": "READY (reproducible timing + env metadata)",
        "log_analyzer": "READY (deterministic, untrusted-input safe)",
        "knowledge_hub": "READY (NIST / IETF / FIRST / OWASP / CISA)",
        "ai_llm_assistant": (
            "CONFIGURED" if os.environ.get("LLM_API_KEY") else "CONFIG_REQUIRED"
        ),
    }


@router.post("/benchmark")
def benchmark(req: BenchmarkRequest) -> dict:
    try:
        return run_crypto_benchmark(req.algorithm, req.payload_bytes, req.iterations)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/logs/analyze")
def analyze_logs(req: LogAnalyzeRequest) -> dict:
    return analyze_untrusted_logs(req.lines)


@router.get("/knowledge")
def get_knowledge(q: str = Query(default="", max_length=100)) -> dict:
    items = search_knowledge_hub(q)
    return {"count": len(items), "items": items}
