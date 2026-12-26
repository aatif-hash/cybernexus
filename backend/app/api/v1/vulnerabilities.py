"""Milestone 05 Vulnerability Intelligence & CVSS v3.1 API endpoints."""

from typing import Any
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from app.intelligence.cvss import (
    calculate_cvss31_base,
    normalize_and_dedupe,
    parse_cvss31_vector,
)

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerability-intelligence"])


class CvssRequest(BaseModel):
    vector: str = Field(..., examples=["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"])


class NormalizeRequest(BaseModel):
    records: list[dict[str, Any]] = Field(..., max_length=500)


@router.post("/cvss/score")
def score_cvss(req: CvssRequest) -> dict:
    try:
        metrics = parse_cvss31_vector(req.vector)
        return calculate_cvss31_base(metrics)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/normalize")
def normalize_records(req: NormalizeRequest) -> dict:
    items = normalize_and_dedupe(req.records)
    return {
        "input_count": len(req.records),
        "normalized_count": len(items),
        "items": items,
    }
