"""Milestone 07 SecOps API: JWT claim inspector, hunting rules, and incident response."""

from typing import Any
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from app.intelligence.secops import (
    incident_store,
    inspect_jwt_unverified,
    validate_hunting_rule,
)

router = APIRouter(prefix="/secops", tags=["secops-hunting-ir"])


class JwtInspectRequest(BaseModel):
    token: str = Field(..., max_length=16384)


class HuntingRuleRequest(BaseModel):
    rule: dict[str, Any]


class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    severity: str = Field(default="MEDIUM", examples=["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    summary: str = Field(default="", max_length=4000)


@router.post("/jwt/inspect")
def inspect_jwt(req: JwtInspectRequest) -> dict:
    try:
        return inspect_jwt_unverified(req.token)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JWT: {exc}") from exc


@router.post("/hunting/validate-rule")
def validate_rule(req: HuntingRuleRequest) -> dict:
    return validate_hunting_rule(req.rule)


@router.post("/incidents")
def create_incident(req: IncidentCreateRequest) -> dict:
    sev = req.severity.strip().upper()
    if sev not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        raise HTTPException(status_code=400, detail="severity must be LOW, MEDIUM, HIGH, or CRITICAL")
    return incident_store.create(req.title, sev, req.summary)


@router.get("/incidents")
def list_incidents(limit: int = Query(default=25, ge=1, le=200)) -> dict:
    items = incident_store.list_all(limit=limit)
    return {"count": len(items), "items": items}
