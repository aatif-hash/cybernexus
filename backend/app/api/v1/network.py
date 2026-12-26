"""Milestone 06 Network Monitor, Attack Surface & TLS Protocol Analyzer API."""

from typing import Any
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from app.intelligence.attack_surface import assess_tls_profile, parse_crtsh_entries

router = APIRouter(prefix="/network", tags=["network-and-protocols"])


class TlsAssessRequest(BaseModel):
    tls_version: str = Field(..., examples=["TLSv1.3"])
    cipher_suite: str = Field(..., examples=["TLS_AES_256_GCM_SHA384"])


class CtParseRequest(BaseModel):
    root_domain: str = Field(..., examples=["example.com"])
    entries: list[dict[str, Any]] = Field(..., max_length=1000)


@router.get("/status")
def network_status() -> dict:
    return {
        "milestone": "06-network-protocols",
        "ct_parser": "READY (crt.sh JSON normalization)",
        "tls_analyzer": "READY (version & cipher grading)",
        "live_packet_capture": "DISABLED (authorized collectors only)",
    }


@router.post("/tls/assess")
def assess_tls(req: TlsAssessRequest) -> dict:
    return assess_tls_profile(req.tls_version, req.cipher_suite)


@router.post("/ct/parse")
def parse_ct(req: CtParseRequest) -> dict:
    try:
        return parse_crtsh_entries(req.entries, req.root_domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
