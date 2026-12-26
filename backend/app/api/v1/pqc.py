"""Milestone 03 Post-Quantum Cryptography (FIPS 203/204/205) API endpoints."""

from fastapi import APIRouter, HTTPException, Query
from app.crypto.pqc_registry import compare_against_classical, has_liboqs, list_algorithms

router = APIRouter(prefix="/pqc", tags=["post-quantum-cryptography"])


@router.get("/status")
def pqc_status() -> dict:
    live = has_liboqs()
    return {
        "milestone": "03-pqc-lab",
        "liboqs_installed": live,
        "execution_mode": "LIBOQS_LIVE" if live else "SPECS_ONLY",
        "supported_standards": ["FIPS 203 (ML-KEM)", "FIPS 204 (ML-DSA)", "FIPS 205 (SLH-DSA)"],
        "note": (
            "Live PQC keygen/sign available via liboqs."
            if live
            else "Serving verified NIST FIPS 203/204/205 parameter specs only. Install liboqs-python for live operations."
        ),
    }


@router.get("/algorithms")
def get_pqc_algorithms(
    kind: str | None = Query(default=None, description="KEM or SIGNATURE"),
    standard: str | None = Query(default=None, description="e.g. FIPS 203"),
) -> dict:
    items = list_algorithms(kind=kind, standard=standard)
    return {
        "count": len(items),
        "execution_mode": "LIBOQS_LIVE" if has_liboqs() else "SPECS_ONLY",
        "items": items,
    }


@router.get("/compare/{algorithm_name}")
def compare_pqc(algorithm_name: str) -> dict:
    result = compare_against_classical(algorithm_name)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Unknown PQC algorithm: {algorithm_name}")
    return result
