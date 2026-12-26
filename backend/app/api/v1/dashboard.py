from datetime import datetime, timezone
from fastapi import APIRouter
from app.intelligence.cisa_kev import fetch_cisa_kev

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview")
async def get_overview() -> dict:
    now = datetime.now(timezone.utc).isoformat()
    return {
        "status": "online",
        "timestamp": now,
        "modules_total": 18,
        "milestone": "01-foundation",
        "feeds": [
            {"source": "CISA KEV", "status": "READY", "requires_key": False},
            {"source": "NVD API v2", "status": "CONFIG_REQUIRED", "requires_key": True},
            {"source": "MITRE ATT&CK", "status": "PLANNED", "requires_key": False},
            {"source": "AlienVault OTX", "status": "CONFIG_REQUIRED", "requires_key": True},
            {"source": "Certificate Transparency (crt.sh)", "status": "PLANNED", "requires_key": False},
        ],
    }


@router.get("/kev")
async def get_live_kev(limit: int = 10) -> dict:
    bounded = max(1, min(limit, 50))
    return await fetch_cisa_kev(limit=bounded)
