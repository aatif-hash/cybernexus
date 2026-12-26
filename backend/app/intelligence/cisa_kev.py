"""Real CISA Known Exploited Vulnerabilities (KEV) catalog adapter.

Source: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
No API key required. Always records source attribution and fetch timestamp.
"""

from datetime import datetime, timezone
import httpx

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


async def fetch_cisa_kev(limit: int = 25, timeout: float = 15.0) -> dict:
    fetched_at = datetime.now(timezone.utc).isoformat()
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.get(CISA_KEV_URL)
        resp.raise_for_status()
        payload = resp.json()

    vulns = payload.get("vulnerabilities", [])[:limit]
    items = [
        {
            "cve_id": v.get("cveID"),
            "vendor": v.get("vendorProject"),
            "product": v.get("product"),
            "summary": v.get("shortDescription"),
            "source": "CISA KEV",
            "published_at": v.get("dateAdded"),
            "collected_at": fetched_at,
            "last_verified_at": fetched_at,
        }
        for v in vulns
        if v.get("cveID")
    ]
    return {
        "source": "CISA KEV",
        "catalog_version": payload.get("catalogVersion"),
        "source_published_at": payload.get("dateReleased"),
        "collected_at": fetched_at,
        "count": len(items),
        "items": items,
    }
