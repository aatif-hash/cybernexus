"""Milestone 07 Threat Hunting rules, Incident Response store & JWT/PKI claim inspector."""

import base64
from datetime import datetime, timezone
import json
import re
import time
from typing import Any
from uuid import uuid4

_MITRE_TAG_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$", re.IGNORECASE)
_VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}


def _b64url_decode_json(segment: str) -> dict[str, Any]:
    pad = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(segment + pad)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JWT segment must decode to a JSON object")
    return data


def inspect_jwt_unverified(token: str) -> dict[str, Any]:
    """Decode JWT header & payload for audit without claiming signature verification."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT format: expected 3 dot-separated segments")
    header = _b64url_decode_json(parts[0])
    payload = _b64url_decode_json(parts[1])
    warnings: list[str] = []

    alg = str(header.get("alg", "")).strip()
    if alg.lower() == "none" or not alg:
        warnings.append("CRITICAL: Header uses alg='none' or missing algorithm.")
    if "exp" in payload:
        if int(payload["exp"]) <= int(time.time()):
            warnings.append("Token expiration (exp) is in the past.")
    else:
        warnings.append("Token is missing an expiration (exp) claim.")

    return {
        "header": header,
        "payload": payload,
        "signature_verified": False,
        "warnings": warnings,
    }


def validate_hunting_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Validate a Sigma-style detection rule schema and MITRE ATT&CK tags."""
    errors: list[str] = []
    for field in ("title", "logsource", "detection"):
        if not rule.get(field):
            errors.append(f"Missing required field: {field}")

    level = str(rule.get("level", "medium")).strip().lower()
    if level not in _VALID_LEVELS:
        errors.append(f"Invalid level '{level}'; expected one of {sorted(_VALID_LEVELS)}")

    raw_tags = rule.get("tags") or []
    mitre_techniques = [t for t in raw_tags if isinstance(t, str) and _MITRE_TAG_RE.match(t.strip())]

    return {
        "valid": len(errors) == 0,
        "level": level,
        "mitre_techniques": sorted(set(t.strip().upper().replace("ATTACK.", "") for t in mitre_techniques)),
        "errors": errors,
    }


class IncidentStore:
    """In-memory defensive incident case store (persist to PostgreSQL in production)."""

    def __init__(self) -> None:
        self._items: list[dict[str, Any]] = []

    def create(self, title: str, severity: str, summary: str) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        case = {
            "incident_id": f"INC-{uuid4().hex[:8].upper()}",
            "title": title.strip(),
            "severity": severity.strip().upper(),
            "status": "OPEN",
            "summary": summary.strip(),
            "created_at": now,
            "timeline": [{"timestamp": now, "note": "Incident opened"}],
        }
        self._items.insert(0, case)
        return case

    def list_all(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._items[: max(1, min(limit, 200))]


incident_store = IncidentStore()
