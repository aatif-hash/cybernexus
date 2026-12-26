"""Milestone 04 security, RBAC, and audit log API endpoints."""

import os
from fastapi import APIRouter, Depends, Query
from app.core.security import Role, audit_log, get_current_user, require_role

router = APIRouter(prefix="/auth", tags=["security-auth"])


@router.get("/status")
def auth_status() -> dict:
    return {
        "milestone": "04-security-rbac",
        "password_hashing": "scrypt (salted, constant-time verify)",
        "token_algorithm": "HS256 (rejects alg:none & expired tokens)",
        "roles": [r.value for r in Role],
        "secret_configured_via_env": bool(os.environ.get("CYBERNEXUS_SECRET_KEY")),
        "backing_store": "in-memory (swap to PostgreSQL/Redis for multi-worker prod)",
    }


@router.get("/me")
def read_me(user: dict = Depends(get_current_user)) -> dict:
    return {"sub": user.get("sub"), "role": user.get("role"), "iss": user.get("iss")}


@router.get("/audit-logs")
def read_audit_logs(
    limit: int = Query(default=25, ge=1, le=200),
    _admin: dict = Depends(require_role(Role.ADMIN)),
) -> dict:
    items = audit_log.recent(limit=limit)
    return {"count": len(items), "items": items}
