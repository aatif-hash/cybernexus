"""Milestone 04 security primitives: scrypt hashing, signed tokens, RBAC, rate limits, audit log."""

import base64
from collections import defaultdict, deque
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import os
import secrets
import time
from fastapi import Depends, HTTPException, Request, status


class Role(str, Enum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


# Secret is loaded from env in production; ephemeral fallback prevents hardcoded static keys.
_RUNTIME_SECRET = os.environ.get("CYBERNEXUS_SECRET_KEY") or secrets.token_urlsafe(32)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${_b64url_encode(salt)}${_b64url_encode(dk)}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_b64, dk_b64 = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = _b64url_decode(salt_b64)
        expected = _b64url_decode(dk_b64)
    except Exception:
        return False
    candidate = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=len(expected))
    return hmac.compare_digest(candidate, expected)


def create_access_token(
    subject: str,
    role: Role,
    expires_in_seconds: int = 3600,
    secret: str | None = None,
) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "role": role.value,
        "iss": "cybernexus-api",
        "iat": now,
        "exp": now + expires_in_seconds,
    }
    signing_input = f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode())}.{_b64url_encode(json.dumps(payload, separators=(',', ':')).encode())}"
    sig = hmac.new((secret or _RUNTIME_SECRET).encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(sig)}"


def verify_access_token(token: str, secret: str | None = None) -> dict:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Malformed token")
    header = json.loads(_b64url_decode(parts[0]))
    if header.get("alg") != "HS256":
        raise ValueError("Unsupported algorithm")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    expected = hmac.new((secret or _RUNTIME_SECRET).encode("utf-8"), signing_input, hashlib.sha256).digest()
    provided = _b64url_decode(parts[2])
    if not hmac.compare_digest(expected, provided):
        raise ValueError("Invalid token signature")
    payload = json.loads(_b64url_decode(parts[1]))
    if int(payload.get("exp", 0)) <= int(time.time()):
        raise ValueError("Token expired")
    return payload


class RateLimiter:
    """Sliding-window in-memory limiter (use Redis backing for multi-worker deployments)."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        bucket = self._hits[key]
        cutoff = ts - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            return False
        bucket.append(ts)
        return True


class AuditLog:
    """Append-only structured security audit log (persist to PostgreSQL in multi-node deploys)."""

    def __init__(self, max_entries: int = 500) -> None:
        self._entries: deque[dict] = deque(maxlen=max_entries)

    def record(self, actor: str, action: str, resource: str, outcome: str) -> dict:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "action": action,
            "resource": resource,
            "outcome": outcome,
        }
        self._entries.appendleft(entry)
        return entry

    def recent(self, limit: int = 50) -> list[dict]:
        return list(self._entries)[: max(1, min(limit, 200))]


audit_log = AuditLog()
default_limiter = RateLimiter(max_requests=60, window_seconds=60)


def get_current_user(request: Request) -> dict:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer token",
        )
    token = auth.removeprefix("Bearer ").strip()
    try:
        return verify_access_token(token)
    except Exception as exc:
        audit_log.record("anonymous", "auth.verify", request.url.path, "DENIED")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {exc}",
        ) from exc


def require_role(*allowed: Role):
    allowed_values = {r.value for r in allowed}

    def _checker(request: Request, user: dict = Depends(get_current_user)) -> dict:
        role = user.get("role", "")
        if role not in allowed_values:
            audit_log.record(user.get("sub", "unknown"), "rbac.check", request.url.path, "FORBIDDEN")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role permissions",
            )
        audit_log.record(user.get("sub", "unknown"), "rbac.check", request.url.path, "ALLOWED")
        return user

    return _checker
