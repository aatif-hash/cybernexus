from fastapi.testclient import TestClient
from app.core.security import (
    RateLimiter,
    Role,
    create_access_token,
    hash_password,
    verify_access_token,
    verify_password,
)
from app.main import app

client = TestClient(app)


def test_scrypt_password_hashing_and_verification():
    hashed = hash_password("StrongTestPass!2026")
    assert hashed.startswith("scrypt$")
    assert verify_password("StrongTestPass!2026", hashed) is True
    assert verify_password("wrong-password", hashed) is False
    assert verify_password("anything", "plaintext-invalid") is False


def test_token_sign_verify_and_expiry():
    tok = create_access_token("aatif-hash", Role.ANALYST, expires_in_seconds=60)
    payload = verify_access_token(tok)
    assert payload["sub"] == "aatif-hash"
    assert payload["role"] == "analyst"

    expired = create_access_token("aatif-hash", Role.ANALYST, expires_in_seconds=-5)
    try:
        verify_access_token(expired)
        raise AssertionError("Expired token should fail")
    except ValueError:
        pass


def test_rbac_enforcement_and_audit_logs():
    assert client.get("/api/v1/auth/status").status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401

    analyst_tok = create_access_token("analyst-1", Role.ANALYST)
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {analyst_tok}"})
    assert me.status_code == 200
    assert me.json()["role"] == "analyst"

    forbidden = client.get("/api/v1/auth/audit-logs", headers={"Authorization": f"Bearer {analyst_tok}"})
    assert forbidden.status_code == 403

    admin_tok = create_access_token("admin-1", Role.ADMIN)
    logs = client.get("/api/v1/auth/audit-logs", headers={"Authorization": f"Bearer {admin_tok}"})
    assert logs.status_code == 200
    assert logs.json()["count"] >= 1


def test_sliding_window_rate_limiter():
    limiter = RateLimiter(max_requests=2, window_seconds=10)
    assert limiter.allow("ip-1", now=0.0) is True
    assert limiter.allow("ip-1", now=1.0) is True
    assert limiter.allow("ip-1", now=2.0) is False
    assert limiter.allow("ip-1", now=11.0) is True
