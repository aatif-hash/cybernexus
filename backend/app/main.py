from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health_and_overview():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    ov = client.get("/api/v1/dashboard/overview")
    assert ov.status_code == 200
    assert ov.json()["modules_total"] == 18


def test_crypto_hash_and_hmac_vectors():
    r1 = client.post("/api/v1/crypto/hash", json={"message": ""})
    assert r1.status_code == 200
    assert (
        r1.json()["sha256_hex"]
        == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )

    r2 = client.post(
        "/api/v1/crypto/hash",
        json={"message": "what do ya want for nothing?", "hmac_key": "Jefe"},
    )
    assert r2.status_code == 200
    assert (
        r2.json()["hmac_sha256_hex"]
        == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    )


def test_crypto_aes_gcm_roundtrip_and_tamper():
    key_hex = bytes(range(32)).hex()
    enc = client.post(
        "/api/v1/crypto/aes-gcm/encrypt",
        json={"plaintext": "CYBERNEXUS-M02", "key_hex": key_hex, "aad": "header-v2"},
    )
    assert enc.status_code == 200
    body = enc.json()
    assert body["algorithm"] == "AES-256-GCM"

    dec = client.post(
        "/api/v1/crypto/aes-gcm/decrypt",
        json={
            "nonce_hex": body["nonce_hex"],
            "ciphertext_b64": body["ciphertext_b64"],
            "key_hex": key_hex,
            "aad": "header-v2",
        },
    )
    assert dec.status_code == 200
    assert dec.json() == {"plaintext": "CYBERNEXUS-M02", "verified": True}

    bad = client.post(
        "/api/v1/crypto/aes-gcm/decrypt",
        json={
            "nonce_hex": body["nonce_hex"],
            "ciphertext_b64": body["ciphertext_b64"],
            "key_hex": key_hex,
            "aad": "wrong-aad",
        },
    )
    assert bad.status_code == 400
