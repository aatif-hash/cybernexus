"""Milestone 02 Cryptography REST API wired to vetted pyca/cryptography helpers."""

import base64
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from app.crypto.engine import aes_gcm_decrypt, aes_gcm_encrypt, hmac_sha256_hex, sha256_hex

router = APIRouter(prefix="/crypto", tags=["cryptography"])


class HashRequest(BaseModel):
    message: str = Field(..., max_length=65536)
    hmac_key: str | None = Field(default=None, max_length=4096)


class EncryptRequest(BaseModel):
    plaintext: str = Field(..., max_length=65536)
    key_hex: str = Field(..., min_length=32, max_length=64)
    aad: str | None = Field(default=None, max_length=4096)


class DecryptRequest(BaseModel):
    nonce_hex: str = Field(..., min_length=24, max_length=24)
    ciphertext_b64: str = Field(..., max_length=131072)
    key_hex: str = Field(..., min_length=32, max_length=64)
    aad: str | None = Field(default=None, max_length=4096)


def _parse_key(key_hex: str) -> bytes:
    try:
        key = bytes.fromhex(key_hex.strip())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="key_hex must be valid hexadecimal") from exc
    if len(key) not in (16, 24, 32):
        raise HTTPException(status_code=400, detail="key_hex must decode to 16, 24, or 32 bytes")
    return key


@router.post("/hash")
def compute_hash(req: HashRequest) -> dict:
    data = req.message.encode("utf-8")
    result: dict[str, str | None] = {
        "algorithm": "SHA-256",
        "sha256_hex": sha256_hex(data),
        "hmac_sha256_hex": None,
    }
    if req.hmac_key is not None and req.hmac_key != "":
        result["hmac_sha256_hex"] = hmac_sha256_hex(req.hmac_key.encode("utf-8"), data)
    return result


@router.post("/aes-gcm/encrypt")
def encrypt_payload(req: EncryptRequest) -> dict:
    key = _parse_key(req.key_hex)
    aad = req.aad.encode("utf-8") if req.aad else None
    nonce, ciphertext = aes_gcm_encrypt(key, req.plaintext.encode("utf-8"), aad)
    return {
        "algorithm": f"AES-{len(key) * 8}-GCM",
        "nonce_hex": nonce.hex(),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }


@router.post("/aes-gcm/decrypt")
def decrypt_payload(req: DecryptRequest) -> dict:
    key = _parse_key(req.key_hex)
    try:
        nonce = bytes.fromhex(req.nonce_hex.strip())
        ciphertext = base64.b64decode(req.ciphertext_b64.strip(), validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid nonce_hex or ciphertext_b64") from exc
    aad = req.aad.encode("utf-8") if req.aad else None
    try:
        plaintext = aes_gcm_decrypt(key, nonce, ciphertext, aad)
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="Authentication failed: key, nonce, AAD, or ciphertext was modified",
        ) from exc
    return {"plaintext": plaintext.decode("utf-8"), "verified": True}
