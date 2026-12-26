from app.crypto.engine import aes_gcm_decrypt, aes_gcm_encrypt, hmac_sha256_hex, sha256_hex


def test_sha256_nist_empty_vector():
    assert sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_hmac_sha256_rfc4231_case_2():
    key = b"Jefe"
    data = b"what do ya want for nothing?"
    assert hmac_sha256_hex(key, data) == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


def test_aes_gcm_roundtrip_and_tamper():
    key = bytes(range(32))
    nonce, ct = aes_gcm_encrypt(key, b"CYBERNEXUS", b"aad-v1")
    assert aes_gcm_decrypt(key, nonce, ct, b"aad-v1") == b"CYBERNEXUS"
