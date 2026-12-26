from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_network_status():
    r = client.get("/api/v1/network/status")
    assert r.status_code == 200
    assert r.json()["live_packet_capture"].startswith("DISABLED")


def test_tls_profile_grading():
    strong = client.post(
        "/api/v1/network/tls/assess",
        json={"tls_version": "TLSv1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384"},
    )
    assert strong.status_code == 200
    assert strong.json()["grade"] == "A"
    assert strong.json()["status"] == "STRONG"

    weak = client.post(
        "/api/v1/network/tls/assess",
        json={"tls_version": "TLSv1.0", "cipher_suite": "TLS_RSA_WITH_RC4_128_SHA"},
    )
    assert weak.status_code == 200
    assert weak.json()["grade"] == "F"
    assert weak.json()["status"] == "CRITICAL"
    assert len(weak.json()["findings"]) >= 2


def test_ct_parse_and_domain_validation():
    payload = {
        "root_domain": "example.com",
        "entries": [
            {"name_value": "*.api.example.com\nwww.example.com"},
            {"name_value": "API.example.com"},
            {"name_value": "evil.otherdomain.net"},
        ],
    }
    r = client.post("/api/v1/network/ct/parse", json=payload)
    assert r.status_code == 200
    assert r.json()["subdomains"] == ["api.example.com", "www.example.com"]

    bad = client.post(
        "/api/v1/network/ct/parse",
        json={"root_domain": "https://example.com/bad", "entries": []},
    )
    assert bad.status_code == 400
