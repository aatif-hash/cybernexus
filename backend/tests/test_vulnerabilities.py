from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_cvss31_official_vectors():
    cases = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "CRITICAL"),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "MEDIUM"),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0, "NONE"),
    ]
    for vec, expected_score, expected_sev in cases:
        r = client.post("/api/v1/vulnerabilities/cvss/score", json={"vector": vec})
        assert r.status_code == 200
        body = r.json()
        assert body["base_score"] == expected_score
        assert body["severity"] == expected_sev


def test_cvss31_invalid_vector_400():
    r = client.post("/api/v1/vulnerabilities/cvss/score", json={"vector": "INVALID"})
    assert r.status_code == 400


def test_normalize_and_dedupe_across_sources():
    payload = {
        "records": [
            {"cve_id": "cve-2024-0001", "source": "CISA KEV", "vendor": "Acme", "summary": ""},
            {"cve_id": "CVE-2024-0001", "source": "NVD", "cvss_score": 9.8, "summary": "RCE flaw"},
            {"cve_id": "BAD-ID", "source": "UNKNOWN"},
        ]
    }
    r = client.post("/api/v1/vulnerabilities/normalize", json=payload)
    assert r.status_code == 200
    body = r.json()
    assert body["input_count"] == 3
    assert body["normalized_count"] == 1
    item = body["items"][0]
    assert item["cve_id"] == "CVE-2024-0001"
    assert item["sources"] == ["CISA KEV", "NVD"]
    assert item["cvss_score"] == 9.8
    assert item["summary"] == "RCE flaw"
