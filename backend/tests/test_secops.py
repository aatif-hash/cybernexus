from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_jwt_inspect_flags_alg_none():
    tok = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhYXRpZiJ9.unsigned"
    r = client.post("/api/v1/secops/jwt/inspect", json={"token": tok})
    assert r.status_code == 200
    body = r.json()
    assert body["signature_verified"] is False
    assert body["header"]["alg"] == "none"
    assert any("alg='none'" in w for w in body["warnings"])


def test_hunting_rule_validation():
    good = {
        "rule": {
            "title": "Suspicious Encoded PowerShell",
            "logsource": {"product": "windows"},
            "detection": {"selection": {"CommandLine|contains": "-enc"}},
            "level": "high",
            "tags": ["attack.t1059.001"],
        }
    }
    r = client.post("/api/v1/secops/hunting/validate-rule", json=good)
    assert r.status_code == 200
    assert r.json()["valid"] is True
    assert r.json()["mitre_techniques"] == ["T1059.001"]

    bad = client.post("/api/v1/secops/hunting/validate-rule", json={"rule": {"title": "Empty"}})
    assert bad.status_code == 200
    assert bad.json()["valid"] is False
    assert len(bad.json()["errors"]) >= 2


def test_incident_create_and_list():
    c = client.post(
        "/api/v1/secops/incidents",
        json={"title": "Test SOC Alert", "severity": "HIGH", "summary": "Triaged sample"},
    )
    assert c.status_code == 200
    assert c.json()["incident_id"].startswith("INC-")
    assert c.json()["status"] == "OPEN"

    lst = client.get("/api/v1/secops/incidents")
    assert lst.status_code == 200
    assert lst.json()["count"] >= 1
