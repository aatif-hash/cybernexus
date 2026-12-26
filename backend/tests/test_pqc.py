from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_pqc_status_reports_honest_mode():
    r = client.get("/api/v1/pqc/status")
    assert r.status_code == 200
    body = r.json()
    assert body["execution_mode"] in ("LIBOQS_LIVE", "SPECS_ONLY")
    assert len(body["supported_standards"]) == 3


def test_pqc_algorithms_fips_vectors():
    r = client.get("/api/v1/pqc/algorithms")
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) == 10

    ml_kem = client.get("/api/v1/pqc/algorithms?standard=FIPS%20203").json()["items"]
    assert len(ml_kem) == 3
    kem_768 = next(a for a in ml_kem if a["name"] == "ML-KEM-768")
    assert kem_768["public_key_bytes"] == 1184
    assert kem_768["artifact_bytes"] == 1088
    assert kem_768["shared_secret_bytes"] == 32

    slh = client.get("/api/v1/pqc/algorithms?standard=FIPS%20205").json()["items"]
    assert any(a["name"] == "SLH-DSA-SHA2-128s" and a["artifact_bytes"] == 7856 for a in slh)


def test_pqc_compare_and_unknown_404():
    r = client.get("/api/v1/pqc/compare/ML-KEM-768")
    assert r.status_code == 200
    body = r.json()
    assert body["baseline"] == "X25519"
    assert body["pqc_wire_bytes"] == 2272
    assert body["classical_wire_bytes"] == 64
    assert body["wire_overhead_ratio"] == 35.5

    bad = client.get("/api/v1/pqc/compare/NONEXISTENT-PQC")
    assert bad.status_code == 404
