from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_research_status_honest_ai_flag():
    r = client.get("/api/v1/research/status")
    assert r.status_code == 200
    assert r.json()["ai_llm_assistant"] in ("CONFIG_REQUIRED", "CONFIGURED")


def test_crypto_benchmark_returns_env_and_stats():
    r = client.post(
        "/api/v1/research/benchmark",
        json={"algorithm": "sha256", "payload_bytes": 512, "iterations": 50},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["environment"]["python"]
    assert body["stats"]["mean_us"] > 0
    assert body["stats"]["ops_per_sec"] > 0


def test_untrusted_log_analyzer():
    payload = {
        "lines": [
            "192.0.2.10 GET /search?q=1 UNION SELECT password FROM users 200",
            "192.0.2.11 POST /login 401 Unauthorized",
            "203.0.113.5 GET /../../etc/passwd 403",
        ]
    }
    r = client.post("/api/v1/research/logs/analyze", json=payload)
    assert r.status_code == 200
    body = r.json()
    assert body["autonomous_actions_taken"] is False
    assert body["input_trust_level"] == "UNTRUSTED"
    assert body["indicator_counts"]["SQLI_INDICATOR"] == 1
    assert body["indicator_counts"]["PATH_TRAVERSAL"] == 1
    assert body["indicator_counts"]["AUTH_FAILURE"] == 2
    assert body["unique_ipv4_count"] == 3


def test_knowledge_hub_search():
    all_items = client.get("/api/v1/research/knowledge").json()
    assert all_items["count"] >= 8
    pqc = client.get("/api/v1/research/knowledge?q=FIPS-203").json()
    assert pqc["count"] == 1
    assert pqc["items"][0]["id"] == "FIPS-203"
