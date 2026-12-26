"""Milestone 08 Research Studio: reproducible benchmarks, untrusted log triage & knowledge hub."""

from datetime import datetime, timezone
import hashlib
import hmac
import platform
import re
import statistics
import time
from typing import Any

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SUSPICIOUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SQLI_INDICATOR", re.compile(r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table)", re.I)),
    ("PATH_TRAVERSAL", re.compile(r"(\.\./|\.\.\\|%2e%2e%2f)", re.I)),
    ("XSS_INDICATOR", re.compile(r"(<script\b|javascript:|onerror\s*=)", re.I)),
    ("AUTH_FAILURE", re.compile(r"\b(401|403|failed password|invalid credentials|unauthorized)\b", re.I)),
)

KNOWLEDGE_HUB: tuple[dict[str, str], ...] = (
    {"id": "FIPS-203", "title": "ML-KEM (Module-Lattice-Based KEM)", "category": "PQC", "org": "NIST", "url": "https://csrc.nist.gov/pubs/fips/203/final"},
    {"id": "FIPS-204", "title": "ML-DSA (Module-Lattice-Based Digital Signature)", "category": "PQC", "org": "NIST", "url": "https://csrc.nist.gov/pubs/fips/204/final"},
    {"id": "FIPS-205", "title": "SLH-DSA (Stateless Hash-Based Digital Signature)", "category": "PQC", "org": "NIST", "url": "https://csrc.nist.gov/pubs/fips/205/final"},
    {"id": "FIPS-180-4", "title": "Secure Hash Standard (SHA-256 / SHA-512)", "category": "CRYPTO", "org": "NIST", "url": "https://csrc.nist.gov/pubs/fips/180-4/upd1/final"},
    {"id": "RFC-4231", "title": "Identifiers and Test Vectors for HMAC-SHA-224/256/384/512", "category": "CRYPTO", "org": "IETF", "url": "https://datatracker.ietf.org/doc/html/rfc4231"},
    {"id": "CVSS-3.1", "title": "Common Vulnerability Scoring System v3.1 Specification", "category": "VULN", "org": "FIRST", "url": "https://www.first.org/cvss/v3.1/specification-document"},
    {"id": "OWASP-ASVS", "title": "Application Security Verification Standard", "category": "APPSEC", "org": "OWASP", "url": "https://owasp.org/www-project-application-security-verification-standard/"},
    {"id": "CISA-KEV", "title": "Known Exploited Vulnerabilities Catalog", "category": "THREAT", "org": "CISA", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
)


def run_crypto_benchmark(algorithm: str = "sha256", payload_bytes: int = 1024, iterations: int = 200) -> dict[str, Any]:
    algo = algorithm.strip().lower()
    if algo not in ("sha256", "hmac-sha256"):
        raise ValueError("Supported algorithms: sha256, hmac-sha256")
    size = max(1, min(payload_bytes, 65536))
    iters = max(10, min(iterations, 2000))
    data = b"\x5a" * size
    key = b"cybernexus-benchmark-key"

    timings_us: list[float] = []
    for _ in range(iters):
        t0 = time.perf_counter_ns()
        if algo == "sha256":
            hashlib.sha256(data).digest()
        else:
            hmac.new(key, data, hashlib.sha256).digest()
        t1 = time.perf_counter_ns()
        timings_us.append((t1 - t0) / 1000.0)

    mean_us = statistics.fmean(timings_us)
    return {
        "algorithm": algo,
        "payload_bytes": size,
        "iterations": iters,
        "measured_at": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "system": platform.system(),
            "machine": platform.machine(),
        },
        "stats": {
            "min_us": round(min(timings_us), 3),
            "median_us": round(statistics.median(timings_us), 3),
            "mean_us": round(mean_us, 3),
            "stdev_us": round(statistics.pstdev(timings_us), 3),
            "ops_per_sec": round(1_000_000.0 / mean_us, 1) if mean_us > 0 else 0.0,
        },
    }


def analyze_untrusted_logs(lines: list[str]) -> dict[str, Any]:
    """Deterministic, evidence-grounded log triage treating all log text as untrusted data."""
    findings: list[dict[str, Any]] = []
    ips: set[str] = set()
    counts: dict[str, int] = {}

    for idx, line in enumerate(lines, start=1):
        text = str(line)
        for ip in _IPV4_RE.findall(text):
            ips.add(ip)
        for label, pattern in _SUSPICIOUS_PATTERNS:
            if pattern.search(text):
                counts[label] = counts.get(label, 0) + 1
                findings.append({"line": idx, "indicator": label, "excerpt": text[:240]})

    return {
        "lines_analyzed": len(lines),
        "autonomous_actions_taken": False,
        "input_trust_level": "UNTRUSTED",
        "unique_ipv4_count": len(ips),
        "unique_ipv4s": sorted(ips),
        "indicator_counts": counts,
        "findings": findings[:200],
    }


def search_knowledge_hub(query: str = "") -> list[dict[str, str]]:
    q = query.strip().lower()
    if not q:
        return list(KNOWLEDGE_HUB)
    return [
        entry
        for entry in KNOWLEDGE_HUB
        if q in entry["id"].lower()
        or q in entry["title"].lower()
        or q in entry["category"].lower()
        or q in entry["org"].lower()
    ]
