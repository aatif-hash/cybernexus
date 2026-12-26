"""Milestone 06 defensive Attack Surface (CT/crt.sh) & TLS Protocol Analyzer."""

from datetime import datetime, timezone
import re
from typing import Any

_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON", "CBC")


def validate_domain(domain: str) -> str:
    clean = domain.strip().lower().rstrip(".")
    if not clean or len(clean) > 253 or not _DOMAIN_RE.match(clean):
        raise ValueError("Invalid domain name (provide bare hostname, e.g. example.com)")
    return clean


def parse_crtsh_entries(entries: list[dict[str, Any]], root_domain: str) -> dict[str, Any]:
    """Normalize and deduplicate Certificate Transparency (crt.sh) JSON records."""
    root = validate_domain(root_domain)
    discovered: set[str] = set()
    for row in entries:
        raw_names = str(row.get("name_value", "")).splitlines()
        for name in raw_names:
            host = name.strip().lower().lstrip("*.").rstrip(".")
            if host == root or host.endswith(f".{root}"):
                if _DOMAIN_RE.match(host):
                    discovered.add(host)
    sorted_hosts = sorted(discovered)
    return {
        "source": "Certificate Transparency (crt.sh)",
        "root_domain": root,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "count": len(sorted_hosts),
        "subdomains": sorted_hosts,
    }


def assess_tls_profile(tls_version: str, cipher_suite: str) -> dict[str, Any]:
    ver = tls_version.strip().upper()
    cipher = cipher_suite.strip().upper()
    findings: list[str] = []

    if ver in ("SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"):
        grade = "F"
        status = "CRITICAL"
        findings.append(f"Deprecated protocol version ({tls_version}); upgrade to TLS 1.3.")
    elif ver == "TLSV1.3":
        grade = "A"
        status = "STRONG"
    elif ver == "TLSV1.2":
        grade = "B"
        status = "ACCEPTABLE"
        findings.append("TLS 1.2 is acceptable with AEAD ciphers; prefer TLS 1.3.")
    else:
        grade = "C"
        status = "UNKNOWN"
        findings.append(f"Unrecognized TLS version string: {tls_version}")

    matched_weak = [tok for tok in _WEAK_CIPHER_TOKENS if tok in cipher]
    if matched_weak:
        grade = "F" if "RC4" in matched_weak or "NULL" in matched_weak or "EXPORT" in matched_weak else "D"
        status = "WEAK" if grade == "D" else "CRITICAL"
        findings.append(f"Weak cipher indicators detected: {', '.join(matched_weak)}.")

    if ver == "TLSV1.2" and not matched_weak and ("GCM" in cipher or "CHACHA20" in cipher):
        grade = "A"
        status = "STRONG"

    return {
        "tls_version": tls_version.strip(),
        "cipher_suite": cipher_suite.strip(),
        "grade": grade,
        "status": status,
        "findings": findings,
    }
