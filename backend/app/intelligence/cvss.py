"""Milestone 05 FIRST CVSS v3.1 base scorer and CVE normalizer/deduplicator."""

import math
from typing import Any

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup_1(value: float) -> float:
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def severity_for_score(score: float) -> str:
    if score == 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def parse_cvss31_vector(vector: str) -> dict[str, str]:
    raw = vector.strip()
    if not raw.startswith("CVSS:3.1/"):
        raise ValueError("Vector must start with 'CVSS:3.1/'")
    metrics: dict[str, str] = {}
    for token in raw.removeprefix("CVSS:3.1/").split("/"):
        if ":" not in token:
            raise ValueError(f"Invalid metric token: {token}")
        k, v = token.split(":", 1)
        metrics[k] = v
    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    missing = [k for k in required if k not in metrics]
    if missing:
        raise ValueError(f"Missing required metrics: {', '.join(missing)}")
    return metrics


def calculate_cvss31_base(metrics: dict[str, str]) -> dict[str, Any]:
    try:
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        ui = _UI[metrics["UI"]]
        scope = metrics["S"]
        if scope not in ("U", "C"):
            raise KeyError("S")
        pr = (_PR_CHANGED if scope == "C" else _PR_UNCHANGED)[metrics["PR"]]
        c = _CIA[metrics["C"]]
        i = _CIA[metrics["I"]]
        a = _CIA[metrics["A"]]
    except KeyError as exc:
        raise ValueError(f"Invalid CVSS v3.1 metric value for {exc}") from exc

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        score = 0.0
    elif scope == "U":
        score = _roundup_1(min(impact + exploitability, 10.0))
    else:
        score = _roundup_1(min(1.08 * (impact + exploitability), 10.0))

    vector = (
        f"CVSS:3.1/AV:{metrics['AV']}/AC:{metrics['AC']}/PR:{metrics['PR']}"
        f"/UI:{metrics['UI']}/S:{scope}/C:{metrics['C']}/I:{metrics['I']}/A:{metrics['A']}"
    )
    return {
        "vector": vector,
        "base_score": score,
        "severity": severity_for_score(score),
    }


def normalize_and_dedupe(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize CVE IDs and deduplicate across sources while preserving attribution."""
    merged: dict[str, dict[str, Any]] = {}
    for rec in records:
        cve_raw = str(rec.get("cve_id", "")).strip().upper()
        if not cve_raw.startswith("CVE-"):
            continue
        source = str(rec.get("source", "UNKNOWN")).strip() or "UNKNOWN"
        existing = merged.get(cve_raw)
        if existing is None:
            merged[cve_raw] = {
                "cve_id": cve_raw,
                "vendor": str(rec.get("vendor", "")).strip(),
                "product": str(rec.get("product", "")).strip(),
                "summary": str(rec.get("summary", "")).strip(),
                "cvss_score": rec.get("cvss_score"),
                "sources": [source],
            }
        else:
            if source not in existing["sources"]:
                existing["sources"].append(source)
            if existing["cvss_score"] is None and rec.get("cvss_score") is not None:
                existing["cvss_score"] = rec.get("cvss_score")
            if not existing["summary"] and rec.get("summary"):
                existing["summary"] = str(rec.get("summary", "")).strip()
    return sorted(merged.values(), key=lambda x: x["cve_id"])
