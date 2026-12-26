"""NIST Post-Quantum Cryptography (FIPS 203 / 204 / 205) parameter registry.

Provides verified standard byte sizes and honestly reports whether a live
post-quantum execution backend (liboqs / oqs) is installed at runtime.
"""

from dataclasses import asdict, dataclass
import importlib.util


@dataclass(frozen=True)
class PQCAlgorithm:
    name: str
    family: str
    standard: str
    kind: str  # "KEM" or "SIGNATURE"
    nist_category: int
    public_key_bytes: int
    secret_key_bytes: int
    artifact_bytes: int  # ciphertext bytes (KEM) or signature bytes (SIGNATURE)
    shared_secret_bytes: int | None
    basis: str


PQC_ALGORITHMS: tuple[PQCAlgorithm, ...] = (
    # FIPS 203 — ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)
    PQCAlgorithm("ML-KEM-512", "ML-KEM", "FIPS 203", "KEM", 1, 800, 1632, 768, 32, "MLWE"),
    PQCAlgorithm("ML-KEM-768", "ML-KEM", "FIPS 203", "KEM", 3, 1184, 2400, 1088, 32, "MLWE"),
    PQCAlgorithm("ML-KEM-1024", "ML-KEM", "FIPS 203", "KEM", 5, 1568, 3168, 1568, 32, "MLWE"),
    # FIPS 204 — ML-DSA (Module-Lattice-Based Digital Signature Algorithm)
    PQCAlgorithm("ML-DSA-44", "ML-DSA", "FIPS 204", "SIGNATURE", 2, 1312, 2560, 2420, None, "MLWE/MSIS"),
    PQCAlgorithm("ML-DSA-65", "ML-DSA", "FIPS 204", "SIGNATURE", 3, 1952, 4032, 3309, None, "MLWE/MSIS"),
    PQCAlgorithm("ML-DSA-87", "ML-DSA", "FIPS 204", "SIGNATURE", 5, 2592, 4896, 4627, None, "MLWE/MSIS"),
    # FIPS 205 — SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)
    PQCAlgorithm("SLH-DSA-SHA2-128s", "SLH-DSA", "FIPS 205", "SIGNATURE", 1, 32, 64, 7856, None, "Hash-based"),
    PQCAlgorithm("SLH-DSA-SHA2-128f", "SLH-DSA", "FIPS 205", "SIGNATURE", 1, 32, 64, 17088, None, "Hash-based"),
    PQCAlgorithm("SLH-DSA-SHA2-192s", "SLH-DSA", "FIPS 205", "SIGNATURE", 3, 48, 96, 16224, None, "Hash-based"),
    PQCAlgorithm("SLH-DSA-SHA2-256s", "SLH-DSA", "FIPS 205", "SIGNATURE", 5, 64, 128, 29792, None, "Hash-based"),
)

CLASSICAL_BASELINES = {
    "KEM": {"name": "X25519", "public_key_bytes": 32, "artifact_bytes": 32},
    "SIGNATURE": {"name": "Ed25519", "public_key_bytes": 32, "artifact_bytes": 64},
}


def has_liboqs() -> bool:
    return importlib.util.find_spec("oqs") is not None


def list_algorithms(kind: str | None = None, standard: str | None = None) -> list[dict]:
    items = PQC_ALGORITHMS
    if kind:
        items = tuple(a for a in items if a.kind.upper() == kind.upper())
    if standard:
        items = tuple(a for a in items if a.standard.upper() == standard.upper())
    return [asdict(a) for a in items]


def compare_against_classical(algorithm_name: str) -> dict | None:
    match = next((a for a in PQC_ALGORITHMS if a.name.upper() == algorithm_name.upper()), None)
    if match is None:
        return None
    base = CLASSICAL_BASELINES[match.kind]
    pqc_total = match.public_key_bytes + match.artifact_bytes
    base_total = base["public_key_bytes"] + base["artifact_bytes"]
    return {
        "algorithm": match.name,
        "standard": match.standard,
        "kind": match.kind,
        "baseline": base["name"],
        "pqc_wire_bytes": pqc_total,
        "classical_wire_bytes": base_total,
        "wire_overhead_ratio": round(pqc_total / base_total, 2),
        "pk_ratio": round(match.public_key_bytes / base["public_key_bytes"], 2),
        "artifact_ratio": round(match.artifact_bytes / base["artifact_bytes"], 2),
        "execution_mode": "LIBOQS_LIVE" if has_liboqs() else "SPECS_ONLY",
    }
