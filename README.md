# CYBERNEXUS

[https://img.shields.io/badge/Release-v1.0.0-00C8F0?style=flat-square&labelColor=070B14]
[https://img.shields.io/badge/Tests-26%2F26%20Passing-17D6A0?style=flat-square&labelColor=070B14]
[https://img.shields.io/badge/Backend-FastAPI%20%2B%20PostgreSQL%20%2B%20Redis-287BFF?style=flat-square&labelColor=070B14]
[https://img.shields.io/badge/Frontend-Next.js%2015%20%2B%20TypeScript-A77BFF?style=flat-square&labelColor=070B14]
[https://img.shields.io/badge/License-MIT-F5B942?style=flat-square&labelColor=070B14]

Research-grade **Cybersecurity Intelligence & Cryptography Research Platform** built as a modular monolith with **8 FastAPI routers**, **26/26 automated tests**, a **Next.js 15 + TypeScript** frontend shell, Docker Compose, GitHub Actions CI, and a live browser preview.

Author: **Aatif** ([@aatif-hash](https://github.com/aatif-hash)) · **Live Preview:** [aatif-hash.github.io/cybernexus](https://aatif-hash.github.io/cybernexus/)

> **Transparency Note:** Every metric and status is labeled honestly. Simulated UI telemetry in the browser preview is marked `DEMO DATA`, PQC endpoints run in `SPECS_ONLY` mode until `liboqs-python` is installed, the AI LLM assistant is `CONFIG_REQUIRED` (no hardcoded keys), and in-memory stores (auth audit logs, rate limiter, incident store) are structured to swap to PostgreSQL/Redis for multi-worker deployments.

## Completed Milestones (8 / 8)
| Milestone | Scope | API Prefix / Deliverable | Status |
|---|---|---|---|
| **M01** | Foundation, Docker, CI, Pages Preview & CISA KEV Adapter | `/api/v1/dashboard`, `docs/index.html` | **Complete ✅** |
| **M02** | Crypto REST API (`SHA-256`, `HMAC`, `AES-256-GCM`) & Next.js 15 Shell | `/api/v1/crypto`, `frontend/` | **Complete ✅** |
| **M03** | Post-Quantum Cryptography Lab (`FIPS 203/204/205`) | `/api/v1/pqc` (`SPECS_ONLY` / auto `LIBOQS_LIVE`) | **Complete ✅** |
| **M04** | Security Layer (`scrypt`, HS256 JWT, RBAC, Rate Limit, Audit Log) | `/api/v1/auth` | **Complete ✅** |
| **M05** | Vulnerability Intelligence, FIRST CVSS v3.1 & CVE Deduplication | `/api/v1/vulnerabilities` | **Complete ✅** |
| **M06** | Attack Surface (`crt.sh` CT Parser) & TLS Protocol Analyzer | `/api/v1/network` | **Complete ✅** |
| **M07** | Threat Hunting Rules, Incident Response & JWT Claim Inspector | `/api/v1/secops` | **Complete ✅** |
| **M08** | Benchmark Studio, Untrusted Log Analyzer & Knowledge Hub | `/api/v1/research` | **Complete ✅** |

## Quick Start
```bash
# Run full stack (Docker / GitHub Codespaces)
cp .env.example .env
docker compose up --build

# Run all 26 automated tests
cd backend && python -m pytest -v
