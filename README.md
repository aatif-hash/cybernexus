# CYBERNEXUS

![Milestone](https://img.shields.io/badge/Milestone-01%20Foundation-00C8F0?style=flat-square&labelColor=070B14)
![Backend](https://img.shields.io/badge/Backend-FastAPI%20%2B%20PostgreSQL%20%2B%20Redis-287BFF?style=flat-square&labelColor=070B14)
![Crypto](https://img.shields.io/badge/Crypto-AES--GCM%20%7C%20SHA--256%20%7C%20HMAC-17D6A0?style=flat-square&labelColor=070B14)
![License](https://img.shields.io/badge/License-MIT-A77BFF?style=flat-square&labelColor=070B14)

Research-grade **Cybersecurity Intelligence & Cryptography Research Platform** built as a modular monolith — one working, honestly labeled module at a time.

Author: **Aatif** ([@aatif-hash](https://github.com/aatif-hash))

> **Honesty Rule:** Every real-time indicator must be sourced and timestamped. Simulated/demo views in the browser preview (`docs/index.html`) are explicitly labeled `DEMO DATA`, and unconfigured external providers are marked `CONFIG REQUIRED` or `PLANNED`.

## Live Browser Preview (GitHub Pages Ready)
Enable **Settings → Pages → Deploy from branch (`main`, `/docs`)** in GitHub to serve `docs/index.html` immediately. The browser preview includes:
- **Live Web Crypto:** AES-256-GCM encrypt/decrypt, SHA-256, HMAC-SHA256 (RFC 4231 vector), and a 16×16 bit avalanche matrix
- **Live FIRST CVSS v3.1 Calculator** with vector string export
- **Local JWT Claim Inspector** with `alg: none` and expiry warnings
- **18-Module SOC Interface** using the exact CYBERNEXUS dark-navy/cyan design palette (`DEMO DATA` labeled on simulated maps/timelines)

## Quick Start (GitHub Codespaces — Recommended on Mobile / Low-Storage Devices)
1. Click **Code → Codespaces → Create codespace on main**.
2. Once the container finishes installing dependencies, run:
   ```bash
   docker compose up --build
   ```
3. Endpoints:
   - API health: `http://localhost:8000/health`
   - Overview JSON: `http://localhost:8000/api/v1/dashboard/overview`
   - CISA KEV adapter: `http://localhost:8000/api/v1/dashboard/kev?limit=10`
   - WebSocket gateway: `ws://localhost:8000/ws/dashboard`

## Run Backend Tests
```bash
cd backend && python -m pytest -v
```
GitHub Actions (`.github/workflows/ci.yml`) runs these NIST/RFC crypto vector checks and validates `docker-compose.yml` on every push and pull request.

## Design Tokens (CYBERNEXUS Identity)
| Token | Hex | Role |
|---|---|---|
| Deep background | `#070B14` | Primary canvas & shell |
| Panel navy | `#101B2D` | Sidebar & top bar |
| Card surface | `#142C45` | Glass cards & surfaces |
| Cyber cyan | `#00C8F0` | Primary accent & highlights |
| Electric blue | `#287BFF` | Interactive buttons & links |
| Success green | `#17D6A0` | Verified crypto & healthy status |
| Warning amber | `#F5B942` | Demo / config-required notices |
| Critical red | `#FF426D` | Critical CVSS & alerts |
| PQC violet | `#A77BFF` | Post-quantum modules & specs |

## Architecture
```mermaid
flowchart LR
  UI["Browser Preview / Next.js UI"] --> API["FastAPI Backend"]
  API --> PG["PostgreSQL 16"]
  API --> RD["Redis 7"]
  API --> WS["WebSocket Manager"]
  API --> KEV["CISA KEV Adapter"]
```

## 18-Module Roadmap
| # | Layer | Module | Milestone 01 Status |
|---|---|---|---|
| 1 | A · Intelligence | Global Security Command Center | Preview UI (`DEMO DATA`) |
| 2 | A · Intelligence | Threat Intelligence & IOC Explorer | CISA KEV adapter ready + Demo graph |
| 3 | A · Intelligence | Network Security Monitor | Architecture map |
| 4 | A · Intelligence | Vulnerability Intelligence & CVSS Lab | Live FIRST CVSS v3.1 calc |
| 5 | A · Intelligence | AI Security & Log Analyzer | Planned (P2) |
| 6 | A · Intelligence | Incident Response Center | Planned (P2) |
| 7 | A · Intelligence | Attack Surface & Asset Inventory | Planned (P1) |
| 8 | A · Intelligence | Threat Hunting & Detection Rules | Planned (P1) |
| 9 | B · Cryptography | Modern Cryptography Lab | Live AES-256-GCM (Web Crypto + Python) |
| 10 | B · Cryptography | Hashing, HMAC & Integrity Lab | Live SHA-256/HMAC + Avalanche matrix |
| 11 | B · Cryptography | Post-Quantum Cryptography Lab | NIST FIPS 203/204/205 specs |
| 12 | B · Cryptography | JWT, PKI & Certificate Inspector | Live local JWT decoder |
| 13 | B · Cryptography | Cryptographic Protocol Analyzer | Planned (P1) |
| 14 | C · Research | Cryptographic Benchmark Studio | Planned (P1) |
| 15 | C · Research | Security Research Workspace | Planned (P2) |
| 16 | C · Research | AI Research Assistant | Config required (P2) |
| 17 | C · Research | Security Knowledge Hub | Planned (P2) |
| 18 | C · Research | Administration, Reports & Integrations | Config required (P2) |

## Repository Structure
```text
cybernexus/
├── .devcontainer/devcontainer.json   # GitHub Codespaces config
├── .github/workflows/ci.yml          # Automated pytest + Docker Compose CI
├── .env.example                      # Safe env template (no real secrets)
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE                           # MIT
├── Makefile
├── SECURITY.md
├── docker-compose.yml                # PostgreSQL 16 + Redis 7 + FastAPI
├── docs/index.html                   # Live GitHub Pages SOC preview
├── frontend/tailwind.config.ts       # Exact CYBERNEXUS color tokens
└── backend/
    ├── Dockerfile
    ├── requirements.txt
    ├── app/
    │   ├── api/v1/dashboard.py
    │   ├── core/config.py
    │   ├── crypto/engine.py
    │   ├── database/models.py
    │   ├── intelligence/cisa_kev.py
    │   ├── main.py
    │   └── realtime/websocket.py
    └── tests/test_crypto.py
```

## License
MIT License — Copyright (c) 2026 **Aatif** ([@aatif-hash](https://github.com/aatif-hash)).
