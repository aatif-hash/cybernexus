# Contributing to CYBERNEXUS

CYBERNEXUS is built **one working module at a time** — no untested code dumps.

## Rules
1. **Honest Data Only**: Never present simulated or demo data as live threat intelligence. Always label source, freshness, and status (`LIVE`, `READY`, `DEMO DATA`, `CONFIG REQUIRED`, or `PLANNED`).
2. **Vetted Cryptography**: Use standards-conformant libraries (`pyca/cryptography`, Web Crypto API, or FIPS 203/204/205 compliant PQC libraries) backed by official test vectors.
3. **Secrets**: Never commit `.env`, API keys, tokens, or private datasets.
4. **Tests Required**: Every backend module change must pass:
   ```bash
   cd backend && python -m pytest
   ```

## Workflow
1. Fork or branch from `main` (e.g., `feat/m02-nvd-adapter`).
2. Implement one focused module or fix with tests.
3. Confirm GitHub Actions CI passes before opening a Pull Request.
