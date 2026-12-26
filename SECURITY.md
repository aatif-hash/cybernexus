# Security Policy

## Scope & Authorized Use
CYBERNEXUS is strictly a **defensive cybersecurity intelligence, cryptography, and research platform**. Only authorized telemetry, public threat feeds, and lab-owned assets should ever be monitored or analyzed.

## Design Standards
- Targets OWASP ASVS controls for authentication, RBAC, session handling, input validation, rate limiting, and audit logging as milestones progress.
- External threat feeds, logs, and user inputs are treated as **untrusted data**.
- Cryptography helpers rely solely on vetted libraries (`pyca/cryptography` and browser Web Crypto API) validated against NIST/RFC test vectors — no custom cryptographic primitives.
- Secrets must stay in `.env` (ignored by Git) or a secret manager, never committed to the repository.

## Reporting a Vulnerability
If you find a security issue in this repository, please open a **GitHub Security Advisory** (private vulnerability reporting) on the repository instead of posting exploit details in a public issue.
