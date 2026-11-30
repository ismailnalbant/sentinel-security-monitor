# Sentinel Threat Model

## Purpose

Sentinel ingests normalized security events, evaluates defensive detection rules, creates alerts, and supports analyst workflows for assets and incidents. This document describes the current trust boundaries and the controls expected around the application.

## Assets to protect

- User credentials and password hashes
- JWT signing secret and bootstrap administrator credentials
- Security events, alert records, and incident details
- Asset inventory and operational metadata
- Audit records and database integrity

## Trust boundaries

1. **Event producers to API:** Incoming event payloads are untrusted. Pydantic validation checks field sizes, IP addresses, severity values, and timezone-aware timestamps.
2. **API to persistence:** SQLAlchemy parameterization is used for database access. Event fingerprints support duplicate suppression.
3. **Users to privileged operations:** Bearer-token authentication identifies the active database user; role checks gate sensitive operations.
4. **Application to operator environment:** Secrets and database configuration are supplied through environment variables rather than source-code defaults.

## Main threats and current mitigations

| Threat | Current mitigation | Remaining work |
|---|---|---|
| Unauthorized API access | JWT authentication and active-user lookup | Token revocation and refresh-token rotation |
| Privilege misuse | Role checks for ingestion, user administration, rules, and audit access | Broader RBAC matrix and policy tests |
| Password disclosure | Argon2 password hashing | Password reset and credential lifecycle |
| Malformed event data | Pydantic validation and bounded fields | Collector-specific validation profiles |
| Duplicate event submission | SHA-256 event fingerprint and unique constraint | Concurrency-safe conflict handling and retention policy |
| Secret leakage | Required non-placeholder signing/bootstrap secrets | External secret manager integration |
| Cross-origin browser access | Configurable CORS allowlist; wildcard rejected in production | Environment-specific deployment review |
| Audit gaps | Audit records for key administrative operations | Expand coverage and define retention/tamper-evidence controls |
| Resource exhaustion | Request and query size bounds | API rate limiting and ingestion quotas |

## Operational assumptions

- The operator controls the host, database, network, and secret store.
- Only authorized users and systems can reach the API.
- Production deployments terminate TLS at a trusted ingress.
- Security event content may contain sensitive information and must be minimized, redacted, and access-controlled.

## Out of scope

The current project does not provide endpoint agents, Windows Event Log or Syslog collectors, automated host isolation, exploit execution, threat-intelligence enrichment, or a production-certified SIEM capability.

## Safe validation

Use the included synthetic fixtures and documentation-only IP ranges. Do not test against third-party systems without explicit authorization. A passing CI workflow is not equivalent to a penetration test, compliance assessment, or independent security audit.
