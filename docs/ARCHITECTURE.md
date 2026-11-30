# Architecture

Sentinel starts as a modular monolith to keep deployment and operations approachable while preserving clear domain boundaries. The API layer validates and authenticates requests; ingestion normalizes events; the detection engine evaluates enabled rules; persistence stores events and alerts.

## Trust boundaries
- Ingestion payloads are untrusted input and are validated before persistence.
- API endpoints require a bearer token except health and root metadata.
- Role checks are centralized and should be applied to administrative mutations.
- Secrets are environment-provided and must never be committed.

## Evolution path
1. Add Alembic-managed schema migrations.
2. Move detection evaluation to an asynchronous worker/queue.
3. Add tenant scoping and per-tenant authorization before multi-tenant deployment.
4. Add durable event streaming (Kafka or equivalent) only when measured throughput requires it.
5. Add OpenTelemetry metrics, traces, and structured logs.
