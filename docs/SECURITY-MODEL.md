# Security model

Sentinel is a defensive monitoring project for systems the operator owns or is authorized to monitor. It does not scan arbitrary networks, exploit systems, or automatically block remote hosts.

## Current controls
- Password hashing using Argon2.
- Signed, expiring JWT access tokens.
- Authenticated event ingestion and read APIs.
- Pydantic validation and bounded pagination.
- Configurable CORS origins.
- Non-root container user.
- Audit records for login and alert status changes.

## Production hardening still required
- Replace bootstrap credentials and JWT secret.
- Use HTTPS behind a trusted reverse proxy.
- Add refresh-token rotation and revocation.
- Add account lockout/rate limiting and MFA.
- Apply role-specific permissions to all write endpoints.
- Use Alembic migrations and database backups.
- Review retention, privacy, and access policies for collected logs.
