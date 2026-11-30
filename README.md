# Sentinel Security Monitor

**A defensive SIEM-style platform for security event ingestion, rule-based threat detection, alert triage, asset inventory, and incident management.**

[![CI](https://github.com/ismailnalbant/sentinel-security-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/ismailnalbant/sentinel-security-monitor/actions/workflows/ci.yml)

> **Status:** Local functional release. Run the API and dashboard on your own Windows workstation; no hosting, Docker, domain, or paid service is required. See the limitations before using operational data.

## What it does

Sentinel accepts normalized security events, stores them, evaluates enabled detection rules, and raises risk-scored alerts. Analysts can review alerts, manage an asset inventory, create and update incidents, and inspect administrative audit records.

### Current capabilities

- JWT bearer authentication and Argon2 password hashing
- Role checks for privileged operations (admin, analyst, auditor foundations)
- Validated event ingestion with IPv4/IPv6 and timezone-aware timestamp checks
- SHA-256 event fingerprinting for duplicate suppression
- Rule-based detection for repeated authentication failures and password spraying
- Alert severity, risk score, event count, and status workflow
- Asset inventory create/list endpoints with dashboard registration workflow
- Incident create/list/update endpoints with dashboard creation and status workflow
- Detection rule listing and admin enable/disable control
- Administrative audit-log listing
- Dashboard summary backed by database counts
- Dashboard workflows for event ingestion, synthetic detection testing, asset creation, incident creation/status updates, alert resolution, and rule enable/disable controls
- OpenAPI documentation and GitHub Actions quality workflow

## Architecture

```text
Security sources / synthetic fixtures
             |
             v
       FastAPI ingestion
             |
      Pydantic validation
             |
    Event fingerprinting
             |
       SQLAlchemy ORM
             |
   Rule-based detection engine
             |
       Alerts + risk score
             |
   Analyst API / React dashboard
             |
     Incident + audit workflow
```

The first release is intentionally a modular monolith. This keeps local setup approachable while preserving clear boundaries between API, models, detection, and operations.

## Technology

| Area | Technology |
|---|---|
| API | Python 3.11+, FastAPI, Pydantic |
| Persistence | SQLAlchemy 2.x, SQLite (local), PostgreSQL driver |
| Authentication | JWT, Argon2 |
| Web UI | React, TypeScript, Vite |
| Quality | pytest, Ruff, Bandit, pip-audit, GitHub Actions |

## Quick start (Windows PowerShell)

**Recommended: one-time setup**

Clone the repository and open PowerShell in its root directory:

```powershell
git clone https://github.com/ismailnalbant/sentinel-security-monitor.git
cd sentinel-security-monitor
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\setup.ps1
```

The setup script checks Python 3.12 and Node.js 22+, creates the backend virtual environment, installs dependencies, asks you to choose the local administrator password, generates a unique JWT signing secret, creates the SQLite database schema, and installs frontend dependencies. Your local `backend/.env` is ignored by Git and is never uploaded.

**Start both applications**

```powershell
.\scripts\start.ps1
```

The script opens separate PowerShell windows for the API and dashboard:

- Dashboard: `http://127.0.0.1:5173`
- API documentation: `http://127.0.0.1:8000/docs`
- Health check: `http://127.0.0.1:8000/api/v1/health`

Sign in with `admin@sentinel.local` and the administrator password you entered during setup. Use **Generate 5 synthetic failures** on the Security events page to exercise the detection engine without connecting to any real system.

**Run the complete local verification**

```powershell
.\scripts\test.ps1
```

This runs Ruff, Alembic migration, pytest, Bandit, pip-audit, and the frontend production build.

### Manual setup (alternative)

Backend:

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
Copy-Item .env.example .env
```

Edit `.env` and replace both placeholder values: set a unique `JWT_SECRET` of at least 32 characters and a `BOOTSTRAP_ADMIN_PASSWORD` of at least 12 characters. Then run:

```powershell
alembic upgrade head
uvicorn app.main:app --reload --host 127.0.0.1
```

Frontend, in a second terminal:

```powershell
cd frontend
npm install
$env:VITE_API_URL = "http://127.0.0.1:8000/api/v1"
npm run dev
```

Open `http://127.0.0.1:5173`. The bootstrap administrator is created on first API startup after the database migration has been applied.

## API overview

All application routes are prefixed with `/api/v1`.

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/auth/login` | Obtain access token |
| GET | `/auth/me` | Current user |
| POST | `/events/ingest` | Ingest a normalized event |
| GET | `/events` | List events |
| GET | `/alerts` | List alerts |
| PATCH | `/alerts/{id}` | Update alert status (admin/analyst) |
| GET | `/rules` | List detection rules |
| PATCH | `/rules/{id}?enabled=true` | Enable/disable a rule (admin) |
| GET/POST | `/assets` | List/create assets |
| GET/POST | `/incidents` | List/create incidents |
| PATCH | `/incidents/{id}` | Update incident |
| GET | `/users` | List users (admin) |
| POST | `/users` | Provision a user and role (admin) |
| GET | `/audit-logs` | Read audit records (admin/auditor) |
| GET | `/dashboard/summary` | Database-backed dashboard metrics |
| GET | `/health` | API liveness check |

Example event:

```json
{
  "event_type": "authentication_failure",
  "source_ip": "192.0.2.45",
  "username": "analyst-test",
  "hostname": "lab-server-01",
  "severity": "medium",
  "source": "synthetic",
  "message": "Synthetic failed authentication",
  "event_timestamp": "2026-11-30T10:30:00Z",
  "raw_data": {"environment": "isolated-lab"}
}
```

Use documentation IP ranges and synthetic events in tests. Example events are provided under `sample-data/linux/`; starter rules are under `detection-rules/authentication/`. Do not upload real production logs or personal data to a public demo.

## Security notes

- Set unique secrets and credentials before deployment.
- Production configuration rejects placeholder secrets, wildcard CORS, and SQLite.
- Use HTTPS and a managed secret store in any hosted environment.
- Restrict ingestion credentials and API network access in real deployments.
- Treat raw event payloads as sensitive; redact credentials and personal data.
- Sentinel is a defensive monitoring tool. It does not exploit systems, perform credential attacks, or automatically block hosts.

## Limitations and roadmap

This repository is an early functional release, not a production-certified SIEM. Refresh-token rotation, API rate limiting, richer RBAC administration, Windows/Syslog collectors, external threat-intelligence providers, streaming updates, Windows Event Log/Syslog collectors, external threat-intelligence providers, streaming updates, advanced incident/asset editing, refresh-token rotation, rate limiting, and deployment hardening remain roadmap items. Alembic schema migrations are included; apply them with `alembic upgrade head`. Do not use it as the sole security control for a production environment.

## Project governance and security

- [Security policy](SECURITY.md) — vulnerability reporting and safe-use boundaries.
- [Threat model](docs/THREAT_MODEL.md) — protected assets, trust boundaries, mitigations, and known gaps.
- [Contributing guide](CONTRIBUTING.md) — local setup, quality checks, and pull request expectations.

## License

MIT. See [LICENSE](LICENSE).
