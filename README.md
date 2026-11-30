<div align="center">

# SENTINEL
### Security Event Monitoring & Threat Detection Platform

**A defensive, modular SIEM-style platform for collecting security events, detecting suspicious activity, and managing alerts.**

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Database-4169E1?logo=postgresql)
![React](https://img.shields.io/badge/React-Dashboard-61DAFB?logo=react&logoColor=black)
![License](https://img.shields.io/badge/License-MIT-green)

</div>

> **Status: Early development (v0.1.0).** This is an actively developed portfolio project, not a certified SIEM or production security product. Capabilities and roadmap items are distinguished below.

## Overview
Sentinel is a defensive security monitoring application designed to ingest authorized security telemetry, normalize events, evaluate detection rules, and help analysts review alerts. It begins as a modular monolith so it can be developed and operated locally without mandatory paid infrastructure.

## Current capabilities
- Authenticated REST API with expiring JWT access tokens.
- Argon2 password hashing.
- Validated security-event ingestion with duplicate fingerprinting.
- Rule-based detection for repeated authentication failures.
- Alert lifecycle and audit records.
- Dashboard summary API and React/TypeScript overview UI.
- SQLite local development; PostgreSQL configuration for containerized environments.
- Pytest, Ruff, Bandit, pip-audit, and GitHub Actions CI foundation.

## Architecture
See [Architecture](docs/ARCHITECTURE.md) and [Security Model](docs/SECURITY-MODEL.md).

## Local backend setup
Requires Python 3.11 or newer.

```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
Copy-Item .env.example .env
# Edit .env: set a unique JWT_SECRET and a strong bootstrap admin password.
uvicorn app.main:app --reload
```

Open http://localhost:8000/docs. The bootstrap administrator is configured through `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD`. Change all sample values before use; never expose a development instance with default credentials.

## Run backend tests
```powershell
cd backend
pytest -q
ruff check app tests
```

## Dashboard
```powershell
cd frontend
npm install
npm run dev
```
Set `VITE_API_URL` if the API is not available at `http://localhost:8000/api/v1`.

## Docker Compose (optional)
Docker is not required for local development. To use the PostgreSQL/Redis infrastructure stack, copy the root `.env.example` to `.env`, replace every sample secret, then run:

```bash
docker compose up --build
```

The initial API implementation currently uses synchronous detection. Redis is included as an infrastructure dependency for a future asynchronous processing phase and is not yet consumed by the request path.

## API surface (v0.1)
| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/health` | Health check |
| POST | `/api/v1/auth/login` | Obtain access token |
| GET | `/api/v1/auth/me` | Current identity |
| POST | `/api/v1/events/ingest` | Ingest one event |
| GET | `/api/v1/events` | List events |
| GET | `/api/v1/alerts` | List alerts |
| PATCH | `/api/v1/alerts/{id}` | Update alert status |
| GET | `/api/v1/dashboard/summary` | Dashboard metrics |

## Roadmap
- [x] Modular backend foundation
- [x] Authentication and event ingestion
- [x] Repeated-login detection rule
- [x] Alert lifecycle and dashboard summary
- [x] React overview dashboard foundation
- [ ] Alembic-managed schema migrations and richer RBAC
- [ ] Syslog and platform-specific log parsers
- [ ] Correlation engine and IOC enrichment
- [ ] Incident and asset management
- [ ] Async processing, observability, and load testing
- [ ] Deployment hardening and release documentation

## Responsible use
Use Sentinel only to monitor systems and data you own or are explicitly authorized to process. Sample IP addresses and events are synthetic. Do not ingest secrets, credentials, or unnecessary personal data.

## License
MIT. See [LICENSE](LICENSE).
