# Contributing

Thanks for helping improve Sentinel Security Monitor.

## Development setup

The recommended Windows setup is one command from the repository root:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\\scripts\\setup.ps1
.\\scripts\\start.ps1
```

Run the full local verification suite with `\\scripts\\test.ps1`. The scripts use local SQLite and do not require Docker, hosting, or paid services.

The backend can also be developed manually without Docker.

### Backend

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
Copy-Item .env.example .env
```

Edit `.env` and set a unique `JWT_SECRET` (at least 32 characters) and `BOOTSTRAP_ADMIN_PASSWORD` (at least 12 characters). Then run:

```powershell
alembic upgrade head
uvicorn app.main:app --reload
```

### Frontend

In another terminal:

```powershell
cd frontend
npm install
$env:VITE_API_URL = "http://127.0.0.1:8000/api/v1"
npm run dev
```

## Before opening a pull request

Run the same core checks used by CI:

```powershell
cd backend
ruff check app tests
alembic upgrade head
pytest -q
bandit -q -r app
pip-audit --skip-editable
```

Then build the frontend:

```powershell
cd frontend
npm install
npm run build
```

## Pull request expectations

- Keep changes focused and explain the problem they solve.
- Add or update tests for behavior changes, especially authorization and validation.
- Update Alembic migrations when changing persistent models; do not rely on startup-time table creation.
- Document new configuration variables in `.env.example` and the README.
- Never include secrets, real security logs, or personal data in fixtures.
- Use synthetic events and isolated lab systems for security demonstrations.
- Describe known limitations and manual verification steps in the pull request.
