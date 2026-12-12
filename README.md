# PkgGuard — Package Security & Vulnerability Watchlist API

A **No-AI** production-style REST API built with **FastAPI**, **PostgreSQL**, **SQLAlchemy**, **httpx**, and **Docker**. Developers register projects, manage or bulk-import dependencies (`requirements.txt`), run asynchronous security vulnerability scans against the public **OSV.dev** API, and inspect persisted scan history.

## Live Deployment (Railway)

- **Base URL:** https://pkgguard-api-production.up.railway.app
- **Swagger UI:** https://pkgguard-api-production.up.railway.app/docs
- **OpenAPI JSON:** https://pkgguard-api-production.up.railway.app/openapi.json
- **Health Check:** https://pkgguard-api-production.up.railway.app/health

---

## Tech Stack

- **Web Framework:** FastAPI + Uvicorn
- **Database & ORM:** PostgreSQL 16 + SQLAlchemy 2 (`psycopg` v3)
- **External Integration:** Async `httpx.AsyncClient` calling `https://api.osv.dev/v1/query`
- **Validation & Config:** Pydantic v2 + `python-dotenv`
- **Quality & Packaging:** `pytest`, `ruff`, `mypy`, Docker, Docker Compose

---

## Project Structure

```text
REST-service/
├── app.py                  # FastAPI routes, lifespan, logging, middleware & error handlers
├── config.py               # Environment variable settings
├── database.py             # SQLAlchemy engine, session dependency & health probe
├── models.py               # PostgreSQL ORM models (Project, Package, Scan)
├── schema.py               # Pydantic v2 request & response schemas
├── osv_service.py          # Async OSV.dev client & bounded-concurrency batch scanner
├── requirements_parser.py  # requirements.txt parser with comment/extra handling
├── exceptions.py           # Domain exception classes
├── tests/
│   ├── conftest.py         # Isolated test database & TestClient fixture
│   └── test_api.py         # CRUD, import, scan, and failure-path tests
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
├── requirements.txt
├── requirements-dev.txt
└── .env.example
```

---

## Setup & Run Locally

### Option 1: Full Stack with Docker Compose (Recommended)

```bash
cp .env.example .env
docker compose up --build
```

- API Swagger Docs: `http://127.0.0.1:8000/docs`
- Health Check: `http://127.0.0.1:8000/health`

### Option 2: Run FastAPI Locally + Postgres in Docker

```bash
# 1. Start PostgreSQL container
cp .env.example .env
docker compose up -d db

# 2. Install dependencies inside your virtual environment
pip install -r requirements-dev.txt

# 3. Start API server
uvicorn app:app --reload
```

---

## API Endpoints & Example Usage

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | App & PostgreSQL connectivity check (`503` if DB unavailable) |
| `POST` | `/projects` | Create project (`409` on duplicate name) |
| `GET` | `/projects` | List all projects |
| `GET` | `/projects/{project_id}` | Fetch project by ID (`404` if missing) |
| `DELETE` | `/projects/{project_id}` | Delete project and cascaded packages/scans |
| `POST` | `/projects/{project_id}/packages` | Add package (`409` on duplicate in project) |
| `GET` | `/projects/{project_id}/packages` | List packages in project |
| `PATCH` | `/packages/{package_id}` | Update package version |
| `DELETE` | `/packages/{package_id}` | Remove package |
| `POST` | `/projects/{project_id}/import` | Bulk import dependencies from `requirements.txt` |
| `POST` | `/projects/{project_id}/scan` | Run async OSV.dev scan & save report to PostgreSQL |
| `GET` | `/projects/{project_id}/scans` | List persisted scan reports (newest first) |

### Quick `curl` Walkthrough (Live API)

```bash
# 0. Health check
curl https://pkgguard-api-production.up.railway.app/health

# 1. Create a project
curl -X POST https://pkgguard-api-production.up.railway.app/projects \
  -H "Content-Type: application/json" \
  -d '{"project_name": "demo-app", "description": "Capstone service"}'

# 2. Add a package with a known older version
curl -X POST https://pkgguard-api-production.up.railway.app/projects/1/packages \
  -H "Content-Type: application/json" \
  -d '{"name": "jinja2", "version": "3.1.4", "ecosystem": "PyPI"}'

# 3. Run vulnerability scan
curl -X POST https://pkgguard-api-production.up.railway.app/projects/1/scan

# 4. Fetch persisted scan history
curl https://pkgguard-api-production.up.railway.app/projects/1/scans
```

*(For local testing, replace `https://pkgguard-api-production.up.railway.app` with `http://127.0.0.1:8000`.)*

---

## Validation (Tests, Lint, Type Check)

```bash
pytest -v
ruff check .
mypy .
```

---

## Credits & Development Transparency

- **Core Schemas & Initial OSV Concept:** Designed and authored by **Ashish Yadav** ([@ashishyadav-dev](https://github.com/ashishyadav-dev)) — specifically the core Pydantic schemas (`schema.py`) and initial OSV API lookup structure.
- **AI Coding Agent Implementation:** Once the core schemas and domain design were set, the remaining implementation (`database.py`, `models.py`, `app.py`, `osv_service.py`, `requirements_parser.py`, `tests/`, Docker configuration, and docs) was completed with an AI coding agent so I could move on to studying the next topic, with the final codebase verified via `pytest`, `ruff`, and `mypy`.

---

## Validation Catch During Build

- **Schema-to-ORM & Client Wiring:** During integration review between the initial `schema.py` / `osv_service.py` drafts and PostgreSQL/SQLAlchemy models, `created_at` needed to be typed as `datetime` with `ConfigDict(from_attributes=True)` for ORM serialization, and the `httpx.AsyncClient` lifecycle needed explicit timeouts (`osv_timeout_seconds`) and structured exception mapping (`502`/`503`/`504`) instead of an unguarded `client.post(...)` call.
- **Verification:** Caught via schema-to-ORM roundtrip verification, `mypy`, `ruff`, and mocked upstream failure tests (`pytest -v`).
