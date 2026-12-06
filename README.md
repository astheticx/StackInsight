# StackInsight

**AI-powered DevSecOps security analysis platform**

StackInsight scans public GitHub repositories with Semgrep, OSV-Scanner, and Checkov, with optional ZAP Baseline runtime scanning. The dashboard combines findings, Gemini analysis, deterministic cross-scanner correlations, risk scoring, and remediation priorities.

## Local development

### Backend

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

The local backend requires Git, Semgrep, OSV-Scanner, and Checkov on `PATH`. Optional ZAP Baseline scans use the local Docker installation. Set `GEMINI_API_KEY` in the backend environment to enable Gemini; it is never a frontend setting.

### Frontend

```powershell
cd frontend
npm ci
$env:VITE_API_BASE_URL = "http://localhost:8000"
npm run dev
```

`VITE_API_BASE_URL` is embedded into the frontend at build time. If unset, it defaults to `http://localhost:8000`. For a deployed frontend, set it to the public HTTPS API origin before building.

## Local backend container

Create `backend/.env` from `backend/.env.example` if you need local backend settings or Gemini. Compose loads that file at runtime only; it is excluded from the Docker build context and image.
The backend image pins OSV-Scanner 2.7.1 and selects the binary matching its Linux image architecture.

```powershell
docker compose up --build -d
docker compose ps
curl.exe http://localhost:8000/api/health
docker compose exec backend git --version
docker compose exec backend semgrep --version
docker compose exec backend osv-scanner --version
docker compose exec backend checkov --version
```

Run the frontend outside Compose with `VITE_API_BASE_URL=http://localhost:8000` to exercise the containerized API. The container has no Docker Engine or host Docker socket, so ZAP is skipped there as an optional scanner. The normal host-based local backend and its ZAP Docker workflow remain unchanged.

## Configuration

| Variable | Purpose |
|---|---|
| `HOST` / `PORT` | Backend bind address and port; defaults to `0.0.0.0:8000`. |
| `CORS_ORIGINS` | Comma-separated exact HTTP(S) frontend origins. Unset retains the local Vite origins. Wildcards and URL paths are rejected. |
| `GEMINI_API_KEY` | Backend-only secret; configure at runtime, never in the frontend or image. |
| `GEMINI_MODEL` | Optional backend Gemini model override. |
| `AI_MAX_FINDINGS` | Maximum findings sent to Gemini; the example configuration sets this to `3`. |
| `VITE_API_BASE_URL` | Public API base URL embedded in the frontend build; not a secret. |

See `backend/.env.example` and `frontend/.env.example` for local examples. Do not commit environment files or include secrets in Docker build arguments.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Backend health check |
| `POST` | `/api/repositories/prepare` | Prepare a public GitHub repository |
| `POST` | `/api/scans/semgrep` | Run the unified scan pipeline |

## Deployment safety

Phase 8A provides container packaging and local verification; it does not select a cloud provider. Scan clones and reports are temporary and cleaned up. The Compose backend intentionally has no Docker Engine/socket access, so ZAP remains optional there.

Do not expose unrestricted ZAP scanning of arbitrary user-supplied internet targets publicly until target authorization, rate limiting, and target restrictions are designed. A deployed scanner can reach only network targets accessible from its hosting environment; `localhost` is not the user’s computer.

## Validation

```powershell
cd backend
.\venv\Scripts\python.exe -m unittest discover -s tests -v
cd ..\frontend
npm test
npm run build
npm run lint
```
