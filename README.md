# StackInsight

**AI-powered DevSecOps security analysis platform**

StackInsight analyzes public GitHub repositories and presents normalized security findings, AI explanations, deterministic cross-scanner correlations, risk scoring, and remediation priorities.

## Live demo

- **Frontend:** [stackinsight-frontend.onrender.com](https://stackinsight-frontend.onrender.com)
- **Backend API:** [stackinsight-backend.onrender.com](https://stackinsight-backend.onrender.com)
- **Health check:** [stackinsight-backend.onrender.com/api/health](https://stackinsight-backend.onrender.com/api/health)

The public deployment provides the React/Vite frontend, FastAPI backend, Semgrep, OSV-Scanner, Checkov, Gemini analysis, risk scoring, the unified dashboard, and deterministic correlation/prioritization. A hosted scan of **Vulnerable-Flask-App** has completed successfully.

## Hosted and local capabilities

| Capability | Public Render deployment | Full local deployment |
|---|---|---|
| Semgrep SAST | Available | Available |
| OSV-Scanner SCA | Available | Available |
| Checkov IaC/configuration | Available | Available |
| Gemini analysis | Available | Available |
| Risk scoring and dashboard | Available | Available |
| Deterministic correlation and prioritization | Available | Available |
| OWASP ZAP Baseline/passive DAST | **Disabled** | Available |

The hosted backend intentionally has no Docker Engine or socket access, so it does not execute ZAP. This is a deployment boundary, not a bug. ZAP remains available in the full local setup through the existing Docker-based workflow. Hosted OSV↔ZAP runtime confirmation is not available while hosted ZAP is disabled; other correlation functionality remains available.

## Scanner and prioritization overview

- **Semgrep** identifies source-code weaknesses (SAST).
- **OSV-Scanner** checks dependencies against vulnerability advisories (SCA).
- **Checkov** checks supported infrastructure and configuration files.
- **OWASP ZAP** performs optional Baseline/passive runtime scanning locally.
- **Gemini** explains selected findings and provides recommendations; it does not decide correlations.

Correlation is deterministic and conservative. Original findings and severities remain unchanged. Correlation groups preserve relationships and evidence; remediation priority is a separate P1–P5 heuristic based on original severity, with at most one-level promotion for strong cross-scanner or runtime confirmation.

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

The backend needs Git, Semgrep, OSV-Scanner, and Checkov available in the environment. The full local ZAP workflow additionally needs Docker. The API is available at `http://localhost:8000`; its health endpoint is `http://localhost:8000/api/health`.

### Frontend

```powershell
cd frontend
npm ci
$env:VITE_API_BASE_URL = "http://localhost:8000"
npm run dev
```

`VITE_API_BASE_URL` is embedded into the frontend at build time. If unset, it defaults to `http://localhost:8000`. For a frontend build, set it to the API’s public HTTPS origin.

## Docker and Compose

The backend image packages Git, Semgrep, OSV-Scanner, and Checkov. OSV-Scanner is pinned to version 2.7.1 with architecture-matched binaries. Compose does not provide the backend with Docker Engine/socket access, so ZAP is skipped there; run the backend natively for the full local ZAP workflow.

```powershell
docker compose up --build -d
docker compose ps
curl.exe http://localhost:8000/api/health
docker compose exec backend git --version
docker compose exec backend semgrep --version
docker compose exec backend osv-scanner --version
docker compose exec backend checkov --version
```

Run the frontend outside Compose with `VITE_API_BASE_URL=http://localhost:8000` to use the containerized API. Scan clones and reports are temporary and cleaned up.

## Configuration and secrets

| Variable | Purpose |
|---|---|
| `HOST` / `PORT` | Backend bind address and port; defaults to `0.0.0.0:8000`. |
| `CORS_ORIGINS` | Comma-separated exact HTTP(S) frontend origins. Unset retains local Vite origins; wildcards and URL paths are rejected. |
| `GEMINI_API_KEY` | Backend-only secret. Supply it at runtime; never put it in the frontend or a Docker image. |
| `GEMINI_MODEL` | Optional backend Gemini model override. |
| `AI_MAX_FINDINGS` | Maximum findings sent to Gemini; the example configuration sets this to `3`. |
| `VITE_API_BASE_URL` | Public API base URL embedded into the frontend build; not a secret. |

See `backend/.env.example` and `frontend/.env.example` for local examples. Do not commit environment files or pass secrets as Docker build arguments.

## DAST safety

Public hosted DAST is currently disabled. Do not expose unrestricted ZAP scanning of arbitrary user-supplied internet targets until target authorization, isolation, rate limiting, and target restrictions are designed. A deployed scanner can reach only targets accessible from its hosting environment; `localhost` does not refer to the user’s computer.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Backend health check |
| `POST` | `/api/repositories/prepare` | Prepare a public GitHub repository |
| `POST` | `/api/scans/semgrep` | Run the unified scan pipeline |

## Validation

```powershell
cd backend
.\venv\Scripts\python.exe -m unittest discover -s tests -v
cd ..\frontend
npm test
npm run build
npm run lint
```

## Project status

The public Render deployment is live and has completed a real Vulnerable-Flask-App scan. Hosted Semgrep, OSV-Scanner, Checkov, Gemini analysis, risk scoring, the dashboard, and deterministic correlation/prioritization are available. ZAP Baseline/passive DAST remains available locally and is not enabled in the public deployment.
