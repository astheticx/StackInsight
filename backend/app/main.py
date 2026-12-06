import os
from urllib.parse import urlsplit

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.routes.repositories import router as repositories_router
from app.routes.scans import router as scans_router

DEFAULT_CORS_ORIGINS = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)


def parse_cors_origins(value: str | None = None) -> list[str]:
    """Parse comma-separated exact HTTP(S) origins, defaulting to local Vite."""
    if value is None:
        value = os.getenv("CORS_ORIGINS")
    if value is None or not value.strip():
        return list(DEFAULT_CORS_ORIGINS)

    origins = []
    for candidate in value.split(","):
        origin = candidate.strip().rstrip("/")
        if not origin:
            continue
        if "*" in origin:
            raise ValueError("CORS_ORIGINS must not contain wildcard origins.")

        parts = urlsplit(origin)
        try:
            parts.port
        except ValueError as error:
            raise ValueError(f"Invalid CORS origin: {origin}") from error
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.path
            or parts.query
            or parts.fragment
        ):
            raise ValueError(f"CORS_ORIGINS entries must be exact HTTP(S) origins: {origin}")
        if origin not in origins:
            origins.append(origin)

    return origins or list(DEFAULT_CORS_ORIGINS)


app = FastAPI(
    title="StackInsight API",
    description="AI-Powered DevSecOps Security Analysis Platform",
    version="0.3.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=parse_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Routers ─────────────────────────────────────────────────────────────────
app.include_router(repositories_router)
app.include_router(scans_router)


# ── Health check ────────────────────────────────────────────────────────────
@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "StackInsight API"}