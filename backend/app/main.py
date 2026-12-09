"""FastAPI application entrypoint, security headers, CORS, and router registration."""

from contextlib import asynccontextmanager
import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import get_settings
from app.database import Base, engine
from app.routers import auth, files, share

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

settings = get_settings()


def _ensure_sqlite_columns() -> None:
    """Apply lightweight additive column migrations for existing SQLite databases."""
    if not str(engine.url).startswith("sqlite"):
        return
    with engine.begin() as conn:
        cols = [row[1] for row in conn.exec_driver_sql("PRAGMA table_info(shared_files)").fetchall()]
        if cols and "verification_mode" not in cols:
            conn.exec_driver_sql(
                "ALTER TABLE shared_files ADD COLUMN verification_mode VARCHAR(32) NOT NULL DEFAULT 'otp'"
            )
        if cols and "otp_to_owner" not in cols:
            conn.exec_driver_sql(
                "ALTER TABLE shared_files ADD COLUMN otp_to_owner BOOLEAN NOT NULL DEFAULT 0"
            )
        if cols and "wrapped_key" not in cols:
            conn.exec_driver_sql(
                "ALTER TABLE shared_files ADD COLUMN wrapped_key TEXT"
            )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite tables and storage directory on startup."""
    settings.storage_path.mkdir(parents=True, exist_ok=True)
    Base.metadata.create_all(bind=engine)
    _ensure_sqlite_columns()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version="1.0.0",
    description="Zero-knowledge AES-256-GCM encrypted file sharing API",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["Content-Disposition", "Retry-After"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach defensive HTTP security headers to every response."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-XSS-Protection"] = "0"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if request.url.path.startswith("/api/"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'self'"
        )
    else:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'"
        )
    if settings.ENVIRONMENT.lower() == "production":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.url.path.startswith("/api/auth") or request.url.path.startswith("/api/share"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.get("/api/health", tags=["Health"])
def health_check():
    """Simple health probe."""
    return {"status": "ok", "service": settings.APP_NAME}


app.include_router(auth.router)
app.include_router(files.router)
app.include_router(share.router)


def _register_spa_routes(application: FastAPI, dist_dir: Path) -> None:
    """Serve built React Vite assets and SPA routes when frontend/dist exists."""
    index_file = dist_dir / "index.html"
    if not index_file.exists():
        return

    assets_dir = dist_dir / "assets"
    if assets_dir.exists():
        application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="spa-assets")

    @application.get("/", include_in_schema=False)
    def serve_spa_root():
        return FileResponse(str(index_file))

    @application.get("/{full_path:path}", include_in_schema=False)
    def serve_spa_catchall(full_path: str):
        if full_path == "api" or full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found")
        candidate = (dist_dir / full_path).resolve()
        if candidate.is_file() and candidate.is_relative_to(dist_dir.resolve()):
            return FileResponse(str(candidate))
        return FileResponse(str(index_file))


_register_spa_routes(app, settings.frontend_dist_path)
