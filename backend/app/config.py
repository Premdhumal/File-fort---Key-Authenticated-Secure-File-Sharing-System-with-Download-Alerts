"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Runtime settings for the Secure File Sharing backend."""

    APP_NAME: str = "Secure File Sharing System"
    ENVIRONMENT: str = "development"
    FRONTEND_URL: str = "http://localhost:5173"
    FRONTEND_DIST_DIR: str = ""
    ALLOWED_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"
    RAILWAY_PUBLIC_DOMAIN: str = ""
    RENDER_EXTERNAL_URL: str = ""

    JWT_SECRET_KEY: str = "dev-insecure-change-me-in-production-32bytes"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 1440

    DATABASE_URL: str = f"sqlite:///{(BASE_DIR / 'secure_share.db').as_posix()}"
    STORAGE_DIR: str = str(BASE_DIR / "storage")
    MAX_FILE_SIZE_MB: int = 50

    MAX_FAILED_ATTEMPTS: int = 5
    RATE_LIMIT_REQUESTS: int = 10
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    RISK_OTP_THRESHOLD: int = 50

    SMTP_ENABLED: bool = False
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 465
    SMTP_USER: str = ""
    SMTP_APP_PASSWORD: str = ""
    SMTP_FROM_NAME: str = "SecureVault Share"
    BREVO_API_KEY: str = ""
    BREVO_SENDER_EMAIL: str = ""
    EMAIL_WEBHOOK_URL: str = ""
    EMAIL_WEBHOOK_SECRET: str = ""

    model_config = SettingsConfigDict(
        env_file=(str(BASE_DIR.parent / ".env"), str(BASE_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def resolved_frontend_url(self) -> str:
        default_local = "http://localhost:5173"
        if self.FRONTEND_URL and self.FRONTEND_URL.rstrip("/") != default_local:
            return self.FRONTEND_URL.rstrip("/")
        if self.RAILWAY_PUBLIC_DOMAIN.strip():
            domain = self.RAILWAY_PUBLIC_DOMAIN.strip().removeprefix("https://").removeprefix("http://")
            return f"https://{domain}".rstrip("/")
        if self.RENDER_EXTERNAL_URL.strip():
            return self.RENDER_EXTERNAL_URL.strip().rstrip("/")
        return self.FRONTEND_URL.rstrip("/")

    @property
    def allowed_origins_list(self) -> List[str]:
        origins = [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]
        resolved = self.resolved_frontend_url
        if resolved and resolved not in origins:
            origins.append(resolved)
        return origins

    @property
    def frontend_dist_path(self) -> Path:
        if self.FRONTEND_DIST_DIR.strip():
            p = Path(self.FRONTEND_DIST_DIR.strip())
            return p if p.is_absolute() else (BASE_DIR.parent / p).resolve()
        return (BASE_DIR.parent / "frontend" / "dist").resolve()

    @property
    def max_file_size_bytes(self) -> int:
        return self.MAX_FILE_SIZE_MB * 1024 * 1024

    @property
    def storage_path(self) -> Path:
        p = Path(self.STORAGE_DIR)
        if not p.is_absolute():
            p = (BASE_DIR / p).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p


@lru_cache
def get_settings() -> Settings:
    return Settings()
