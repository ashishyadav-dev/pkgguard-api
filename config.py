import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

DEFAULT_DATABASE_URL = "postgresql+psycopg://postgres:postgres@localhost:5432/pkgguard"


def _parse_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    """Application configuration loaded from environment variables."""

    app_title: str = os.getenv("APP_TITLE", "PkgGuard — Package Vulnerability Watchlist API")
    app_version: str = os.getenv("APP_VERSION", "1.0.0")
    database_url: str = os.getenv("DATABASE_URL", DEFAULT_DATABASE_URL)
    osv_api_url: str = os.getenv("OSV_API_URL", "https://api.osv.dev/v1/query")
    osv_timeout_seconds: float = float(os.getenv("OSV_TIMEOUT_SECONDS", "10.0"))
    osv_max_concurrency: int = int(os.getenv("OSV_MAX_CONCURRENCY", "5"))
    log_level: str = os.getenv("LOG_LEVEL", "INFO").upper()
    max_import_bytes: int = int(os.getenv("MAX_IMPORT_BYTES", str(1024 * 1024)))
    cors_origins: tuple[str, ...] = tuple(_parse_csv(os.getenv("CORS_ORIGINS", "*")))


settings = Settings()
