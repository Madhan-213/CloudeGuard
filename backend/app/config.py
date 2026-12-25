"""Application configuration via environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Typed runtime settings loaded from environment / .env file."""

    model_config = SettingsConfigDict(
        env_prefix="CLOUDGUARD_",
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Application
    app_name: str = "CloudGuard"
    app_version: str = "1.0.0"
    env: str = "development"
    log_level: str = "INFO"
    host: str = "127.0.0.1"
    port: int = 8000

    # Security / API Auth
    auth_enabled: bool = True
    api_key: str = "cloudguard-dev-key-change-me"

    # CORS (comma-separated string or list)
    cors_origins: str = (
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:3000,http://127.0.0.1:3000"
    )

    # Database & Reports
    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'data' / 'cloudguard.db').as_posix()}"
    reports_dir: str = str(PROJECT_ROOT / "reports")
    demo_inventory_path: str = str(PROJECT_ROOT / "demo" / "demo_inventory.json")

    # Rate Limiting
    rate_limit_default: str = "120/minute"
    rate_limit_scan: str = "10/minute"

    # AWS Defaults (credentials are NEVER stored in config/DB)
    default_regions: str = "us-east-1,us-west-2,ap-south-1"
    aws_max_attempts: int = 5
    aws_connect_timeout: int = 10
    aws_read_timeout: int = 30

    # Scan Concurrency
    max_concurrent_scans: int = 2
    access_key_max_age_days: int = 90
    inactive_user_days: int = 90

    @field_validator("aws_max_attempts")
    @classmethod
    def clamp_retries(cls, value: int) -> int:
        return max(1, min(value, 10))

    @property
    def cors_origin_list(self) -> list[str]:
        origins = [item.strip() for item in self.cors_origins.split(",") if item.strip()]
        # Never allow wildcard with credentials in production
        if self.env.lower() == "production" and "*" in origins:
            return [o for o in origins if o != "*"]
        return origins

    @property
    def default_region_list(self) -> list[str]:
        return [item.strip() for item in self.default_regions.split(",") if item.strip()]

    @property
    def resolved_reports_dir(self) -> Path:
        path = Path(self.reports_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path.resolve()


@lru_cache
def get_settings() -> Settings:
    return Settings()
