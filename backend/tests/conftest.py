"""Pytest fixtures for CloudGuard tests (isolated in-memory SQLite + test auth)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Configure isolated test environment BEFORE importing app modules
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["CLOUDGUARD_ENV"] = "test"
os.environ["CLOUDGUARD_AUTH_ENABLED"] = "true"
os.environ["CLOUDGUARD_API_KEY"] = "test-secret-api-key"
os.environ["CLOUDGUARD_DATABASE_URL"] = "sqlite:///:memory:"
os.environ["CLOUDGUARD_RATE_LIMIT_SCAN"] = "100/minute"
os.environ["CLOUDGUARD_RATE_LIMIT_DEFAULT"] = "500/minute"

from app.config import get_settings
from app.main import create_app
from app.models.base import Base, engine, init_db
from app.utils.logging import configure_logging


@pytest.fixture(autouse=True)
def reset_db():
    get_settings.cache_clear()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def api_headers() -> dict[str, str]:
    return {"X-API-Key": "test-secret-api-key"}


@pytest.fixture()
def client() -> TestClient:
    configure_logging("WARNING")
    init_db()
    app = create_app()
    with TestClient(app) as tc:
        yield tc
