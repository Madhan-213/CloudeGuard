"""API authentication, input sanitization, and path safety helpers."""

from __future__ import annotations

import hmac
import re
from pathlib import Path
from typing import Optional

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from app.config import Settings, get_settings


api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)

_SAFE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,127}$")
_REGION_PATTERN = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
_ACCOUNT_ID_PATTERN = re.compile(r"^\d{12}$")


def verify_api_key(
    request: Request,
    x_api_key: Optional[str] = Security(api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> str:
    """Validate API authentication via X-API-Key header or Bearer token.

    Fails closed when auth is enabled and the server key is unset or invalid.
    """
    if not settings.auth_enabled:
        return "auth-disabled"

    expected = (settings.api_key or "").strip()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is enabled but CLOUDGUARD_API_KEY is not configured.",
        )

    provided = x_api_key or (bearer.credentials if bearer else None)
    if not provided or not hmac.compare_digest(provided.strip(), expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API credentials. Provide X-API-Key or Authorization: Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return "authenticated"


def validate_safe_id(value: str, label: str = "ID") -> str:
    """Reject identifiers containing path traversal or unsafe characters."""
    if not value or not _SAFE_ID_PATTERN.match(value):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {label} format.",
        )
    return value


def validate_region_name(region: str) -> str:
    """Validate AWS region format."""
    cleaned = region.strip().lower()
    if not _REGION_PATTERN.match(cleaned):
        raise ValueError(f"Invalid AWS region format: {region!r}")
    return cleaned


def is_valid_account_id(account_id: str) -> bool:
    return bool(_ACCOUNT_ID_PATTERN.match(account_id.strip()))


def safe_report_path(reports_dir: Path, filename: str) -> Path:
    """Resolve a report file path safely inside reports_dir (prevents traversal)."""
    cleaned = Path(filename).name
    if cleaned != filename or ".." in filename or "/" in filename or "\\" in filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid report filename.",
        )
    resolved = (reports_dir / cleaned).resolve()
    if resolved.parent != reports_dir.resolve():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Access denied outside reports directory.",
        )
    return resolved


def mask_account_id(account_id: Optional[str]) -> str:
    """Mask middle digits of an AWS account ID for public-safe logging if needed."""
    if not account_id or len(account_id) != 12:
        return account_id or "unknown"
    return f"{account_id[:4]}****{account_id[-4:]}"
