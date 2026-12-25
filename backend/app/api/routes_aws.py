"""Health, AWS authentication, and safe settings endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query

from app.config import Settings, get_settings
from app.schemas.aws import AWSConnectionConfig, AWSIdentityResponse
from app.schemas.dashboard import SafeSettingsResponse
from app.schemas.scan import ALLOWED_SERVICES
from app.services.aws_client import AWSClientManager, list_local_profiles
from app.services.scan_manager import scan_manager
from app.utils.security import verify_api_key


router = APIRouter(tags=["System & AWS"])


@router.get("/api/health")
def health_check(settings: Settings = Depends(get_settings)) -> dict:
    """Public liveness/readiness check."""
    return {
        "status": "healthy",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.env,
        "auth_enabled": settings.auth_enabled,
        "active_scans": scan_manager.active_count(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/api/aws/identity", response_model=AWSIdentityResponse)
def get_aws_identity(
    region: str = Query(default="us-east-1", max_length=32),
    profile: str | None = Query(default=None, max_length=128),
    _auth: str = Depends(verify_api_key),
) -> AWSIdentityResponse:
    """Inspect current AWS caller identity via STS GetCallerIdentity."""
    conn = AWSConnectionConfig(
        auth_method="profile" if profile else "default_chain",
        profile_name=profile,
        region=region,
    )
    return AWSClientManager(conn).validate_identity()


@router.post("/api/aws/validate", response_model=AWSIdentityResponse)
def validate_aws_connection(
    payload: AWSConnectionConfig,
    _auth: str = Depends(verify_api_key),
) -> AWSIdentityResponse:
    """Validate AWS authentication configuration (profile, chain, IAM role, or transient STS)."""
    return AWSClientManager(payload).validate_identity()


@router.get("/api/settings", response_model=SafeSettingsResponse)
def get_safe_settings(
    settings: Settings = Depends(get_settings),
    _auth: str = Depends(verify_api_key),
) -> SafeSettingsResponse:
    """Return non-secret application settings for the Settings UI page."""
    return SafeSettingsResponse(
        app_name=settings.app_name,
        app_version=settings.app_version,
        environment=settings.env,
        auth_enabled=settings.auth_enabled,
        default_regions=settings.default_region_list,
        aws_max_attempts=settings.aws_max_attempts,
        access_key_max_age_days=settings.access_key_max_age_days,
        inactive_user_days=settings.inactive_user_days,
        max_concurrent_scans=settings.max_concurrent_scans,
        rate_limit_default=settings.rate_limit_default,
        rate_limit_scan=settings.rate_limit_scan,
        cors_origins=settings.cors_origin_list,
        available_services=list(ALLOWED_SERVICES),
        available_profiles=list_local_profiles(),
    )
