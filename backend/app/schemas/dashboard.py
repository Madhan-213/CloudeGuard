"""Pydantic schemas for dashboard aggregations and safe settings view."""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel


class DashboardSummaryResponse(BaseModel):
    """Aggregated security posture metrics for the Overview Dashboard."""

    has_data: bool
    active_scan_id: Optional[str] = None
    mode: Optional[str] = None
    is_simulated: bool = False
    aws_account_id: Optional[str] = None
    regions: list[str] = []
    available_accounts: list[str] = []
    available_regions: list[str] = []
    security_score: float = 0.0
    score_breakdown: dict[str, Any] = {}
    resources_scanned: int = 0
    total_findings: int = 0
    total_checks: int = 0
    passed_checks: int = 0
    failed_checks: int = 0
    unknown_checks: int = 0
    error_checks: int = 0
    critical_and_high_count: int = 0
    findings_by_severity: list[dict[str, Any]] = []
    findings_by_service: list[dict[str, Any]] = []
    findings_by_outcome: list[dict[str, Any]] = []
    posture_trends: list[dict[str, Any]] = []
    recent_scans: list[dict[str, Any]] = []
    top_findings: list[dict[str, Any]] = []
    coverage_warnings: list[Any] = []
    compliance_summary: list[dict[str, Any]] = []


class SafeSettingsResponse(BaseModel):
    """Non-secret runtime configuration exposed to the Settings page."""

    app_name: str
    app_version: str
    environment: str
    auth_enabled: bool
    default_regions: list[str]
    aws_max_attempts: int
    access_key_max_age_days: int
    inactive_user_days: int
    max_concurrent_scans: int
    rate_limit_default: str
    rate_limit_scan: str
    cors_origins: list[str]
    available_services: list[str]
    available_profiles: list[str]
