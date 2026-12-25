"""Pydantic schemas for scans."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.aws import AWSConnectionConfig
from app.utils.security import validate_region_name


ALLOWED_SERVICES = [
    "S3",
    "EC2",
    "IAM",
    "CloudTrail",
    "GuardDuty",
    "Config",
    "SecurityHub",
    "RDS",
    "KMS",
]


class CreateScanRequest(BaseModel):
    """Request payload to start a new asynchronous security scan."""

    mode: Literal["demo", "live"] = "demo"
    regions: list[str] = Field(default_factory=lambda: ["us-east-1"])
    services: list[str] = Field(default_factory=lambda: ["S3", "EC2", "IAM", "CloudTrail", "GuardDuty", "Config", "SecurityHub", "RDS", "KMS"])
    aws_config: Optional[AWSConnectionConfig] = None

    @field_validator("regions")
    @classmethod
    def check_regions(cls, values: list[str]) -> list[str]:
        if not values:
            return ["us-east-1"]
        cleaned = []
        for region in values[:10]:
            cleaned.append(validate_region_name(region))
        return list(dict.fromkeys(cleaned))

    @field_validator("services")
    @classmethod
    def check_services(cls, values: list[str]) -> list[str]:
        if not values:
            return list(ALLOWED_SERVICES)
        allowed_map = {s.lower(): s for s in ALLOWED_SERVICES}
        resolved = []
        for item in values:
            canonical = allowed_map.get(item.strip().lower())
            if not canonical:
                raise ValueError(f"Unsupported service: {item!r}. Allowed: {', '.join(ALLOWED_SERVICES)}")
            if canonical not in resolved:
                resolved.append(canonical)
        return resolved


class ScanStatusResponse(BaseModel):
    """Lightweight status polling response for an active or completed scan."""

    id: str
    mode: str
    is_simulated: bool
    status: str
    progress: int
    current_step: str
    resources_scanned: int
    total_findings: int
    security_score: float
    error_message: Optional[str] = None
    started_at: datetime
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None


class ScanSummaryResponse(BaseModel):
    """Summary row for scan history lists."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    mode: str
    is_simulated: bool
    status: str
    progress: int
    current_step: str
    aws_account_id: str
    aws_arn: str
    aws_partition: str
    auth_method: str
    regions: list[str]
    services: list[str]
    security_score: float
    resources_scanned: int
    total_findings: int
    total_checks: int
    passed_checks: int
    failed_checks: int
    unknown_checks: int
    error_checks: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    coverage_warnings: list[Any]
    error_message: Optional[str] = None
    started_at: datetime
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None


class ScanDetailResponse(ScanSummaryResponse):
    """Full scan detail including inventory, score breakdown, and limitations."""

    resource_inventory: list[dict[str, Any]]
    score_breakdown: dict[str, Any]
    audit_limitations: list[str]


class ScanListResponse(BaseModel):
    """Paginated list of scans."""

    items: list[ScanSummaryResponse]
    total: int
    page: int
    page_size: int
    total_pages: int
