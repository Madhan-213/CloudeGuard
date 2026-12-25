"""Pydantic schemas for security findings."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict


FindingStatus = Literal["Open", "Acknowledged", "Resolved", "Suppressed"]


class FindingResponse(BaseModel):
    """Full finding detail returned by API."""

    model_config = ConfigDict(from_attributes=True)

    finding_id: str
    scan_id: str
    service: str
    check_id: str
    resource_id: str
    resource_arn: str
    resource_name: str
    resource_type: str
    region: str
    title: str
    description: str
    severity: str
    outcome: str
    risk_score: float
    risk_factors: dict[str, Any]
    exposure_type: str
    confidence: str
    evidence: dict[str, Any]
    business_impact: str
    remediation: str
    compliance_refs: list[dict[str, str]]
    detected_at: datetime
    status: str
    is_simulated: bool


class FindingListResponse(BaseModel):
    """Paginated list of findings."""

    items: list[FindingResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class FindingUpdateRequest(BaseModel):
    """Allowed status transition for finding triage."""

    status: FindingStatus
