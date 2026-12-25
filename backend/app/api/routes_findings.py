"""Findings query/triage and dashboard summary endpoints."""

from __future__ import annotations

import math

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from app.models.base import get_db
from app.models.finding import Finding
from app.models.scan import Scan
from app.schemas.dashboard import DashboardSummaryResponse
from app.schemas.finding import FindingListResponse, FindingResponse, FindingUpdateRequest
from app.services.risk_engine import SEVERITY_ORDER
from app.utils.compliance import build_compliance_summary
from app.utils.security import validate_safe_id, verify_api_key


router = APIRouter(tags=["Findings & Dashboard"])


@router.get("/api/findings", response_model=FindingListResponse)
def list_findings(
    scan_id: str | None = Query(default=None, max_length=64),
    service: str | None = Query(default=None, max_length=32),
    severity: str | None = Query(default=None, max_length=24),
    outcome: str | None = Query(default=None, max_length=24),
    region: str | None = Query(default=None, max_length=64),
    status_filter: str | None = Query(default=None, alias="status", max_length=32),
    search: str | None = Query(default=None, max_length=128),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
    _auth: str = Depends(verify_api_key),
) -> FindingListResponse:
    """List security findings with filtering, full-text search, and pagination."""
    if not scan_id:
        latest_scan = db.scalars(
            select(Scan)
            .where(Scan.status.in_(["completed", "completed_with_warnings"]))
            .order_by(desc(Scan.started_at))
            .limit(1)
        ).first()
        if latest_scan:
            scan_id = latest_scan.id

    query = select(Finding)
    count_query = select(func.count(Finding.id))

    def apply_filter(cond):
        nonlocal query, count_query
        query = query.where(cond)
        count_query = count_query.where(cond)

    if scan_id:
        validate_safe_id(scan_id, "scan_id")
        apply_filter(Finding.scan_id == scan_id)
    if service:
        apply_filter(func.lower(Finding.service) == service.strip().lower())
    if severity:
        apply_filter(func.lower(Finding.severity) == severity.strip().lower())
    if outcome:
        apply_filter(func.upper(Finding.outcome) == outcome.strip().upper())
    if region:
        apply_filter(func.lower(Finding.region) == region.strip().lower())
    if status_filter:
        apply_filter(func.lower(Finding.status) == status_filter.strip().lower())
    if search:
        pattern = f"%{search.strip()}%"
        apply_filter(
            or_(
                Finding.title.ilike(pattern),
                Finding.description.ilike(pattern),
                Finding.resource_id.ilike(pattern),
                Finding.resource_name.ilike(pattern),
                Finding.resource_arn.ilike(pattern),
                Finding.check_id.ilike(pattern),
            )
        )

    total = db.scalar(count_query) or 0
    total_pages = max(1, math.ceil(total / page_size))
    rows = db.scalars(
        query.order_by(desc(Finding.risk_score), desc(Finding.detected_at))
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return FindingListResponse(
        items=[FindingResponse.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/api/findings/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: str,
    db: Session = Depends(get_db),
    _auth: str = Depends(verify_api_key),
) -> FindingResponse:
    """Retrieve complete details for a single finding."""
    validate_safe_id(finding_id, "finding_id")
    finding = db.scalars(select(Finding).where(Finding.finding_id == finding_id)).first()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    return FindingResponse.model_validate(finding)


@router.patch("/api/findings/{finding_id}", response_model=FindingResponse)
def update_finding_status(
    finding_id: str,
    payload: FindingUpdateRequest,
    db: Session = Depends(get_db),
    _auth: str = Depends(verify_api_key),
) -> FindingResponse:
    """Update triage status for a finding (Open/Acknowledged/Resolved/Suppressed)."""
    validate_safe_id(finding_id, "finding_id")
    finding = db.scalars(select(Finding).where(Finding.finding_id == finding_id)).first()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    finding.status = payload.status
    db.commit()
    db.refresh(finding)
    return FindingResponse.model_validate(finding)


@router.get("/api/dashboard/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    scan_id: str | None = Query(default=None, max_length=64),
    account_id: str | None = Query(default=None, max_length=32),
    region: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    _auth: str = Depends(verify_api_key),
) -> DashboardSummaryResponse:
    """Return aggregated posture KPIs, chart datasets, trends, and top risks."""
    all_completed = db.scalars(
        select(Scan)
        .where(Scan.status.in_(["completed", "completed_with_warnings"]))
        .order_by(desc(Scan.started_at))
        .limit(20)
    ).all()

    available_accounts = sorted({s.aws_account_id for s in all_completed if s.aws_account_id})

    if scan_id:
        validate_safe_id(scan_id, "scan_id")
        active_scan = db.get(Scan, scan_id)
    elif account_id:
        active_scan = next((s for s in all_completed if s.aws_account_id == account_id), None)
    else:
        active_scan = all_completed[0] if all_completed else None

    if not active_scan:
        return DashboardSummaryResponse(has_data=False, available_accounts=available_accounts)

    all_findings = list(active_scan.findings)
    available_regions = sorted({f.region for f in all_findings})

    if region and region.lower() != "all":
        scoped_findings = [f for f in all_findings if f.region.lower() == region.lower()]
    else:
        scoped_findings = all_findings

    failed = [f for f in scoped_findings if f.outcome == "FAIL"]
    passed = [f for f in scoped_findings if f.outcome == "PASS"]
    unknown = [f for f in scoped_findings if f.outcome == "UNKNOWN"]
    errors = [f for f in scoped_findings if f.outcome == "ERROR"]

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    svc_counts: dict[str, dict[str, int]] = {}
    for f in failed:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        bucket = svc_counts.setdefault(f.service, {"service": f.service, "total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        bucket["total"] += 1
        key = f.severity.lower()
        if key in bucket:
            bucket[key] += 1

    # Add zero-fail services that had checks evaluated so dashboard stays informative
    for f in scoped_findings:
        svc_counts.setdefault(f.service, {"service": f.service, "total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})

    findings_by_severity = [
        {"severity": k, "count": v}
        for k, v in sev_counts.items()
    ]
    findings_by_service = sorted(svc_counts.values(), key=lambda x: (-x["total"], x["service"]))
    findings_by_outcome = [
        {"outcome": "PASS", "count": len(passed)},
        {"outcome": "FAIL", "count": len(failed)},
        {"outcome": "UNKNOWN", "count": len(unknown)},
        {"outcome": "ERROR", "count": len(errors)},
    ]

    # Posture trends (chronological order of up to 12 completed scans)
    trends = [
        {
            "scan_id": s.id,
            "date": s.started_at.strftime("%b %d %H:%M") if s.started_at else "",
            "score": s.security_score,
            "findings": s.total_findings,
            "critical": s.critical_count,
            "high": s.high_count,
            "is_simulated": s.is_simulated,
        }
        for s in reversed(all_completed[:12])
    ]

    recent_scans = [
        {
            "id": s.id,
            "mode": s.mode,
            "is_simulated": s.is_simulated,
            "aws_account_id": s.aws_account_id,
            "status": s.status,
            "security_score": s.security_score,
            "resources_scanned": s.resources_scanned,
            "total_findings": s.total_findings,
            "critical_count": s.critical_count,
            "high_count": s.high_count,
            "started_at": s.started_at.isoformat() if s.started_at else "",
            "duration_seconds": s.duration_seconds,
        }
        for s in all_completed[:6]
    ]

    top_sorted = sorted(
        failed,
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), -f.risk_score),
    )[:8]
    top_findings = [FindingResponse.model_validate(f).model_dump(mode="json") for f in top_sorted]

    compliance_summary = build_compliance_summary(
        [{"outcome": f.outcome, "compliance_refs": f.compliance_refs} for f in scoped_findings]
    )

    return DashboardSummaryResponse(
        has_data=True,
        active_scan_id=active_scan.id,
        mode=active_scan.mode,
        is_simulated=active_scan.is_simulated,
        aws_account_id=active_scan.aws_account_id,
        regions=active_scan.regions,
        available_accounts=available_accounts,
        available_regions=available_regions,
        security_score=active_scan.security_score,
        score_breakdown=active_scan.score_breakdown or {},
        resources_scanned=active_scan.resources_scanned,
        total_findings=len(failed),
        total_checks=len(scoped_findings),
        passed_checks=len(passed),
        failed_checks=len(failed),
        unknown_checks=len(unknown),
        error_checks=len(errors),
        critical_and_high_count=sev_counts["Critical"] + sev_counts["High"],
        findings_by_severity=findings_by_severity,
        findings_by_service=findings_by_service,
        findings_by_outcome=findings_by_outcome,
        posture_trends=trends,
        recent_scans=recent_scans,
        top_findings=top_findings,
        coverage_warnings=active_scan.coverage_warnings or [],
        compliance_summary=compliance_summary,
    )
