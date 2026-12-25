"""Scan execution, polling, history, and report download endpoints."""

from __future__ import annotations

import math

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.api.limiter import limiter
from app.config import get_settings
from app.models.base import get_db
from app.models.scan import Scan
from app.schemas.scan import (
    CreateScanRequest,
    ScanDetailResponse,
    ScanListResponse,
    ScanStatusResponse,
    ScanSummaryResponse,
)
from app.services.report_generator import generate_html_report, generate_json_report
from app.services.scan_manager import ScanConflictError, scan_manager
from app.utils.security import validate_safe_id, verify_api_key


router = APIRouter(tags=["Scans & Reports"])


@router.post("/api/scans", response_model=ScanStatusResponse, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit(lambda: get_settings().rate_limit_scan)
def start_scan(
    request: Request,
    payload: CreateScanRequest,
    db: Session = Depends(get_db),
    _auth: str = Depends(verify_api_key),
) -> ScanStatusResponse:
    """Trigger a new asynchronous security scan (demo or live AWS)."""
    try:
        scan = scan_manager.create_and_schedule(payload, db)
    except ScanConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return ScanStatusResponse(
        id=scan.id,
        mode=scan.mode,
        is_simulated=scan.is_simulated,
        status=scan.status,
        progress=scan.progress,
        current_step=scan.current_step,
        resources_scanned=scan.resources_scanned,
        total_findings=scan.total_findings,
        security_score=scan.security_score,
        error_message=scan.error_message,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        duration_seconds=scan.duration_seconds,
    )


@router.get("/api/scans", response_model=ScanListResponse)
def list_scans(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    mode: str | None = Query(default=None, max_length=16),
    status_filter: str | None = Query(default=None, alias="status", max_length=32),
    db: Session = Depends(get_db),
    _auth: str = Depends(verify_api_key),
) -> ScanListResponse:
    """List audit history with pagination and optional mode/status filters."""
    query = select(Scan)
    count_query = select(func.count(Scan.id))

    if mode:
        query = query.where(Scan.mode == mode)
        count_query = count_query.where(Scan.mode == mode)
    if status_filter:
        query = query.where(Scan.status == status_filter)
        count_query = count_query.where(Scan.status == status_filter)

    total = db.scalar(count_query) or 0
    total_pages = max(1, math.ceil(total / page_size))
    rows = db.scalars(
        query.order_by(desc(Scan.started_at)).offset((page - 1) * page_size).limit(page_size)
    ).all()

    return ScanListResponse(
        items=[ScanSummaryResponse.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/api/scans/{scan_id}", response_model=ScanDetailResponse)
def get_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    _auth: str = Depends(verify_api_key),
) -> ScanDetailResponse:
    """Retrieve full metadata, inventory, score breakdown, and limitations for a scan."""
    validate_safe_id(scan_id, "scan_id")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return ScanDetailResponse.model_validate(scan)


@router.get("/api/scans/{scan_id}/status", response_model=ScanStatusResponse)
def get_scan_status(
    scan_id: str,
    db: Session = Depends(get_db),
    _auth: str = Depends(verify_api_key),
) -> ScanStatusResponse:
    """Poll live progress and status for a running or completed scan."""
    validate_safe_id(scan_id, "scan_id")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return ScanStatusResponse(
        id=scan.id,
        mode=scan.mode,
        is_simulated=scan.is_simulated,
        status=scan.status,
        progress=scan.progress,
        current_step=scan.current_step,
        resources_scanned=scan.resources_scanned,
        total_findings=scan.total_findings,
        security_score=scan.security_score,
        error_message=scan.error_message,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        duration_seconds=scan.duration_seconds,
    )


@router.get("/api/reports/{scan_id}/json")
def download_json_report(
    scan_id: str,
    db: Session = Depends(get_db),
    _auth: str = Depends(verify_api_key),
) -> Response:
    """Generate and download a sanitized JSON security audit report."""
    validate_safe_id(scan_id, "scan_id")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    content, _ = generate_json_report(scan, save_to_disk=True)
    return Response(
        content=content,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="cloudguard-{scan.id}.json"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/api/reports/{scan_id}/html")
def download_html_report(
    scan_id: str,
    db: Session = Depends(get_db),
    _auth: str = Depends(verify_api_key),
) -> Response:
    """Generate and download a printable, XSS-safe HTML security audit report."""
    validate_safe_id(scan_id, "scan_id")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    content, _ = generate_html_report(scan, save_to_disk=True)
    return Response(
        content=content,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="cloudguard-{scan.id}.html"',
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:;",
        },
    )
