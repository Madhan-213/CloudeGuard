"""Asynchronous scan orchestrator with duplicate-run prevention and DB persistence."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.base import SessionLocal
from app.models.finding import Finding
from app.models.scan import Scan
from app.schemas.aws import AWSConnectionConfig
from app.schemas.scan import CreateScanRequest
from app.scanners.base import ScanContext
from app.scanners.cloudtrail_scanner import evaluate_optional_services, scan_optional_services_live
from app.scanners.ec2_scanner import evaluate_ec2_region, scan_ec2_live
from app.scanners.iam_scanner import evaluate_iam_snapshot, scan_iam_live
from app.scanners.s3_scanner import evaluate_s3_bucket, scan_s3_live
from app.services.aws_client import AWSClientManager
from app.services.risk_engine import calculate_overall_security_score
from app.utils.logging import mask_sensitive_dict, redact_secrets


logger = logging.getLogger(__name__)

STANDARD_AUDIT_LIMITATIONS = [
    "IAM policy analysis inspects attached managed, inline, group, and role trust policies statically. It cannot resolve AWS Organizations Service Control Policies (SCPs), IAM permissions boundaries, or STS session policies when computing effective access.",
    "EC2 security group rules indicate potential network exposure. Actual reachability also depends on Network ACLs, VPC peering/Transit Gateway routes, AWS Network Firewall, host firewalls, and whether a service is listening on the port.",
    "S3 checks evaluate account-level and bucket-level Block Public Access, bucket policies, and ACLs. Object-level ACLs, S3 Access Points, and actual object contents are outside the current scope.",
    "Missing read permissions (AccessDenied) and failed API calls are explicitly recorded as UNKNOWN or ERROR findings and penalized in the coverage metric — they are never treated as passing security checks.",
    "Compliance control mappings provide informational alignment references only and do not constitute formal certification or attestation.",
]


class ScanConflictError(RuntimeError):
    """Raised when a duplicate or excessive concurrent scan is requested."""


class ScanManager:
    """Thread-safe background scan coordinator."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_scans: dict[str, str] = {}  # scan_id -> mode_key

    def active_count(self) -> int:
        with self._lock:
            return len(self._active_scans)

    def create_and_schedule(self, req: CreateScanRequest, db: Session) -> Scan:
        """Validate concurrency, persist initial Scan row, and launch background task."""
        settings = get_settings()
        mode_key = f"{req.mode}:{','.join(sorted(req.regions))}"

        with self._lock:
            if len(self._active_scans) >= settings.max_concurrent_scans:
                raise ScanConflictError(
                    f"Maximum concurrent scans ({settings.max_concurrent_scans}) reached. Wait for an active scan to finish."
                )
            if mode_key in self._active_scans.values():
                raise ScanConflictError(
                    f"A {req.mode} scan covering these regions is already in progress."
                )

            prefix = "demo" if req.mode == "demo" else "live"
            scan_id = f"{prefix}-{uuid.uuid4().hex[:10]}"
            self._active_scans[scan_id] = mode_key

        aws_cfg = req.aws_config or AWSConnectionConfig(region=req.regions[0])
        auth_method = "simulated_demo" if req.mode == "demo" else aws_cfg.auth_method

        scan = Scan(
            id=scan_id,
            mode=req.mode,
            is_simulated=(req.mode == "demo"),
            status="queued",
            progress=0,
            current_step="Queued for execution",
            aws_account_id="123456789012" if req.mode == "demo" else "pending",
            aws_arn="arn:aws:iam::123456789012:role/CloudGuardDemoAuditRole" if req.mode == "demo" else "",
            aws_partition="aws",
            auth_method=auth_method,
            regions=req.regions,
            services=req.services,
            audit_limitations=list(STANDARD_AUDIT_LIMITATIONS),
            started_at=datetime.now(timezone.utc),
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

        # Launch background execution without blocking the HTTP response
        thread = threading.Thread(
            target=self._run_scan_thread,
            args=(scan_id, req),
            daemon=True,
            name=f"cloudguard-scan-{scan_id}",
        )
        thread.start()
        return scan

    def run_sync(self, req: CreateScanRequest, db: Session) -> Scan:
        """Execute a scan synchronously (useful for seeding demo data and tests)."""
        prefix = "demo" if req.mode == "demo" else "live"
        scan_id = f"{prefix}-{uuid.uuid4().hex[:10]}"
        aws_cfg = req.aws_config or AWSConnectionConfig(region=req.regions[0])
        scan = Scan(
            id=scan_id,
            mode=req.mode,
            is_simulated=(req.mode == "demo"),
            status="running",
            progress=5,
            current_step="Initializing",
            aws_account_id="123456789012" if req.mode == "demo" else "pending",
            aws_arn="arn:aws:iam::123456789012:role/CloudGuardDemoAuditRole" if req.mode == "demo" else "",
            aws_partition="aws",
            auth_method="simulated_demo" if req.mode == "demo" else aws_cfg.auth_method,
            regions=req.regions,
            services=req.services,
            audit_limitations=list(STANDARD_AUDIT_LIMITATIONS),
            started_at=datetime.now(timezone.utc),
        )
        db.add(scan)
        db.commit()
        self._execute_scan(scan_id, req, db)
        db.refresh(scan)
        return scan

    def _run_scan_thread(self, scan_id: str, req: CreateScanRequest) -> None:
        db = SessionLocal()
        try:
            self._execute_scan(scan_id, req, db)
        finally:
            db.close()
            with self._lock:
                self._active_scans.pop(scan_id, None)

    def _update_progress(self, db: Session, scan: Scan, progress: int, step: str, status: str = "running") -> None:
        scan.status = status
        scan.progress = progress
        scan.current_step = step
        db.commit()

    def _execute_scan(self, scan_id: str, req: CreateScanRequest, db: Session) -> None:
        settings = get_settings()
        scan = db.get(Scan, scan_id)
        if not scan:
            return

        started = scan.started_at
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)

        try:
            enabled_services = set(req.services)

            if req.mode == "demo":
                self._update_progress(db, scan, 10, "Loading simulated AWS demo inventory")
                inv_path = Path(settings.demo_inventory_path)
                raw = json.loads(inv_path.read_text(encoding="utf-8"))
                meta = raw.get("metadata", {})

                scan.aws_account_id = meta.get("account_id", "123456789012")
                scan.aws_arn = meta.get("arn", "")
                scan.aws_partition = meta.get("partition", "aws")
                db.commit()

                ctx = ScanContext(
                    scan_id=scan_id,
                    account_id=scan.aws_account_id,
                    partition=scan.aws_partition,
                    regions=req.regions,
                    is_simulated=True,
                    access_key_max_age_days=settings.access_key_max_age_days,
                    inactive_user_days=settings.inactive_user_days,
                )

                if "S3" in enabled_services:
                    self._update_progress(db, scan, 25, "Evaluating S3 bucket security (simulated)")
                    s3_data = raw.get("s3", {})
                    acct_bpa = s3_data.get("account_public_access_block")
                    for bucket in s3_data.get("buckets", []):
                        evaluate_s3_bucket(ctx, bucket, acct_bpa)

                if "EC2" in enabled_services:
                    self._update_progress(db, scan, 45, "Evaluating EC2 security groups, instances & EBS (simulated)")
                    ec2_regions = raw.get("ec2", {}).get("regions", {})
                    for region in req.regions:
                        reg_data = ec2_regions.get(region)
                        if reg_data:
                            evaluate_ec2_region(
                                ctx, region,
                                reg_data.get("security_groups", []),
                                reg_data.get("instances", []),
                                reg_data.get("volumes", []),
                                reg_data.get("snapshots", []),
                                reg_data.get("route_tables", []),
                            )

                if "IAM" in enabled_services:
                    self._update_progress(db, scan, 68, "Evaluating IAM policies, MFA & role trusts (simulated)")
                    evaluate_iam_snapshot(ctx, raw.get("iam", {}))

                optional_set = enabled_services & {"CloudTrail", "GuardDuty", "Config", "SecurityHub", "RDS", "KMS"}
                if optional_set:
                    self._update_progress(db, scan, 85, "Evaluating governance, RDS & KMS controls (simulated)")
                    opt_data = dict(raw.get("optional_services", {}))
                    # Filter regional services to requested regions
                    for reg_svc in ("guardduty", "config", "securityhub"):
                        if reg_svc in opt_data and "regions" in opt_data[reg_svc]:
                            opt_data[reg_svc] = {
                                "regions": {
                                    r: v for r, v in opt_data[reg_svc]["regions"].items()
                                    if r in req.regions
                                }
                            }
                    evaluate_optional_services(ctx, opt_data, optional_set)

            else:
                # LIVE AWS SCAN
                self._update_progress(db, scan, 10, "Validating AWS caller identity via STS")
                aws_cfg = req.aws_config or AWSConnectionConfig(region=req.regions[0])
                manager = AWSClientManager(aws_cfg)
                identity = manager.validate_identity()
                if not identity.connected:
                    raise RuntimeError(identity.error or "Failed to validate AWS identity via STS GetCallerIdentity.")

                scan.aws_account_id = identity.account_id or "unknown"
                scan.aws_arn = identity.arn or ""
                scan.aws_partition = identity.partition
                scan.auth_method = identity.auth_method
                db.commit()

                ctx = ScanContext(
                    scan_id=scan_id,
                    account_id=scan.aws_account_id,
                    partition=scan.aws_partition,
                    regions=req.regions,
                    is_simulated=False,
                    access_key_max_age_days=settings.access_key_max_age_days,
                    inactive_user_days=settings.inactive_user_days,
                )

                if "S3" in enabled_services:
                    self._update_progress(db, scan, 25, "Scanning S3 buckets and Block Public Access")
                    scan_s3_live(ctx, manager)

                if "EC2" in enabled_services:
                    self._update_progress(db, scan, 45, "Scanning EC2 security groups, instances, volumes & snapshots")
                    scan_ec2_live(ctx, manager)

                if "IAM" in enabled_services:
                    self._update_progress(db, scan, 68, "Scanning IAM users, roles, groups & policies")
                    scan_iam_live(ctx, manager)

                optional_set = enabled_services & {"CloudTrail", "GuardDuty", "Config", "SecurityHub", "RDS", "KMS"}
                if optional_set:
                    self._update_progress(db, scan, 85, "Scanning CloudTrail, GuardDuty, Config, Security Hub, RDS & KMS")
                    scan_optional_services_live(ctx, manager, optional_set)

            # Finalize risk score & persist findings
            self._update_progress(db, scan, 95, "Calculating risk scores and persisting findings")
            security_score, score_breakdown = calculate_overall_security_score(ctx.findings)

            # Bulk insert findings
            finding_models = [Finding(**f) for f in ctx.findings]
            db.add_all(finding_models)

            fail_findings = [f for f in ctx.findings if f["outcome"] == "FAIL"]
            pass_checks = sum(1 for f in ctx.findings if f["outcome"] == "PASS")
            unknown_checks = sum(1 for f in ctx.findings if f["outcome"] == "UNKNOWN")
            error_checks = sum(1 for f in ctx.findings if f["outcome"] == "ERROR")

            completed = datetime.now(timezone.utc)
            duration = round((completed - started).total_seconds(), 2)

            scan.security_score = security_score
            scan.score_breakdown = score_breakdown
            scan.resources_scanned = len(ctx.inventory)
            scan.resource_inventory = mask_sensitive_dict(ctx.inventory)
            scan.total_checks = len(ctx.findings)
            scan.total_findings = len(fail_findings)
            scan.passed_checks = pass_checks
            scan.failed_checks = len(fail_findings)
            scan.unknown_checks = unknown_checks
            scan.error_checks = error_checks

            scan.critical_count = sum(1 for f in fail_findings if f["severity"] == "Critical")
            scan.high_count = sum(1 for f in fail_findings if f["severity"] == "High")
            scan.medium_count = sum(1 for f in fail_findings if f["severity"] == "Medium")
            scan.low_count = sum(1 for f in fail_findings if f["severity"] == "Low")
            scan.info_count = sum(1 for f in fail_findings if f["severity"] == "Informational")

            scan.coverage_warnings = ctx.warnings
            scan.status = "completed_with_warnings" if (ctx.warnings or error_checks or unknown_checks) else "completed"
            scan.progress = 100
            scan.current_step = "Completed" if scan.status == "completed" else "Completed with coverage warnings"
            scan.completed_at = completed
            scan.duration_seconds = duration
            db.commit()

            logger.info(
                "Scan %s (%s) finished status=%s score=%.1f resources=%d findings=%d warnings=%d",
                scan.id, scan.mode, scan.status, scan.security_score,
                scan.resources_scanned, scan.total_findings, len(ctx.warnings),
            )

        except Exception as exc:
            msg = redact_secrets(str(exc))
            logger.error("Scan %s failed: %s", scan_id, msg)
            completed = datetime.now(timezone.utc)
            scan.status = "failed"
            scan.progress = 100
            scan.current_step = "Failed"
            scan.error_message = msg
            scan.completed_at = completed
            scan.duration_seconds = round((completed - started).total_seconds(), 2)
            db.commit()


scan_manager = ScanManager()
