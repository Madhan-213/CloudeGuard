"""JSON and printable Jinja2 HTML security audit report generator.

Security guarantees:
- Jinja2 autoescape=True prevents XSS from untrusted AWS resource names/policies.
- Sensitive fields are masked prior to rendering or serialization.
- Report filenames are validated to prevent path traversal.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.config import get_settings
from app.models.scan import Scan
from app.services.risk_engine import SEVERITY_ORDER
from app.utils.compliance import COMPLIANCE_DISCLAIMER, build_compliance_summary
from app.utils.logging import mask_sensitive_dict
from app.utils.security import safe_report_path


_TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"

_jinja_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "htm", "xml"]),
)


def _serialize_finding(finding: Any) -> dict[str, Any]:
    return mask_sensitive_dict(
        {
            "finding_id": finding.finding_id,
            "service": finding.service,
            "check_id": finding.check_id,
            "resource_id": finding.resource_id,
            "resource_arn": finding.resource_arn,
            "resource_name": finding.resource_name,
            "resource_type": finding.resource_type,
            "region": finding.region,
            "title": finding.title,
            "description": finding.description,
            "severity": finding.severity,
            "outcome": finding.outcome,
            "risk_score": finding.risk_score,
            "risk_factors": finding.risk_factors or {},
            "exposure_type": finding.exposure_type,
            "confidence": finding.confidence,
            "evidence": finding.evidence or {},
            "evidence_json": json.dumps(mask_sensitive_dict(finding.evidence or {}), indent=2, default=str),
            "business_impact": finding.business_impact,
            "remediation": finding.remediation,
            "compliance_refs": finding.compliance_refs or [],
            "detected_at": finding.detected_at.isoformat() if finding.detected_at else "",
            "status": finding.status,
            "is_simulated": finding.is_simulated,
        }
    )


def build_report_payload(scan: Scan) -> dict[str, Any]:
    """Assemble the complete, sanitized report dictionary for JSON or HTML output."""
    serialized = [_serialize_finding(f) for f in scan.findings]
    serialized.sort(
        key=lambda f: (
            0 if f["outcome"] == "FAIL" else (1 if f["outcome"] in {"ERROR", "UNKNOWN"} else 2),
            -SEVERITY_ORDER.get(f["severity"], 0),
            -float(f["risk_score"] or 0.0),
        )
    )
    failed = [f for f in serialized if f["outcome"] == "FAIL"]
    incomplete = [f for f in serialized if f["outcome"] in {"UNKNOWN", "ERROR"}]
    compliance_summary = build_compliance_summary(serialized)

    # Prioritized remediation recommendations (top failing checks grouped by check_id)
    remediation_map: dict[str, dict[str, Any]] = {}
    for item in failed:
        cid = item["check_id"]
        if cid not in remediation_map:
            remediation_map[cid] = {
                "check_id": cid,
                "service": item["service"],
                "severity": item["severity"],
                "max_risk_score": item["risk_score"],
                "affected_count": 0,
                "recommendation": item["remediation"],
                "sample_title": item["title"],
            }
        remediation_map[cid]["affected_count"] += 1
        if item["risk_score"] > remediation_map[cid]["max_risk_score"]:
            remediation_map[cid]["max_risk_score"] = item["risk_score"]
            remediation_map[cid]["severity"] = item["severity"]

    prioritized_remediation = sorted(
        remediation_map.values(),
        key=lambda x: (-SEVERITY_ORDER.get(x["severity"], 0), -x["max_risk_score"], -x["affected_count"]),
    )

    grade = (scan.score_breakdown or {}).get("grade", "N/A")
    mode_label = "SIMULATED DEMO AUDIT" if scan.is_simulated else "LIVE AWS AUDIT"

    exec_summary = (
        f"CloudGuard completed a {mode_label.lower()} across {len(scan.regions)} region(s) "
        f"and {len(scan.services)} AWS service module(s), scanning {scan.resources_scanned} resource(s) "
        f"and evaluating {scan.total_checks} security check(s). The overall security posture score is "
        f"{scan.security_score}/100 (Grade {grade}), with {scan.critical_count} Critical, "
        f"{scan.high_count} High, {scan.medium_count} Medium, and {scan.low_count} Low failing findings."
    )
    if incomplete:
        exec_summary += (
            f" Additionally, {len(incomplete)} check(s) returned UNKNOWN/ERROR due to missing "
            "permissions or API errors and were NOT counted as passing."
        )

    conclusion = (
        "Prioritize remediation of Critical and High findings first, especially publicly exposed "
        "storage/network resources, missing MFA, and overly permissive IAM grants. Re-run CloudGuard "
        "after applying fixes to verify posture improvements."
    )

    return mask_sensitive_dict(
        {
            "report_metadata": {
                "generator": "CloudGuard AWS Security Auditor v1.0.0",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "scan_id": scan.id,
                "mode": scan.mode,
                "mode_label": mode_label,
                "is_simulated": scan.is_simulated,
            },
            "executive_summary": exec_summary,
            "audit_scope": {
                "regions": scan.regions,
                "services": scan.services,
                "auth_method": scan.auth_method,
            },
            "aws_account": {
                "account_id": scan.aws_account_id,
                "caller_arn": scan.aws_arn,
                "partition": scan.aws_partition,
            },
            "scan_timing": {
                "started_at": scan.started_at.isoformat() if scan.started_at else "",
                "completed_at": scan.completed_at.isoformat() if scan.completed_at else "",
                "duration_seconds": scan.duration_seconds,
                "status": scan.status,
            },
            "security_score": {
                "score": scan.security_score,
                "grade": grade,
                "breakdown": scan.score_breakdown or {},
            },
            "metrics": {
                "resources_scanned": scan.resources_scanned,
                "total_checks": scan.total_checks,
                "total_findings": scan.total_findings,
                "passed_checks": scan.passed_checks,
                "failed_checks": scan.failed_checks,
                "unknown_checks": scan.unknown_checks,
                "error_checks": scan.error_checks,
            },
            "severity_distribution": {
                "Critical": scan.critical_count,
                "High": scan.high_count,
                "Medium": scan.medium_count,
                "Low": scan.low_count,
                "Informational": scan.info_count,
            },
            "resource_inventory": scan.resource_inventory or [],
            "detailed_findings": serialized,
            "failed_findings": failed,
            "prioritized_remediation": prioritized_remediation,
            "compliance_mapping": compliance_summary,
            "compliance_disclaimer": COMPLIANCE_DISCLAIMER,
            "coverage_warnings": scan.coverage_warnings or [],
            "audit_limitations": scan.audit_limitations or [],
            "conclusion": conclusion,
        }
    )


def generate_json_report(scan: Scan, save_to_disk: bool = True) -> tuple[str, Path | None]:
    payload = build_report_payload(scan)
    content = json.dumps(payload, indent=2, default=str)
    file_path: Path | None = None
    if save_to_disk:
        settings = get_settings()
        file_path = safe_report_path(settings.resolved_reports_dir, f"cloudguard-{scan.id}.json")
        file_path.write_text(content, encoding="utf-8")
    return content, file_path


def generate_html_report(scan: Scan, save_to_disk: bool = True) -> tuple[str, Path | None]:
    payload = build_report_payload(scan)
    template = _jinja_env.get_template("audit_report.html")
    content = template.render(report=payload)
    file_path: Path | None = None
    if save_to_disk:
        settings = get_settings()
        file_path = safe_report_path(settings.resolved_reports_dir, f"cloudguard-{scan.id}.html")
        file_path.write_text(content, encoding="utf-8")
    return content, file_path
