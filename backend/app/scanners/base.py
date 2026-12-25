"""Base scanner types, outcome enums, pagination helpers, and safe AWS call wrapper."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Optional

from app.services.aws_client import classify_client_error, is_access_denied
from app.services.risk_engine import calculate_finding_risk
from app.utils.compliance import get_compliance_refs
from app.utils.logging import mask_sensitive_dict


logger = logging.getLogger(__name__)


class CheckOutcome(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass
class ScanContext:
    """Shared context passed to every scanner during an audit run."""

    scan_id: str
    account_id: str
    partition: str
    regions: list[str]
    is_simulated: bool = False
    access_key_max_age_days: int = 90
    inactive_user_days: int = 90
    findings: list[dict[str, Any]] = field(default_factory=list)
    inventory: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[dict[str, Any]] = field(default_factory=list)

    def add_resource(
        self,
        service: str,
        resource_type: str,
        resource_id: str,
        resource_name: str,
        region: str,
        arn: str = "",
        metadata: Optional[dict[str, Any]] = None,
    ) -> None:
        self.inventory.append(
            {
                "service": service,
                "resource_type": resource_type,
                "resource_id": resource_id,
                "resource_name": resource_name,
                "region": region,
                "arn": arn,
                "metadata": mask_sensitive_dict(metadata or {}),
                "is_simulated": self.is_simulated,
            }
        )

    def add_warning(self, service: str, region: str, operation: str, error_code: str, message: str) -> None:
        self.warnings.append(
            {
                "service": service,
                "region": region,
                "operation": operation,
                "error_code": error_code,
                "message": message,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )

    def add_finding(
        self,
        *,
        service: str,
        check_id: str,
        resource_id: str,
        resource_arn: str,
        resource_name: str,
        resource_type: str,
        region: str,
        title: str,
        description: str,
        severity: str,
        outcome: CheckOutcome | str,
        evidence: dict[str, Any],
        business_impact: str,
        remediation: str,
        exposure_type: str = "internal",
        impact_category: str = "hardening",
        exploitability: str = "moderate",
        confidence: str = "confirmed",
    ) -> dict[str, Any]:
        outcome_str = outcome.value if isinstance(outcome, CheckOutcome) else str(outcome)
        risk_score, risk_factors = calculate_finding_risk(
            severity=severity,
            outcome=outcome_str,
            exposure_type=exposure_type,
            impact_category=impact_category,
            exploitability=exploitability,
        )
        prefix = "SIM" if self.is_simulated else "CG"
        uid = f"{prefix}-{check_id}-{uuid.uuid4().hex[:8].upper()}"

        record: dict[str, Any] = {
            "finding_id": uid,
            "scan_id": self.scan_id,
            "service": service,
            "check_id": check_id,
            "resource_id": resource_id,
            "resource_arn": resource_arn,
            "resource_name": resource_name,
            "resource_type": resource_type,
            "region": region,
            "title": title,
            "description": description,
            "severity": severity,
            "outcome": outcome_str,
            "risk_score": risk_score,
            "risk_factors": risk_factors,
            "exposure_type": exposure_type,
            "confidence": confidence,
            "evidence": mask_sensitive_dict(evidence),
            "business_impact": business_impact,
            "remediation": remediation,
            "compliance_refs": get_compliance_refs(check_id),
            "detected_at": datetime.now(timezone.utc),
            "status": "Open" if outcome_str in {"FAIL", "UNKNOWN", "ERROR"} else "Passed",
            "is_simulated": self.is_simulated,
        }
        self.findings.append(record)
        return record


def paginate(client: Any, operation: str, result_key: str, **kwargs: Any) -> list[Any]:
    """Safely paginate through a Boto3 API operation."""
    items: list[Any] = []
    if client.can_paginate(operation):
        paginator = client.get_paginator(operation)
        for page in paginator.paginate(**kwargs):
            items.extend(page.get(result_key, []))
    else:
        method = getattr(client, operation)
        response = method(**kwargs)
        items.extend(response.get(result_key, []))
    return items


def safe_call(
    ctx: ScanContext,
    service: str,
    region: str,
    operation: str,
    fn: Callable[[], Any],
    *,
    ignore_codes: set[str] | None = None,
) -> tuple[bool, Any, Optional[str], Optional[str]]:
    """Execute an AWS read-only API call, capturing errors honestly without faking PASS."""
    try:
        return True, fn(), None, None
    except Exception as exc:
        code, message = classify_client_error(exc)
        if ignore_codes and code in ignore_codes:
            return False, None, code, message
        logger.warning(
            "AWS call failed [%s %s %s] %s: %s",
            service,
            region,
            operation,
            code,
            message,
        )
        ctx.add_warning(service, region, operation, code, message)
        return False, None, code, message


def record_api_error_finding(
    ctx: ScanContext,
    *,
    service: str,
    check_id: str,
    resource_id: str,
    resource_arn: str,
    resource_name: str,
    resource_type: str,
    region: str,
    operation: str,
    error_code: str,
    error_message: str,
) -> None:
    """Record an explicit ERROR/UNKNOWN finding when API permissions fail."""
    denied = is_access_denied(error_code)
    outcome = CheckOutcome.UNKNOWN if denied else CheckOutcome.ERROR
    title = (
        f"Insufficient permissions to evaluate {check_id} ({operation})"
        if denied
        else f"API error evaluating {check_id} ({operation})"
    )
    ctx.add_finding(
        service=service,
        check_id=check_id,
        resource_id=resource_id,
        resource_arn=resource_arn,
        resource_name=resource_name,
        resource_type=resource_type,
        region=region,
        title=title,
        description=(
            f"CloudGuard could not complete `{operation}` due to `{error_code}`. "
            "Missing permissions and failed API requests are never treated as passing checks."
        ),
        severity="Informational",
        outcome=outcome,
        exposure_type="none",
        impact_category="visibility_loss",
        exploitability="limited",
        confidence="limited",
        evidence={"operation": operation, "error_code": error_code, "error_message": error_message},
        business_impact="Blind spot in cloud security posture; potential misconfigurations in this resource cannot be ruled out.",
        remediation="Grant the read-only permissions documented in policies/cloudguard-readonly.json and re-run the audit.",
    )
