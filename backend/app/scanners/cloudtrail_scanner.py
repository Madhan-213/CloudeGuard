"""Optional AWS Governance, Detection, Database & KMS Scanners.

Covers:
- CloudTrail multi-region logging (CT-01) & log file validation (CT-02)
- Amazon GuardDuty detector status (GD-01)
- AWS Config recorder status (CFG-01)
- AWS Security Hub status (SH-01)
- Amazon RDS encryption at rest (RDS-01) & public accessibility (RDS-02)
- AWS KMS customer-managed symmetric key rotation (KMS-01)
"""

from __future__ import annotations

from typing import Any

from app.scanners.base import CheckOutcome, ScanContext, paginate, record_api_error_finding, safe_call
from app.services.aws_client import AWSClientManager


def evaluate_optional_services(ctx: ScanContext, data: dict[str, Any], enabled_services: set[str]) -> None:
    """Evaluate optional security service checks from normalized snapshot data."""
    # CloudTrail
    if "CloudTrail" in enabled_services and "cloudtrail" in data:
        trails = data["cloudtrail"].get("trails", [])
        multi_logging = [t for t in trails if t.get("IsMultiRegionTrail") and t.get("IsLogging")]
        for t in trails:
            ctx.add_resource(
                service="CloudTrail", resource_type="CloudTrail",
                resource_id=t.get("Name", "trail"), resource_name=t.get("Name", "trail"),
                region=t.get("HomeRegion", "global"), arn=t.get("TrailARN", ""),
            )
        ctx.add_finding(
            service="CloudTrail", check_id="CT-01",
            resource_id="cloudtrail-multi-region",
            resource_arn=f"arn:{ctx.partition}:cloudtrail::{ctx.account_id}:trail/*",
            resource_name="Account CloudTrail",
            resource_type="CloudTrail", region="global",
            title=(
                "Multi-region CloudTrail logging is enabled"
                if multi_logging
                else "No active multi-region CloudTrail trail found"
            ),
            description="CloudTrail records AWS API activity for auditability and incident response.",
            severity="Informational" if multi_logging else "High",
            outcome=CheckOutcome.PASS if multi_logging else CheckOutcome.FAIL,
            exposure_type="none" if multi_logging else "account_wide",
            impact_category="visibility_loss",
            evidence={"trails_count": len(trails), "active_multi_region_trails": [t.get("Name") for t in multi_logging]},
            business_impact="Without multi-region logging, attacker actions in unmonitored regions go undetected.",
            remediation="Create and enable a multi-region CloudTrail trail delivering logs to a dedicated encrypted S3 bucket.",
        )

        unvalidated = [t for t in trails if not t.get("LogFileValidationEnabled")]
        if trails:
            ctx.add_finding(
                service="CloudTrail", check_id="CT-02",
                resource_id="cloudtrail-log-validation",
                resource_arn=f"arn:{ctx.partition}:cloudtrail::{ctx.account_id}:trail/*",
                resource_name="CloudTrail Integrity",
                resource_type="CloudTrail", region="global",
                title=(
                    "CloudTrail log file validation enabled on all trails"
                    if not unvalidated
                    else f"CloudTrail log file validation disabled on {len(unvalidated)} trail(s)"
                ),
                description="Log file validation cryptographically detects tampering or deletion of audit logs.",
                severity="Informational" if not unvalidated else "Medium",
                outcome=CheckOutcome.PASS if not unvalidated else CheckOutcome.FAIL,
                exposure_type="none" if not unvalidated else "account_wide",
                impact_category="visibility_loss",
                evidence={"unvalidated_trails": [t.get("Name") for t in unvalidated]},
                business_impact="Log tampering during an incident may go undetected.",
                remediation="Enable LogFileValidationEnabled on every CloudTrail trail.",
            )

    # GuardDuty
    if "GuardDuty" in enabled_services and "guardduty" in data:
        for region, info in data["guardduty"].get("regions", {}).items():
            enabled = bool(info.get("enabled"))
            ctx.add_resource(
                service="GuardDuty", resource_type="GuardDutyDetector",
                resource_id=info.get("detector_id") or f"guardduty-{region}",
                resource_name=f"GuardDuty ({region})", region=region,
            )
            ctx.add_finding(
                service="GuardDuty", check_id="GD-01",
                resource_id=f"guardduty-{region}",
                resource_arn=f"arn:{ctx.partition}:guardduty:{region}:{ctx.account_id}:detector/*",
                resource_name=f"GuardDuty ({region})", resource_type="GuardDutyDetector",
                region=region,
                title=f"GuardDuty enabled in {region}" if enabled else f"GuardDuty is disabled in {region}",
                description="Amazon GuardDuty provides continuous threat detection across CloudTrail, VPC Flow, and DNS logs.",
                severity="Informational" if enabled else "Medium",
                outcome=CheckOutcome.PASS if enabled else CheckOutcome.FAIL,
                exposure_type="none" if enabled else "internal",
                impact_category="visibility_loss",
                evidence={"region": region, "enabled": enabled, "detector_id": info.get("detector_id")},
                business_impact="Reduced threat detection capability for compromised credentials, crypto-mining, and anomalous traffic.",
                remediation=f"Enable Amazon GuardDuty in {region} (or centrally via AWS Organizations delegated administrator).",
            )

    # AWS Config
    if "Config" in enabled_services and "config" in data:
        for region, info in data["config"].get("regions", {}).items():
            recording = bool(info.get("recording"))
            ctx.add_resource(
                service="Config", resource_type="ConfigRecorder",
                resource_id=info.get("recorder_name") or f"config-{region}",
                resource_name=f"AWS Config ({region})", region=region,
            )
            ctx.add_finding(
                service="Config", check_id="CFG-01",
                resource_id=f"config-{region}",
                resource_arn=f"arn:{ctx.partition}:config:{region}:{ctx.account_id}:config-recorder/*",
                resource_name=f"AWS Config ({region})", resource_type="ConfigRecorder",
                region=region,
                title=f"AWS Config recording active in {region}" if recording else f"AWS Config is not recording in {region}",
                description="AWS Config tracks resource configuration history and enables drift detection.",
                severity="Informational" if recording else "Medium",
                outcome=CheckOutcome.PASS if recording else CheckOutcome.FAIL,
                exposure_type="none" if recording else "internal",
                impact_category="visibility_loss",
                evidence={"region": region, "recording": recording},
                business_impact="Lack of configuration history impedes compliance audits and root-cause analysis.",
                remediation=f"Enable an AWS Config recorder in {region}.",
            )

    # Security Hub
    if "SecurityHub" in enabled_services and "securityhub" in data:
        for region, info in data["securityhub"].get("regions", {}).items():
            enabled = bool(info.get("enabled"))
            ctx.add_resource(
                service="SecurityHub", resource_type="SecurityHub",
                resource_id=f"securityhub-{region}",
                resource_name=f"Security Hub ({region})", region=region,
            )
            ctx.add_finding(
                service="SecurityHub", check_id="SH-01",
                resource_id=f"securityhub-{region}",
                resource_arn=f"arn:{ctx.partition}:securityhub:{region}:{ctx.account_id}:hub/default",
                resource_name=f"Security Hub ({region})", resource_type="SecurityHub",
                region=region,
                title=f"AWS Security Hub enabled in {region}" if enabled else f"AWS Security Hub is disabled in {region}",
                description="Security Hub aggregates security findings and automates compliance standard checks.",
                severity="Informational" if enabled else "Low",
                outcome=CheckOutcome.PASS if enabled else CheckOutcome.FAIL,
                exposure_type="none" if enabled else "internal",
                impact_category="visibility_loss",
                evidence={"region": region, "enabled": enabled},
                business_impact="Fragmented security monitoring across regions and AWS services.",
                remediation=f"Enable AWS Security Hub in {region} with CIS and AWS FSBP standards.",
            )

    # RDS
    if "RDS" in enabled_services and "rds" in data:
        for db in data["rds"].get("instances", []):
            db_id = db["DBInstanceIdentifier"]
            region = db.get("Region", "us-east-1")
            arn = db.get("DBInstanceArn", f"arn:{ctx.partition}:rds:{region}:{ctx.account_id}:db:{db_id}")
            encrypted = bool(db.get("StorageEncrypted"))
            public = bool(db.get("PubliclyAccessible"))

            ctx.add_resource(
                service="RDS", resource_type="RDSInstance",
                resource_id=db_id, resource_name=db_id, region=region, arn=arn,
                metadata={"engine": db.get("Engine"), "encrypted": encrypted, "publicly_accessible": public},
            )
            ctx.add_finding(
                service="RDS", check_id="RDS-01",
                resource_id=f"rds-enc:{db_id}", resource_arn=arn, resource_name=db_id,
                resource_type="RDSInstance", region=region,
                title=f"RDS instance '{db_id}' storage encrypted" if encrypted else f"RDS instance '{db_id}' storage is UNENCRYPTED",
                description="Verifies encryption at rest for Amazon RDS database instances.",
                severity="Informational" if encrypted else "High",
                outcome=CheckOutcome.PASS if encrypted else CheckOutcome.FAIL,
                exposure_type="none" if encrypted else "internal",
                impact_category="data_exposure",
                evidence={"engine": db.get("Engine"), "storage_encrypted": encrypted},
                business_impact="Unencrypted relational databases expose sensitive business data in backups and storage.",
                remediation="Create an encrypted snapshot copy and restore to an encrypted RDS instance.",
            )
            ctx.add_finding(
                service="RDS", check_id="RDS-02",
                resource_id=f"rds-pub:{db_id}", resource_arn=arn, resource_name=db_id,
                resource_type="RDSInstance", region=region,
                title=f"RDS instance '{db_id}' is not publicly accessible" if not public else f"RDS instance '{db_id}' is marked publicly accessible",
                description="Checks the PubliclyAccessible attribute on RDS instances.",
                severity="Critical" if public else "Informational",
                outcome=CheckOutcome.FAIL if public else CheckOutcome.PASS,
                exposure_type="internet_potential" if public else "none",
                impact_category="data_exposure",
                confidence="potential",
                evidence={"engine": db.get("Engine"), "publicly_accessible": public},
                business_impact="Publicly addressable databases risk direct exploitation if security group rules allow ingress.",
                remediation="Set PubliclyAccessible=false and place RDS instances in isolated private subnets.",
            )

    # KMS
    if "KMS" in enabled_services and "kms" in data:
        for key in data["kms"].get("keys", []):
            kid = key["KeyId"]
            region = key.get("Region", "us-east-1")
            arn = key.get("Arn", f"arn:{ctx.partition}:kms:{region}:{ctx.account_id}:key/{kid}")
            ctx.add_resource(
                service="KMS", resource_type="KMSKey",
                resource_id=kid, resource_name=kid, region=region, arn=arn,
                metadata={"rotation_enabled": key.get("RotationEnabled"), "key_manager": key.get("KeyManager")},
            )
            if key.get("KeyManager") == "CUSTOMER" and key.get("KeySpec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT":
                rotated = bool(key.get("RotationEnabled"))
                ctx.add_finding(
                    service="KMS", check_id="KMS-01",
                    resource_id=f"kms-rot:{kid}", resource_arn=arn, resource_name=kid,
                    resource_type="KMSKey", region=region,
                    title=(
                        f"KMS key automatic rotation enabled ({kid[:8]}...)"
                        if rotated
                        else f"KMS key automatic rotation DISABLED ({kid[:8]}...)"
                    ),
                    description="Customer-managed symmetric KMS keys should enable annual automatic key rotation.",
                    severity="Informational" if rotated else "Medium",
                    outcome=CheckOutcome.PASS if rotated else CheckOutcome.FAIL,
                    exposure_type="none" if rotated else "internal",
                    impact_category="hardening",
                    evidence={"key_id": kid, "rotation_enabled": rotated, "key_state": key.get("KeyState")},
                    business_impact="Cryptographic keys that never rotate increase exposure risk over long lifespans.",
                    remediation="Enable automatic annual key rotation on the customer-managed KMS key.",
                )


def scan_optional_services_live(
    ctx: ScanContext,
    client_manager: AWSClientManager,
    enabled_services: set[str],
) -> None:
    """Collect optional AWS service configurations via read-only Boto3 APIs."""
    primary_region = ctx.regions[0] if ctx.regions else "us-east-1"
    collected: dict[str, Any] = {}

    if "CloudTrail" in enabled_services:
        ct = client_manager.client("cloudtrail", region_name=primary_region)
        ok, resp, err_code, err_msg = safe_call(
            ctx, "CloudTrail", primary_region, "describe_trails",
            lambda: ct.describe_trails(includeShadowTrails=False),
        )
        if ok and resp is not None:
            trails = []
            for t in resp.get("trailList", []):
                home_reg = t.get("HomeRegion", primary_region)
                reg_ct = client_manager.client("cloudtrail", region_name=home_reg)
                ok_st, st_resp, _, _ = safe_call(
                    ctx, "CloudTrail", home_reg, f"get_trail_status({t['Name']})",
                    lambda c=reg_ct, arn=t["TrailARN"]: c.get_trail_status(Name=arn),
                )
                trails.append(
                    {
                        "Name": t.get("Name"),
                        "TrailARN": t.get("TrailARN"),
                        "IsMultiRegionTrail": t.get("IsMultiRegionTrail", False),
                        "LogFileValidationEnabled": t.get("LogFileValidationEnabled", False),
                        "IsLogging": st_resp.get("IsLogging", False) if ok_st and st_resp else False,
                        "HomeRegion": home_reg,
                    }
                )
            collected["cloudtrail"] = {"trails": trails}
        else:
            record_api_error_finding(
                ctx, service="CloudTrail", check_id="CT-01",
                resource_id="cloudtrail-account",
                resource_arn=f"arn:{ctx.partition}:cloudtrail::{ctx.account_id}:trail/*",
                resource_name="CloudTrail", resource_type="CloudTrail",
                region="global", operation="cloudtrail:DescribeTrails",
                error_code=err_code or "Error", error_message=err_msg or "",
            )

    if "GuardDuty" in enabled_services:
        gd_regions: dict[str, Any] = {}
        for region in ctx.regions:
            gd = client_manager.client("guardduty", region_name=region)
            ok, resp, err_code, err_msg = safe_call(
                ctx, "GuardDuty", region, "list_detectors", lambda c=gd: c.list_detectors()
            )
            if ok and resp is not None:
                ids = resp.get("DetectorIds", [])
                enabled = False
                if ids:
                    ok_d, d_resp, _, _ = safe_call(
                        ctx, "GuardDuty", region, "get_detector",
                        lambda c=gd, did=ids[0]: c.get_detector(DetectorId=did),
                    )
                    enabled = (d_resp.get("Status") == "ENABLED") if ok_d and d_resp else False
                gd_regions[region] = {"enabled": enabled, "detector_id": ids[0] if ids else None}
            else:
                record_api_error_finding(
                    ctx, service="GuardDuty", check_id="GD-01",
                    resource_id=f"guardduty-{region}",
                    resource_arn=f"arn:{ctx.partition}:guardduty:{region}:{ctx.account_id}:detector/*",
                    resource_name=f"GuardDuty ({region})", resource_type="GuardDutyDetector",
                    region=region, operation="guardduty:ListDetectors",
                    error_code=err_code or "Error", error_message=err_msg or "",
                )
        collected["guardduty"] = {"regions": gd_regions}

    if "Config" in enabled_services:
        cfg_regions: dict[str, Any] = {}
        for region in ctx.regions:
            cfg = client_manager.client("config", region_name=region)
            ok, resp, err_code, err_msg = safe_call(
                ctx, "Config", region, "describe_configuration_recorder_status",
                lambda c=cfg: c.describe_configuration_recorder_status(),
            )
            if ok and resp is not None:
                statuses = resp.get("ConfigurationRecordersStatus", [])
                active = next((s for s in statuses if s.get("recording")), None)
                cfg_regions[region] = {"recording": bool(active), "recorder_name": active.get("name") if active else None}
            else:
                record_api_error_finding(
                    ctx, service="Config", check_id="CFG-01",
                    resource_id=f"config-{region}",
                    resource_arn=f"arn:{ctx.partition}:config:{region}:{ctx.account_id}:config-recorder/*",
                    resource_name=f"AWS Config ({region})", resource_type="ConfigRecorder",
                    region=region, operation="config:DescribeConfigurationRecorderStatus",
                    error_code=err_code or "Error", error_message=err_msg or "",
                )
        collected["config"] = {"regions": cfg_regions}

    if "SecurityHub" in enabled_services:
        sh_regions: dict[str, Any] = {}
        for region in ctx.regions:
            sh = client_manager.client("securityhub", region_name=region)
            ok, _, err_code, err_msg = safe_call(
                ctx, "SecurityHub", region, "describe_hub",
                lambda c=sh: c.describe_hub(),
                ignore_codes={"InvalidAccessException"},
            )
            if ok:
                sh_regions[region] = {"enabled": True}
            elif err_code == "InvalidAccessException":
                sh_regions[region] = {"enabled": False}
            else:
                record_api_error_finding(
                    ctx, service="SecurityHub", check_id="SH-01",
                    resource_id=f"securityhub-{region}",
                    resource_arn=f"arn:{ctx.partition}:securityhub:{region}:{ctx.account_id}:hub/default",
                    resource_name=f"Security Hub ({region})", resource_type="SecurityHub",
                    region=region, operation="securityhub:DescribeHub",
                    error_code=err_code or "Error", error_message=err_msg or "",
                )
        collected["securityhub"] = {"regions": sh_regions}

    if "RDS" in enabled_services:
        rds_instances: list[dict[str, Any]] = []
        for region in ctx.regions:
            rds = client_manager.client("rds", region_name=region)
            ok, dbs, err_code, err_msg = safe_call(
                ctx, "RDS", region, "describe_db_instances",
                lambda c=rds: paginate(c, "describe_db_instances", "DBInstances"),
            )
            if ok:
                for db in dbs:
                    rds_instances.append({**db, "Region": region})
            else:
                record_api_error_finding(
                    ctx, service="RDS", check_id="RDS-01",
                    resource_id=f"rds-{region}",
                    resource_arn=f"arn:{ctx.partition}:rds:{region}:{ctx.account_id}:db:*",
                    resource_name=f"RDS Instances ({region})", resource_type="RDSInstance",
                    region=region, operation="rds:DescribeDBInstances",
                    error_code=err_code or "Error", error_message=err_msg or "",
                )
        collected["rds"] = {"instances": rds_instances}

    if "KMS" in enabled_services:
        kms_keys: list[dict[str, Any]] = []
        for region in ctx.regions:
            kms = client_manager.client("kms", region_name=region)
            ok, keys, err_code, err_msg = safe_call(
                ctx, "KMS", region, "list_keys",
                lambda c=kms: paginate(c, "list_keys", "Keys"),
            )
            if not ok:
                record_api_error_finding(
                    ctx, service="KMS", check_id="KMS-01",
                    resource_id=f"kms-{region}",
                    resource_arn=f"arn:{ctx.partition}:kms:{region}:{ctx.account_id}:key/*",
                    resource_name=f"KMS Keys ({region})", resource_type="KMSKey",
                    region=region, operation="kms:ListKeys",
                    error_code=err_code or "Error", error_message=err_msg or "",
                )
                continue
            for k in keys:
                kid = k["KeyId"]
                ok_d, d_resp, _, _ = safe_call(
                    ctx, "KMS", region, f"describe_key({kid})",
                    lambda c=kms, key_id=kid: c.describe_key(KeyId=key_id),
                )
                meta = d_resp.get("KeyMetadata", {}) if ok_d and d_resp else {}
                if meta.get("KeyManager") == "CUSTOMER" and meta.get("KeyState") == "Enabled":
                    ok_rot, rot_resp, _, _ = safe_call(
                        ctx, "KMS", region, f"get_key_rotation_status({kid})",
                        lambda c=kms, key_id=kid: c.get_key_rotation_status(KeyId=key_id),
                    )
                    kms_keys.append(
                        {
                            "KeyId": kid,
                            "Arn": meta.get("Arn", k.get("KeyArn", "")),
                            "Region": region,
                            "KeyManager": meta.get("KeyManager"),
                            "KeySpec": meta.get("KeySpec", "SYMMETRIC_DEFAULT"),
                            "KeyState": meta.get("KeyState"),
                            "RotationEnabled": rot_resp.get("KeyRotationEnabled", False) if ok_rot and rot_resp else False,
                        }
                    )
        collected["kms"] = {"keys": kms_keys}

    evaluate_optional_services(ctx, collected, enabled_services)
