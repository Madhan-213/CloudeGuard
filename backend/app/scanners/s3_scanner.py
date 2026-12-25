"""AWS S3 Security Scanner.

Checks:
- S3-01: Account-level and bucket-level Block Public Access (combined evaluation)
- S3-02: Publicly accessible S3 bucket status
- S3-03: Public bucket policies (with condition & explicit Deny awareness)
- S3-04: Public bucket ACLs (AllUsers, AuthenticatedUsers)
- S3-05: Default encryption configuration (missing / AES256 / aws:kms)
- S3-06: Bucket versioning disabled or suspended
- S3-07: Server access logging disabled
- S3-08: Bucket policy does not enforce HTTPS (aws:SecureTransport=false Deny)
- S3-09: Insecure cross-account access in bucket policy
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from app.scanners.base import CheckOutcome, ScanContext, record_api_error_finding, safe_call
from app.services.aws_client import AWSClientManager


_PUBLIC_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}
_ACCOUNT_ARN_RE = re.compile(r"arn:aws[a-z\-]*:iam::(\d{12}):")
_REQUIRED_BPA_KEYS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _extract_principals(principal: Any) -> list[str]:
    if principal == "*":
        return ["*"]
    if isinstance(principal, str):
        return [principal]
    if isinstance(principal, dict):
        result: list[str] = []
        for _, val in principal.items():
            result.extend(str(item) for item in _as_list(val))
        return result
    return []


def _bpa_all_enabled(bpa: Optional[dict[str, Any]]) -> bool:
    if not bpa:
        return False
    return all(bool(bpa.get(k, False)) for k in _REQUIRED_BPA_KEYS)


def _policy_denies_insecure_transport(policy: Optional[dict[str, Any]]) -> bool:
    if not policy:
        return False
    for stmt in _as_list(policy.get("Statement")):
        if stmt.get("Effect") != "Deny":
            continue
        cond = stmt.get("Condition") or {}
        bool_cond = cond.get("Bool") or {}
        if str(bool_cond.get("aws:SecureTransport", "")).lower() == "false":
            actions = [str(a).lower() for a in _as_list(stmt.get("Action"))]
            if "s3:*" in actions or "*" in actions:
                return True
    return False


def _evaluate_bucket_policy(
    policy: Optional[dict[str, Any]],
    account_id: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (public_statements, risky_cross_account_statements)."""
    public_stmts: list[dict[str, Any]] = []
    cross_account_stmts: list[dict[str, Any]] = []
    if not policy:
        return public_stmts, cross_account_stmts

    for stmt in _as_list(policy.get("Statement")):
        if stmt.get("Effect") != "Allow":
            continue
        principals = _extract_principals(stmt.get("Principal"))
        has_condition = bool(stmt.get("Condition"))

        if any(p == "*" for p in principals):
            public_stmts.append(
                {
                    "sid": stmt.get("Sid", ""),
                    "principal": stmt.get("Principal"),
                    "action": stmt.get("Action"),
                    "resource": stmt.get("Resource"),
                    "has_condition": has_condition,
                }
            )
            continue

        for p in principals:
            match = _ACCOUNT_ARN_RE.search(p)
            target_acct = match.group(1) if match else (p if p.isdigit() and len(p) == 12 else None)
            if target_acct and target_acct != account_id:
                cross_account_stmts.append(
                    {
                        "sid": stmt.get("Sid", ""),
                        "external_account_id": target_acct,
                        "principal": p,
                        "action": stmt.get("Action"),
                        "has_condition": has_condition,
                    }
                )
    return public_stmts, cross_account_stmts


def evaluate_s3_bucket(
    ctx: ScanContext,
    bucket: dict[str, Any],
    account_bpa: Optional[dict[str, Any]],
) -> None:
    """Evaluate all S3 security checks against a normalized bucket snapshot."""
    name = bucket["name"]
    region = bucket.get("region") or "us-east-1"
    arn = f"arn:{ctx.partition}:s3:::{name}"
    bucket_bpa = bucket.get("public_access_block")
    policy = bucket.get("policy")
    policy_is_public = bucket.get("policy_is_public")
    acl_grants = bucket.get("acl_grants")
    encryption = bucket.get("encryption")
    versioning = bucket.get("versioning")
    logging_cfg = bucket.get("logging")

    ctx.add_resource(
        service="S3",
        resource_type="S3Bucket",
        resource_id=name,
        resource_name=name,
        region=region,
        arn=arn,
        metadata={
            "versioning": versioning,
            "encrypted": bool(encryption),
            "logging_enabled": bool(logging_cfg),
        },
    )

    acct_block_all = _bpa_all_enabled(account_bpa)
    bkt_block_all = _bpa_all_enabled(bucket_bpa)
    effective_block_public_policy = bool(
        (account_bpa or {}).get("BlockPublicPolicy") or (bucket_bpa or {}).get("BlockPublicPolicy")
    )
    effective_restrict_public_buckets = bool(
        (account_bpa or {}).get("RestrictPublicBuckets") or (bucket_bpa or {}).get("RestrictPublicBuckets")
    )
    effective_ignore_public_acls = bool(
        (account_bpa or {}).get("IgnorePublicAcls") or (bucket_bpa or {}).get("IgnorePublicAcls")
    )

    # S3-01: Block Public Access (combined account + bucket)
    bpa_missing = [
        k for k in _REQUIRED_BPA_KEYS
        if not ((account_bpa or {}).get(k) or (bucket_bpa or {}).get(k))
    ]
    ctx.add_finding(
        service="S3",
        check_id="S3-01",
        resource_id=name,
        resource_arn=arn,
        resource_name=name,
        resource_type="S3Bucket",
        region=region,
        title=(
            "S3 Block Public Access enabled effectively"
            if not bpa_missing
            else f"S3 Block Public Access incomplete ({', '.join(bpa_missing)})"
        ),
        description=(
            "Evaluates both account-level and bucket-level S3 Block Public Access settings "
            "before determining effective exposure."
        ),
        severity="High" if bpa_missing else "Informational",
        outcome=CheckOutcome.PASS if not bpa_missing else CheckOutcome.FAIL,
        exposure_type="internet_potential" if bpa_missing else "none",
        impact_category="data_exposure" if bpa_missing else "hardening",
        exploitability="moderate",
        evidence={
            "account_public_access_block": account_bpa or {},
            "bucket_public_access_block": bucket_bpa or {},
            "missing_effective_controls": bpa_missing,
        },
        business_impact="Incomplete Block Public Access allows future bucket policies or ACLs to expose sensitive data publicly.",
        remediation="Enable all four S3 Block Public Access settings at both the account and bucket level unless the bucket intentionally hosts public static assets.",
    )

    # S3-02 & S3-03: Public bucket policy status & policy document inspection
    public_stmts, cross_account_stmts = _evaluate_bucket_policy(policy, ctx.account_id)
    policy_blocked = effective_block_public_policy and effective_restrict_public_buckets
    effectively_public_policy = bool(
        (policy_is_public is True or public_stmts) and not policy_blocked
    )

    if policy_is_public is not None or policy is not None:
        if effectively_public_policy:
            has_only_conditional = bool(public_stmts) and all(s.get("has_condition") for s in public_stmts)
            sev = "High" if has_only_conditional else "Critical"
            ctx.add_finding(
                service="S3",
                check_id="S3-02",
                resource_id=name,
                resource_arn=arn,
                resource_name=name,
                resource_type="S3Bucket",
                region=region,
                title="S3 bucket is effectively publicly accessible via bucket policy",
                description=(
                    "Account-level and bucket-level Block Public Access do not block this "
                    "public bucket policy, creating effective public exposure risk."
                ),
                severity=sev,
                outcome=CheckOutcome.FAIL,
                exposure_type="internet_confirmed" if not has_only_conditional else "internet_potential",
                impact_category="data_exposure",
                exploitability="trivial" if not has_only_conditional else "conditional",
                confidence="confirmed" if not has_only_conditional else "potential",
                evidence={
                    "policy_status_is_public": policy_is_public,
                    "account_bpa_all_enabled": acct_block_all,
                    "bucket_bpa_all_enabled": bkt_block_all,
                    "public_statements": public_stmts,
                },
                business_impact="Unauthorized external users may read, list, or exfiltrate bucket objects, causing data breaches and regulatory penalties.",
                remediation="Remove wildcard Principal statements from the bucket policy or restrict them via strict conditions, and enable S3 Block Public Access.",
            )
        else:
            ctx.add_finding(
                service="S3",
                check_id="S3-02",
                resource_id=name,
                resource_arn=arn,
                resource_name=name,
                resource_type="S3Bucket",
                region=region,
                title="S3 bucket policy does not expose bucket publicly",
                description="Combined Block Public Access and policy inspection show no effective public policy exposure.",
                severity="Informational",
                outcome=CheckOutcome.PASS,
                exposure_type="none",
                evidence={"policy_status_is_public": policy_is_public, "policy_blocked_by_bpa": policy_blocked},
                business_impact="None.",
                remediation="Maintain current public access restrictions.",
            )

    if public_stmts:
        ctx.add_finding(
            service="S3",
            check_id="S3-03",
            resource_id=name,
            resource_arn=arn,
            resource_name=name,
            resource_type="S3Bucket",
            region=region,
            title="S3 bucket policy contains wildcard Principal ('*') Allow statement",
            description="Policy includes Allow statement(s) targeting Principal '*', which grants broad access unless restricted by Block Public Access or Conditions.",
            severity="Medium" if policy_blocked else "Critical",
            outcome=CheckOutcome.FAIL,
            exposure_type="internal" if policy_blocked else "internet_confirmed",
            impact_category="data_exposure",
            exploitability="mitigated" if policy_blocked else "trivial",
            confidence="potential" if policy_blocked else "confirmed",
            evidence={"public_statements": public_stmts, "mitigated_by_bpa": policy_blocked},
            business_impact="Misconfigured policy statements increase blast radius if Block Public Access is ever relaxed.",
            remediation="Replace Principal '*' with explicit IAM role/account ARNs and add aws:SourceVpce or aws:PrincipalOrgID conditions.",
        )

    # S3-04: Public ACLs
    if acl_grants is not None:
        bad_grants = [
            g for g in acl_grants
            if (g.get("Grantee") or {}).get("URI") in _PUBLIC_ACL_URIS
        ]
        if bad_grants:
            ctx.add_finding(
                service="S3",
                check_id="S3-04",
                resource_id=name,
                resource_arn=arn,
                resource_name=name,
                resource_type="S3Bucket",
                region=region,
                title=(
                    "S3 bucket ACL grants public access (mitigated by IgnorePublicAcls)"
                    if effective_ignore_public_acls
                    else "S3 bucket ACL grants public access to AllUsers/AuthenticatedUsers"
                ),
                description="Bucket ACL grants permissions to global AWS groups.",
                severity="Low" if effective_ignore_public_acls else "Critical",
                outcome=CheckOutcome.FAIL,
                exposure_type="internal" if effective_ignore_public_acls else "internet_confirmed",
                impact_category="data_exposure",
                exploitability="mitigated" if effective_ignore_public_acls else "trivial",
                evidence={"public_acl_grants": bad_grants, "ignore_public_acls": effective_ignore_public_acls},
                business_impact="Public ACLs expose bucket listing or object access to any internet user or authenticated AWS account.",
                remediation="Remove AllUsers and AuthenticatedUsers ACL grants and set Object Ownership to BucketOwnerEnforced.",
            )
        else:
            ctx.add_finding(
                service="S3",
                check_id="S3-04",
                resource_id=name,
                resource_arn=arn,
                resource_name=name,
                resource_type="S3Bucket",
                region=region,
                title="S3 bucket ACL has no public grants",
                description="No AllUsers or AuthenticatedUsers ACL grants detected.",
                severity="Informational",
                outcome=CheckOutcome.PASS,
                exposure_type="none",
                evidence={"acl_grants_count": len(acl_grants)},
                business_impact="None.",
                remediation="No action needed.",
            )

    # S3-05: Encryption configuration
    if encryption:
        algo = encryption.get("SSEAlgorithm", "unknown")
        ctx.add_finding(
            service="S3",
            check_id="S3-05",
            resource_id=name,
            resource_arn=arn,
            resource_name=name,
            resource_type="S3Bucket",
            region=region,
            title=f"S3 bucket default encryption enabled ({algo})",
            description="Default server-side encryption is configured on this bucket.",
            severity="Informational",
            outcome=CheckOutcome.PASS,
            exposure_type="none",
            evidence={"encryption": encryption},
            business_impact="None. Note: SSE-KMS is recommended over SSE-S3 (AES256) for regulated workloads requiring key rotation audit trails.",
            remediation="Consider customer-managed KMS keys for sensitive or regulated buckets.",
        )
    elif encryption is None:
        ctx.add_finding(
            service="S3",
            check_id="S3-05",
            resource_id=name,
            resource_arn=arn,
            resource_name=name,
            resource_type="S3Bucket",
            region=region,
            title="S3 bucket missing explicit default encryption configuration",
            description="No explicit ServerSideEncryptionConfiguration was detected on this bucket.",
            severity="Medium",
            outcome=CheckOutcome.FAIL,
            exposure_type="internal",
            impact_category="data_exposure",
            exploitability="low_complexity",
            evidence={"encryption": None},
            business_impact="Lack of explicit encryption policy weakens defense-in-depth and may fail compliance audits.",
            remediation="Configure explicit default encryption using SSE-KMS (aws:kms) or SSE-S3 (AES256) with BucketKeyEnabled.",
        )

    # S3-06: Versioning
    ver_enabled = versioning == "Enabled"
    ctx.add_finding(
        service="S3",
        check_id="S3-06",
        resource_id=name,
        resource_arn=arn,
        resource_name=name,
        resource_type="S3Bucket",
        region=region,
        title=(
            "S3 bucket versioning is enabled"
            if ver_enabled
            else f"S3 bucket versioning is {versioning or 'Disabled'}"
        ),
        description="Versioning protects against accidental deletion, overwrite, and ransomware tampering.",
        severity="Informational" if ver_enabled else "Medium",
        outcome=CheckOutcome.PASS if ver_enabled else CheckOutcome.FAIL,
        exposure_type="none" if ver_enabled else "internal",
        impact_category="hardening",
        exploitability="moderate",
        evidence={"versioning_status": versioning or "Disabled"},
        business_impact="Without versioning, overwritten or deleted objects cannot be recovered directly from S3.",
        remediation="Enable S3 Versioning on the bucket and pair it with lifecycle expiration policies to control storage cost.",
    )

    # S3-07: Access Logging
    log_enabled = bool(logging_cfg and logging_cfg.get("TargetBucket"))
    ctx.add_finding(
        service="S3",
        check_id="S3-07",
        resource_id=name,
        resource_arn=arn,
        resource_name=name,
        resource_type="S3Bucket",
        region=region,
        title="S3 server access logging enabled" if log_enabled else "S3 server access logging disabled",
        description="Server access logging records detailed requests made to the bucket for forensic investigations.",
        severity="Informational" if log_enabled else "Low",
        outcome=CheckOutcome.PASS if log_enabled else CheckOutcome.FAIL,
        exposure_type="none" if log_enabled else "internal",
        impact_category="visibility_loss",
        exploitability="limited",
        evidence={"logging": logging_cfg},
        business_impact="Limited forensic visibility into unauthorized data access or exfiltration attempts.",
        remediation="Enable S3 server access logging or CloudTrail S3 data events targeting a secured, centralized log bucket.",
    )

    # S3-08: Enforce HTTPS (aws:SecureTransport=false Deny)
    https_enforced = _policy_denies_insecure_transport(policy)
    ctx.add_finding(
        service="S3",
        check_id="S3-08",
        resource_id=name,
        resource_arn=arn,
        resource_name=name,
        resource_type="S3Bucket",
        region=region,
        title=(
            "S3 bucket policy enforces HTTPS (TLS)"
            if https_enforced
            else "S3 bucket policy does not explicitly deny HTTP (insecure transport)"
        ),
        description="Checks for a Deny policy statement blocking requests where aws:SecureTransport is false.",
        severity="Informational" if https_enforced else "Medium",
        outcome=CheckOutcome.PASS if https_enforced else CheckOutcome.FAIL,
        exposure_type="none" if https_enforced else "internal",
        impact_category="data_exposure",
        exploitability="low_complexity",
        evidence={"https_enforced": https_enforced, "has_policy": bool(policy)},
        business_impact="Clients could accidentally transmit sensitive data over unencrypted HTTP connections.",
        remediation="Add a bucket policy statement with Effect='Deny', Principal='*', Action='s3:*', and Condition Bool aws:SecureTransport='false'.",
    )

    # S3-09: Cross-account access
    risky_cross = [s for s in cross_account_stmts if not s.get("has_condition")]
    if risky_cross:
        ctx.add_finding(
            service="S3",
            check_id="S3-09",
            resource_id=name,
            resource_arn=arn,
            resource_name=name,
            resource_type="S3Bucket",
            region=region,
            title="S3 bucket policy allows unconditional cross-account access",
            description="Policy grants access to external AWS account ID(s) without restricting conditions.",
            severity="High",
            outcome=CheckOutcome.FAIL,
            exposure_type="cross_account",
            impact_category="data_exposure",
            exploitability="moderate",
            confidence="potential",
            evidence={"cross_account_statements": risky_cross},
            business_impact="Unverified external accounts could access bucket data; verify ownership and apply least-privilege conditions.",
            remediation="Scope cross-account statements to specific IAM role ARNs, minimal actions, and aws:PrincipalOrgID or ExternalId conditions.",
        )


def scan_s3_live(ctx: ScanContext, client_manager: AWSClientManager) -> None:
    """Collect real S3 configuration metadata via read-only Boto3 APIs."""
    primary_region = ctx.regions[0] if ctx.regions else "us-east-1"
    s3 = client_manager.client("s3", region_name=primary_region)
    s3control = client_manager.client("s3control", region_name=primary_region)

    # Account-level Block Public Access
    ok_acct, acct_resp, err_code, err_msg = safe_call(
        ctx,
        "S3",
        "global",
        "get_public_access_block",
        lambda: s3control.get_public_access_block(AccountId=ctx.account_id),
        ignore_codes={"NoSuchPublicAccessBlockConfiguration"},
    )
    account_bpa = acct_resp.get("PublicAccessBlockConfiguration") if ok_acct and acct_resp else None

    ok_list, list_resp, err_code, err_msg = safe_call(
        ctx, "S3", "global", "list_buckets", lambda: s3.list_buckets()
    )
    if not ok_list or list_resp is None:
        record_api_error_finding(
            ctx,
            service="S3",
            check_id="S3-01",
            resource_id="account-s3",
            resource_arn=f"arn:{ctx.partition}:s3:::*",
            resource_name="S3 Account",
            resource_type="S3Account",
            region="global",
            operation="s3:ListAllMyBuckets",
            error_code=err_code or "Error",
            error_message=err_msg or "Failed to list S3 buckets",
        )
        return

    for raw_bucket in list_resp.get("Buckets", []):
        name = raw_bucket["Name"]
        bucket_region = primary_region
        ok_loc, loc_resp, _, _ = safe_call(
            ctx, "S3", "global", f"get_bucket_location({name})", lambda n=name: s3.get_bucket_location(Bucket=n)
        )
        if ok_loc and loc_resp:
            loc = loc_resp.get("LocationConstraint")
            bucket_region = "us-east-1" if not loc else ("eu-west-1" if loc == "EU" else loc)

        regional_s3 = client_manager.client("s3", region_name=bucket_region)

        ok_bpa, bpa_resp, bpa_err, bpa_msg = safe_call(
            ctx, "S3", bucket_region, f"get_public_access_block({name})",
            lambda c=regional_s3, n=name: c.get_public_access_block(Bucket=n),
            ignore_codes={"NoSuchPublicAccessBlockConfiguration"},
        )
        bucket_bpa = bpa_resp.get("PublicAccessBlockConfiguration") if ok_bpa and bpa_resp else None
        if not ok_bpa and bpa_err and bpa_err != "NoSuchPublicAccessBlockConfiguration":
            record_api_error_finding(
                ctx, service="S3", check_id="S3-01", resource_id=name,
                resource_arn=f"arn:{ctx.partition}:s3:::{name}", resource_name=name,
                resource_type="S3Bucket", region=bucket_region,
                operation="s3:GetBucketPublicAccessBlock", error_code=bpa_err, error_message=bpa_msg or "",
            )

        ok_ps, ps_resp, _, _ = safe_call(
            ctx, "S3", bucket_region, f"get_bucket_policy_status({name})",
            lambda c=regional_s3, n=name: c.get_bucket_policy_status(Bucket=n),
            ignore_codes={"NoSuchBucketPolicy"},
        )
        policy_is_public = ps_resp.get("PolicyStatus", {}).get("IsPublic") if ok_ps and ps_resp else False

        ok_pol, pol_resp, _, _ = safe_call(
            ctx, "S3", bucket_region, f"get_bucket_policy({name})",
            lambda c=regional_s3, n=name: c.get_bucket_policy(Bucket=n),
            ignore_codes={"NoSuchBucketPolicy"},
        )
        policy_doc = None
        if ok_pol and pol_resp and pol_resp.get("Policy"):
            try:
                policy_doc = json.loads(pol_resp["Policy"])
            except json.JSONDecodeError:
                policy_doc = None

        ok_acl, acl_resp, acl_err, acl_msg = safe_call(
            ctx, "S3", bucket_region, f"get_bucket_acl({name})",
            lambda c=regional_s3, n=name: c.get_bucket_acl(Bucket=n),
        )
        acl_grants = acl_resp.get("Grants", []) if ok_acl and acl_resp else None
        if not ok_acl and acl_err:
            record_api_error_finding(
                ctx, service="S3", check_id="S3-04", resource_id=name,
                resource_arn=f"arn:{ctx.partition}:s3:::{name}", resource_name=name,
                resource_type="S3Bucket", region=bucket_region,
                operation="s3:GetBucketAcl", error_code=acl_err, error_message=acl_msg or "",
            )

        ok_enc, enc_resp, enc_err, _ = safe_call(
            ctx, "S3", bucket_region, f"get_bucket_encryption({name})",
            lambda c=regional_s3, n=name: c.get_bucket_encryption(Bucket=n),
            ignore_codes={"ServerSideEncryptionConfigurationNotFoundError"},
        )
        encryption = None
        if ok_enc and enc_resp:
            rules = enc_resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            if rules:
                encryption = rules[0].get("ApplyServerSideEncryptionByDefault")
        elif enc_err == "ServerSideEncryptionConfigurationNotFoundError":
            encryption = None

        ok_ver, ver_resp, _, _ = safe_call(
            ctx, "S3", bucket_region, f"get_bucket_versioning({name})",
            lambda c=regional_s3, n=name: c.get_bucket_versioning(Bucket=n),
        )
        versioning = ver_resp.get("Status", "Disabled") if ok_ver and ver_resp else None

        ok_log, log_resp, _, _ = safe_call(
            ctx, "S3", bucket_region, f"get_bucket_logging({name})",
            lambda c=regional_s3, n=name: c.get_bucket_logging(Bucket=n),
        )
        logging_cfg = log_resp.get("LoggingEnabled") if ok_log and log_resp else None

        evaluate_s3_bucket(
            ctx,
            {
                "name": name,
                "region": bucket_region,
                "public_access_block": bucket_bpa,
                "policy_is_public": policy_is_public,
                "policy": policy_doc,
                "acl_grants": acl_grants,
                "encryption": encryption,
                "versioning": versioning,
                "logging": logging_cfg,
            },
            account_bpa,
        )
