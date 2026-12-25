"""AWS IAM Security Scanner.

Checks:
- IAM-01: Root account without MFA
- IAM-02: Root account access keys present
- IAM-03: IAM users with console access without MFA
- IAM-04: Unused IAM users (no activity > 90 days)
- IAM-05: Access keys older than 90 days
- IAM-06: Inactive access keys
- IAM-07: Excessive IAM permissions / wildcard actions & resources (condition & Deny aware)
- IAM-08: AdministratorAccess managed policy attached
- IAM-09: Weak IAM password policy
- IAM-10: Risky IAM role trust policies
- IAM-11: Potential privilege escalation permissions

NOTE: Static IAM policy inspection cannot fully resolve AWS Organizations SCPs,
permission boundaries, or session policies. CloudGuard documents these limitations
explicitly in every finding/report.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Optional

from app.scanners.base import CheckOutcome, ScanContext, paginate, record_api_error_finding, safe_call
from app.services.aws_client import AWSClientManager


_ADMIN_POLICY_ARN_SUFFIX = ":policy/AdministratorAccess"
_ACCOUNT_ARN_RE = re.compile(r"arn:aws[a-z\-]*:iam::(\d{12}):")

_PRIVESC_ACTIONS = {
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:createaccesskey",
    "iam:updateloginprofile",
    "iam:createloginprofile",
    "iam:addusertogroup",
    "iam:updateassumerolepolicy",
    "sts:assumerole",
}
_PASSROLE_COMPUTE_PAIRS = {
    "ec2:runinstances",
    "lambda:createfunction",
    "lambda:updatefunctionconfiguration",
    "ecs:registertaskdefinition",
    "glue:createjob",
    "cloudformation:createstack",
}


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _extract_principals(principal: Any) -> list[str]:
    if principal == "*":
        return ["*"]
    if isinstance(principal, str):
        return [principal]
    if isinstance(principal, dict):
        items: list[str] = []
        for _, v in principal.items():
            items.extend(str(x) for x in _as_list(v))
        return items
    return []


def _policy_has_explicit_deny(doc: Optional[dict[str, Any]]) -> bool:
    if not doc:
        return False
    return any(s.get("Effect") == "Deny" for s in _as_list(doc.get("Statement")))


def _inspect_policy_document(
    ctx: ScanContext,
    *,
    principal_type: str,
    principal_name: str,
    principal_arn: str,
    policy_name: str,
    policy_source: str,
    doc: Optional[dict[str, Any]],
) -> None:
    """Inspect one IAM policy document for wildcard grants and privilege escalation."""
    if not doc:
        return

    stmts = _as_list(doc.get("Statement"))
    has_explicit_deny = _policy_has_explicit_deny(doc)
    all_allowed_actions: set[str] = set()
    privesc_hits: set[str] = set()

    for stmt in stmts:
        if stmt.get("Effect") != "Allow":
            continue
        actions = [str(a) for a in _as_list(stmt.get("Action"))]
        resources = [str(r) for r in _as_list(stmt.get("Resource"))]
        has_condition = bool(stmt.get("Condition"))
        wildcard_resource = any(r == "*" for r in resources)

        lower_actions = {a.lower() for a in actions}
        all_allowed_actions.update(lower_actions)

        # IAM-07: Wildcard actions & resources
        full_admin_stmt = any(a in {"*", "*:*"} for a in actions) and wildcard_resource
        service_wildcard_stmt = any(a.endswith(":*") for a in actions) and wildcard_resource

        if full_admin_stmt or service_wildcard_stmt:
            if full_admin_stmt and not has_condition:
                sev = "Critical"
                exposure = "account_wide"
                exploitability = "trivial"
                confidence = "confirmed" if not has_explicit_deny else "potential"
            elif full_admin_stmt and has_condition:
                sev = "High"
                exposure = "account_wide"
                exploitability = "conditional"
                confidence = "potential"
            elif service_wildcard_stmt and not has_condition:
                sev = "High"
                exposure = "account_wide"
                exploitability = "low_complexity"
                confidence = "potential"
            else:
                sev = "Medium"
                exposure = "internal"
                exploitability = "conditional"
                confidence = "potential"

            ctx.add_finding(
                service="IAM", check_id="IAM-07",
                resource_id=f"{principal_type}:{principal_name}:{policy_name}",
                resource_arn=principal_arn,
                resource_name=f"{principal_name} ({policy_name})",
                resource_type=f"IAM{principal_type}",
                region="global",
                title=(
                    f"IAM {principal_type.lower()} '{principal_name}' has "
                    + ("full wildcard (*:*) Allow" if full_admin_stmt else "service wildcard Allow")
                    + (" with Condition" if has_condition else "")
                ),
                description=(
                    f"Policy '{policy_name}' ({policy_source}) grants overly broad wildcard actions on Resource '*'. "
                    + ("Condition keys partially constrain execution; evaluate carefully." if has_condition else "")
                    + (" Explicit Deny statement(s) exist in the same policy." if has_explicit_deny else "")
                    + " Effective permissions also depend on SCPs and permission boundaries."
                ),
                severity=sev, outcome=CheckOutcome.FAIL,
                exposure_type=exposure, impact_category="privilege_escalation",
                exploitability=exploitability, confidence=confidence,
                evidence={
                    "principal_type": principal_type,
                    "principal_name": principal_name,
                    "policy_name": policy_name,
                    "policy_source": policy_source,
                    "actions": actions,
                    "resources": resources,
                    "has_condition": has_condition,
                    "condition": stmt.get("Condition"),
                    "policy_has_explicit_deny": has_explicit_deny,
                },
                business_impact="Excessive wildcard permissions widen blast radius if this identity or workload is compromised.",
                remediation="Replace wildcard actions/resources with specific least-privilege actions and resource ARNs. Validate effective access with IAM Access Analyzer.",
            )

        # Collect privilege escalation indicators (only on unrestricted/broad resources)
        if wildcard_resource:
            for act in lower_actions:
                if act in _PRIVESC_ACTIONS:
                    privesc_hits.add(act)

    # Check iam:PassRole + compute service escalation vector
    if "iam:passrole" in all_allowed_actions:
        paired = [a for a in all_allowed_actions if a in _PASSROLE_COMPUTE_PAIRS]
        if paired:
            privesc_hits.add("iam:passrole")
            privesc_hits.update(paired)

    if privesc_hits:
        ctx.add_finding(
            service="IAM", check_id="IAM-11",
            resource_id=f"{principal_type}:{principal_name}:{policy_name}:privesc",
            resource_arn=principal_arn,
            resource_name=f"{principal_name} ({policy_name})",
            resource_type=f"IAM{principal_type}",
            region="global",
            title=f"Potential privilege escalation permissions on {principal_type.lower()} '{principal_name}'",
            description=(
                f"Policy '{policy_name}' includes action(s) commonly involved in IAM privilege escalation paths. "
                "Verify whether SCPs, permission boundaries, or resource conditions prevent abuse."
            ),
            severity="High", outcome=CheckOutcome.FAIL,
            exposure_type="account_wide", impact_category="privilege_escalation",
            exploitability="moderate", confidence="potential",
            evidence={
                "principal_name": principal_name,
                "policy_name": policy_name,
                "policy_source": policy_source,
                "escalation_actions": sorted(privesc_hits),
                "policy_has_explicit_deny": has_explicit_deny,
            },
            business_impact="A compromised principal may escalate privileges to full account administrator.",
            remediation="Scope IAM mutation and iam:PassRole permissions to specific ARNs, apply permissions boundaries, and enforce least privilege.",
        )


def _evaluate_trust_policy(ctx: ScanContext, role: dict[str, Any]) -> None:
    role_name = role["RoleName"]
    role_arn = role.get("Arn", f"arn:{ctx.partition}:iam::{ctx.account_id}:role/{role_name}")
    trust_doc = role.get("AssumeRolePolicyDocument")
    if not trust_doc:
        return

    risky_entries: list[dict[str, Any]] = []
    for stmt in _as_list(trust_doc.get("Statement")):
        if stmt.get("Effect") != "Allow":
            continue
        principals = _extract_principals(stmt.get("Principal"))
        cond = stmt.get("Condition") or {}
        has_external_id = "sts:ExternalId" in str(cond)
        has_org_id = "aws:PrincipalOrgID" in str(cond)
        has_any_condition = bool(cond)

        for p in principals:
            if p == "*":
                risky_entries.append({
                    "issue": "wildcard_principal",
                    "principal": p,
                    "has_condition": has_any_condition,
                    "severity": "Critical" if not has_any_condition else "High",
                })
                continue
            match = _ACCOUNT_ARN_RE.search(p)
            target_acct = match.group(1) if match else (p if p.isdigit() and len(p) == 12 else None)
            if target_acct and target_acct != ctx.account_id and not (has_external_id or has_org_id):
                risky_entries.append({
                    "issue": "external_account_no_external_id_or_org",
                    "principal": p,
                    "external_account_id": target_acct,
                    "has_condition": has_any_condition,
                    "severity": "High",
                })

    if risky_entries:
        top_sev = "Critical" if any(e["severity"] == "Critical" for e in risky_entries) else "High"
        ctx.add_finding(
            service="IAM", check_id="IAM-10",
            resource_id=f"role-trust:{role_name}",
            resource_arn=role_arn,
            resource_name=role_name,
            resource_type="IAMRole",
            region="global",
            title=f"Risky trust policy on IAM role '{role_name}'",
            description="Role trust policy allows wildcard or unrestricted cross-account role assumption.",
            severity=top_sev, outcome=CheckOutcome.FAIL,
            exposure_type="cross_account" if top_sev == "High" else "internet_confirmed",
            impact_category="privilege_escalation",
            exploitability="trivial" if top_sev == "Critical" else "moderate",
            confidence="confirmed" if top_sev == "Critical" else "potential",
            evidence={"risky_trust_statements": risky_entries, "trust_policy": trust_doc},
            business_impact="Unauthorized external identities may assume this role (confused deputy or cross-account takeover).",
            remediation="Restrict Principal to explicit trusted ARNs and enforce sts:ExternalId or aws:PrincipalOrgID conditions.",
        )
    else:
        ctx.add_finding(
            service="IAM", check_id="IAM-10",
            resource_id=f"role-trust:{role_name}",
            resource_arn=role_arn,
            resource_name=role_name,
            resource_type="IAMRole",
            region="global",
            title=f"IAM role '{role_name}' trust policy follows scoped principal checks",
            description="No wildcard or unguarded external account principals detected in trust policy.",
            severity="Informational", outcome=CheckOutcome.PASS, exposure_type="none",
            evidence={"statements_checked": len(_as_list(trust_doc.get("Statement")))},
            business_impact="None.", remediation="No action needed.",
        )


def evaluate_iam_snapshot(ctx: ScanContext, iam_data: dict[str, Any]) -> None:
    """Evaluate all IAM security checks from a normalized IAM snapshot."""
    summary = iam_data.get("account_summary") or {}
    root_arn = f"arn:{ctx.partition}:iam::{ctx.account_id}:root"

    ctx.add_resource(
        service="IAM", resource_type="IAMAccountSummary",
        resource_id="iam-account-root", resource_name="AWS Root Account",
        region="global", arn=root_arn,
    )

    # IAM-01: Root MFA
    if "AccountMFAEnabled" in summary:
        root_mfa = int(summary.get("AccountMFAEnabled", 0)) >= 1
        ctx.add_finding(
            service="IAM", check_id="IAM-01",
            resource_id="root-mfa", resource_arn=root_arn, resource_name="AWS Root Account",
            resource_type="IAMRootAccount", region="global",
            title="Root account MFA enabled" if root_mfa else "Root account does NOT have MFA enabled",
            description="Root user holds unrestricted control over the AWS account.",
            severity="Informational" if root_mfa else "Critical",
            outcome=CheckOutcome.PASS if root_mfa else CheckOutcome.FAIL,
            exposure_type="none" if root_mfa else "account_wide",
            impact_category="account_takeover" if not root_mfa else "hardening",
            exploitability="moderate",
            evidence={"AccountMFAEnabled": summary.get("AccountMFAEnabled")},
            business_impact="Compromise of the root password alone leads to complete account takeover.",
            remediation="Enable hardware/FIDO2 or virtual MFA on the AWS root user immediately.",
        )

    # IAM-02: Root Access Keys
    if "AccountAccessKeysPresent" in summary:
        has_root_keys = int(summary.get("AccountAccessKeysPresent", 0)) > 0
        ctx.add_finding(
            service="IAM", check_id="IAM-02",
            resource_id="root-access-keys", resource_arn=root_arn, resource_name="AWS Root Account",
            resource_type="IAMRootAccount", region="global",
            title="No root account access keys exist" if not has_root_keys else "Root account has active access key(s)",
            description="Programmatic access keys should never exist on the root account.",
            severity="Critical" if has_root_keys else "Informational",
            outcome=CheckOutcome.FAIL if has_root_keys else CheckOutcome.PASS,
            exposure_type="account_wide" if has_root_keys else "none",
            impact_category="account_takeover" if has_root_keys else "hardening",
            exploitability="low_complexity",
            evidence={"AccountAccessKeysPresent": summary.get("AccountAccessKeysPresent")},
            business_impact="Leaked root access keys allow unrestricted programmatic destruction or theft of all account resources.",
            remediation="Migrate workloads to IAM roles, deactivate, and permanently delete all root access keys.",
        )

    # IAM-09: Password Policy
    pw_policy = iam_data.get("password_policy")
    if pw_policy is not None:
        issues: list[str] = []
        if not pw_policy:
            issues.append("No custom IAM password policy configured")
        else:
            if int(pw_policy.get("MinimumPasswordLength", 0)) < 14:
                issues.append(f"MinimumPasswordLength={pw_policy.get('MinimumPasswordLength')} (< 14)")
            if not pw_policy.get("RequireSymbols", False):
                issues.append("RequireSymbols disabled")
            if not pw_policy.get("RequireNumbers", False):
                issues.append("RequireNumbers disabled")
            if not pw_policy.get("RequireUppercaseCharacters", False):
                issues.append("RequireUppercaseCharacters disabled")
            if not pw_policy.get("RequireLowercaseCharacters", False):
                issues.append("RequireLowercaseCharacters disabled")
            if int(pw_policy.get("PasswordReusePrevention", 0)) < 24:
                issues.append(f"PasswordReusePrevention={pw_policy.get('PasswordReusePrevention', 0)} (< 24)")
            max_age = int(pw_policy.get("MaxPasswordAge", 0))
            if max_age == 0 or max_age > 90:
                issues.append(f"MaxPasswordAge={max_age} (should be <= 90 days)")

        ctx.add_finding(
            service="IAM", check_id="IAM-09",
            resource_id="iam-password-policy", resource_arn=root_arn, resource_name="IAM Password Policy",
            resource_type="IAMPasswordPolicy", region="global",
            title="IAM password policy meets hardening baseline" if not issues else "Weak IAM account password policy",
            description="Evaluates minimum length, character complexity, reuse prevention, and expiration.",
            severity="Medium" if issues else "Informational",
            outcome=CheckOutcome.FAIL if issues else CheckOutcome.PASS,
            exposure_type="account_wide" if issues else "none",
            impact_category="account_takeover" if issues else "hardening",
            evidence={"policy": pw_policy, "issues": issues},
            business_impact="Weak password policies increase susceptibility to brute-force and credential stuffing.",
            remediation="Set minimum length >= 14, require uppercase/lowercase/numbers/symbols, prevent reuse of 24 passwords, and configure expiration per organizational policy.",
        )

    # IAM Users
    for user in iam_data.get("users", []):
        uname = user["UserName"]
        uarn = user.get("Arn", f"arn:{ctx.partition}:iam::{ctx.account_id}:user/{uname}")
        has_console = bool(user.get("HasConsolePassword", False))
        mfa_devices = user.get("MfaDevices", [])
        last_activity_days = user.get("LastActivityDaysAgo")

        ctx.add_resource(
            service="IAM", resource_type="IAMUser",
            resource_id=uname, resource_name=uname, region="global", arn=uarn,
            metadata={"has_console": has_console, "mfa_enabled": bool(mfa_devices)},
        )

        # IAM-03: User MFA
        if has_console:
            has_mfa = len(mfa_devices) > 0
            ctx.add_finding(
                service="IAM", check_id="IAM-03",
                resource_id=f"user-mfa:{uname}", resource_arn=uarn, resource_name=uname,
                resource_type="IAMUser", region="global",
                title=(
                    f"IAM console user '{uname}' has MFA enabled"
                    if has_mfa
                    else f"IAM console user '{uname}' does NOT have MFA enabled"
                ),
                description="Human console users should always be protected by multi-factor authentication.",
                severity="Informational" if has_mfa else "High",
                outcome=CheckOutcome.PASS if has_mfa else CheckOutcome.FAIL,
                exposure_type="none" if has_mfa else "account_wide",
                impact_category="account_takeover" if not has_mfa else "hardening",
                evidence={"has_console_password": True, "mfa_device_count": len(mfa_devices)},
                business_impact="Phished or reused passwords grant immediate console access without MFA.",
                remediation="Enforce MFA registration and adopt AWS IAM Identity Center (SSO) where possible.",
            )

        # IAM-04: Unused IAM users
        if last_activity_days is not None and last_activity_days > ctx.inactive_user_days:
            ctx.add_finding(
                service="IAM", check_id="IAM-04",
                resource_id=f"user-unused:{uname}", resource_arn=uarn, resource_name=uname,
                resource_type="IAMUser", region="global",
                title=f"Unused IAM user '{uname}' (inactive {last_activity_days} days)",
                description=f"User has shown no recorded password or access key usage in over {ctx.inactive_user_days} days.",
                severity="Medium", outcome=CheckOutcome.FAIL,
                exposure_type="internal", impact_category="account_takeover",
                evidence={"last_activity_days_ago": last_activity_days, "threshold_days": ctx.inactive_user_days},
                business_impact="Stale identities retain unnecessary access and are rarely monitored for compromise.",
                remediation="Disable or remove unused IAM users after confirming no active dependency exists.",
            )

        # IAM-05 & IAM-06: Access keys
        for key in user.get("AccessKeys", []):
            key_id = key["AccessKeyId"]
            masked_key = f"{key_id[:4]}************{key_id[-4:]}" if len(key_id) > 8 else key_id
            status = key.get("Status", "Active")
            age_days = int(key.get("AgeDays", 0))

            if status == "Inactive":
                ctx.add_finding(
                    service="IAM", check_id="IAM-06",
                    resource_id=f"key-inactive:{uname}:{masked_key}", resource_arn=uarn, resource_name=uname,
                    resource_type="IAMAccessKey", region="global",
                    title=f"Inactive IAM access key on user '{uname}'",
                    description="Inactive access key should be removed if no longer needed to reduce credential clutter.",
                    severity="Low", outcome=CheckOutcome.FAIL,
                    exposure_type="internal", impact_category="hardening",
                    evidence={"access_key_id": masked_key, "status": status, "age_days": age_days},
                    business_impact="Inactive keys may be inadvertently re-enabled with old privileges.",
                    remediation="Delete obsolete inactive access keys.",
                )
            elif age_days > ctx.access_key_max_age_days:
                ctx.add_finding(
                    service="IAM", check_id="IAM-05",
                    resource_id=f"key-age:{uname}:{masked_key}", resource_arn=uarn, resource_name=uname,
                    resource_type="IAMAccessKey", region="global",
                    title=f"IAM access key on '{uname}' is {age_days} days old (> {ctx.access_key_max_age_days} days)",
                    description="Long-lived static IAM access keys increase exposure window if leaked.",
                    severity="High" if age_days > 180 else "Medium", outcome=CheckOutcome.FAIL,
                    exposure_type="account_wide", impact_category="account_takeover",
                    evidence={"access_key_id": masked_key, "status": status, "age_days": age_days, "max_age_days": ctx.access_key_max_age_days},
                    business_impact="Unrotated static keys can persist undetected in repos, laptops, or CI logs.",
                    remediation="Rotate the access key or replace static keys with temporary STS / IAM role credentials.",
                )

        # Attached managed policies
        for pol in user.get("AttachedPolicies", []):
            if str(pol.get("PolicyArn", "")).endswith(_ADMIN_POLICY_ARN_SUFFIX):
                ctx.add_finding(
                    service="IAM", check_id="IAM-08",
                    resource_id=f"admin-user:{uname}", resource_arn=uarn, resource_name=uname,
                    resource_type="IAMUser", region="global",
                    title=f"AdministratorAccess policy directly attached to user '{uname}'",
                    description="Direct attachment of AWS managed AdministratorAccess grants full control over all AWS services.",
                    severity="Critical", outcome=CheckOutcome.FAIL,
                    exposure_type="account_wide", impact_category="privilege_escalation",
                    exploitability="trivial",
                    evidence={"policy_name": pol.get("PolicyName"), "policy_arn": pol.get("PolicyArn")},
                    business_impact="Compromise of this user yields immediate full AWS account compromise.",
                    remediation="Replace direct AdministratorAccess with least-privilege job-function policies assigned via IAM groups or SSO roles.",
                )
            _inspect_policy_document(
                ctx, principal_type="User", principal_name=uname, principal_arn=uarn,
                policy_name=pol.get("PolicyName", "unknown"),
                policy_source=f"attached:{pol.get('PolicyArn', '')}",
                doc=pol.get("Document"),
            )

        for pol in user.get("InlinePolicies", []):
            _inspect_policy_document(
                ctx, principal_type="User", principal_name=uname, principal_arn=uarn,
                policy_name=pol.get("PolicyName", "inline"),
                policy_source="inline",
                doc=pol.get("Document"),
            )

    # IAM Groups
    for group in iam_data.get("groups", []):
        gname = group["GroupName"]
        garn = group.get("Arn", f"arn:{ctx.partition}:iam::{ctx.account_id}:group/{gname}")
        ctx.add_resource(
            service="IAM", resource_type="IAMGroup",
            resource_id=gname, resource_name=gname, region="global", arn=garn,
        )
        for pol in group.get("AttachedPolicies", []):
            if str(pol.get("PolicyArn", "")).endswith(_ADMIN_POLICY_ARN_SUFFIX):
                ctx.add_finding(
                    service="IAM", check_id="IAM-08",
                    resource_id=f"admin-group:{gname}", resource_arn=garn, resource_name=gname,
                    resource_type="IAMGroup", region="global",
                    title=f"AdministratorAccess policy attached to IAM group '{gname}'",
                    description="All members of this group inherit full administrative privileges.",
                    severity="High", outcome=CheckOutcome.FAIL,
                    exposure_type="account_wide", impact_category="privilege_escalation",
                    evidence={"policy_name": pol.get("PolicyName"), "policy_arn": pol.get("PolicyArn")},
                    business_impact="Broad group admin rights risk privilege sprawl across multiple users.",
                    remediation="Review group membership and replace AdministratorAccess with scoped least-privilege policies.",
                )
            _inspect_policy_document(
                ctx, principal_type="Group", principal_name=gname, principal_arn=garn,
                policy_name=pol.get("PolicyName", "unknown"),
                policy_source=f"attached:{pol.get('PolicyArn', '')}",
                doc=pol.get("Document"),
            )
        for pol in group.get("InlinePolicies", []):
            _inspect_policy_document(
                ctx, principal_type="Group", principal_name=gname, principal_arn=garn,
                policy_name=pol.get("PolicyName", "inline"),
                policy_source="inline",
                doc=pol.get("Document"),
            )

    # IAM Roles
    for role in iam_data.get("roles", []):
        rname = role["RoleName"]
        rarn = role.get("Arn", f"arn:{ctx.partition}:iam::{ctx.account_id}:role/{rname}")
        # Skip AWS service-linked roles from noisy admin checks
        is_service_linked = "/aws-service-role/" in rarn
        ctx.add_resource(
            service="IAM", resource_type="IAMRole",
            resource_id=rname, resource_name=rname, region="global", arn=rarn,
        )
        if not is_service_linked:
            _evaluate_trust_policy(ctx, role)
            for pol in role.get("AttachedPolicies", []):
                if str(pol.get("PolicyArn", "")).endswith(_ADMIN_POLICY_ARN_SUFFIX):
                    ctx.add_finding(
                        service="IAM", check_id="IAM-08",
                        resource_id=f"admin-role:{rname}", resource_arn=rarn, resource_name=rname,
                        resource_type="IAMRole", region="global",
                        title=f"AdministratorAccess policy attached to IAM role '{rname}'",
                        description="Role carries full AWS administrative access; verify strict trust policy and justification.",
                        severity="High", outcome=CheckOutcome.FAIL,
                        exposure_type="account_wide", impact_category="privilege_escalation",
                        evidence={"policy_name": pol.get("PolicyName"), "policy_arn": pol.get("PolicyArn")},
                        business_impact="Any workload or principal allowed to assume this role gains full account control.",
                        remediation="Scope role permissions to the minimum required services and actions.",
                    )
                _inspect_policy_document(
                    ctx, principal_type="Role", principal_name=rname, principal_arn=rarn,
                    policy_name=pol.get("PolicyName", "unknown"),
                    policy_source=f"attached:{pol.get('PolicyArn', '')}",
                    doc=pol.get("Document"),
                )
            for pol in role.get("InlinePolicies", []):
                _inspect_policy_document(
                    ctx, principal_type="Role", principal_name=rname, principal_arn=rarn,
                    policy_name=pol.get("PolicyName", "inline"),
                    policy_source="inline",
                    doc=pol.get("Document"),
                )


def scan_iam_live(ctx: ScanContext, client_manager: AWSClientManager) -> None:
    """Collect real IAM metadata using paginated read-only Boto3 calls."""
    iam = client_manager.client("iam", region_name=ctx.regions[0] if ctx.regions else "us-east-1")
    now = datetime.now(timezone.utc)

    ok_sum, sum_resp, sum_err, sum_msg = safe_call(
        ctx, "IAM", "global", "get_account_summary", lambda: iam.get_account_summary()
    )
    account_summary = sum_resp.get("SummaryMap", {}) if ok_sum and sum_resp else {}
    if not ok_sum:
        record_api_error_finding(
            ctx, service="IAM", check_id="IAM-01", resource_id="iam-summary",
            resource_arn=f"arn:{ctx.partition}:iam::{ctx.account_id}:root",
            resource_name="IAM Account Summary", resource_type="IAMAccountSummary",
            region="global", operation="iam:GetAccountSummary",
            error_code=sum_err or "Error", error_message=sum_msg or "",
        )

    ok_pw, pw_resp, pw_err, _ = safe_call(
        ctx, "IAM", "global", "get_account_password_policy",
        lambda: iam.get_account_password_policy(),
        ignore_codes={"NoSuchEntity"},
    )
    if ok_pw and pw_resp:
        password_policy: Optional[dict[str, Any]] = pw_resp.get("PasswordPolicy", {})
    elif pw_err == "NoSuchEntity":
        password_policy = {}
    else:
        password_policy = None

    # Helper cache for managed policy documents
    policy_doc_cache: dict[str, Optional[dict[str, Any]]] = {}

    def get_managed_policy_doc(policy_arn: str) -> Optional[dict[str, Any]]:
        if policy_arn in policy_doc_cache:
            return policy_doc_cache[policy_arn]
        ok_p, p_resp, _, _ = safe_call(
            ctx, "IAM", "global", f"get_policy({policy_arn})",
            lambda a=policy_arn: iam.get_policy(PolicyArn=a),
        )
        if not ok_p or not p_resp:
            policy_doc_cache[policy_arn] = None
            return None
        ver_id = p_resp.get("Policy", {}).get("DefaultVersionId")
        if not ver_id:
            policy_doc_cache[policy_arn] = None
            return None
        ok_v, v_resp, _, _ = safe_call(
            ctx, "IAM", "global", f"get_policy_version({policy_arn}:{ver_id})",
            lambda a=policy_arn, v=ver_id: iam.get_policy_version(PolicyArn=a, VersionId=v),
        )
        doc = v_resp.get("PolicyVersion", {}).get("Document") if ok_v and v_resp else None
        policy_doc_cache[policy_arn] = doc
        return doc

    # Users
    ok_u, raw_users, u_err, u_msg = safe_call(
        ctx, "IAM", "global", "list_users", lambda: paginate(iam, "list_users", "Users")
    )
    users: list[dict[str, Any]] = []
    if not ok_u:
        record_api_error_finding(
            ctx, service="IAM", check_id="IAM-03", resource_id="iam-users",
            resource_arn=f"arn:{ctx.partition}:iam::{ctx.account_id}:user/*",
            resource_name="IAM Users", resource_type="IAMUser",
            region="global", operation="iam:ListUsers",
            error_code=u_err or "Error", error_message=u_msg or "",
        )
    else:
        for u in raw_users:
            uname = u["UserName"]
            ok_lp, _, lp_err, _ = safe_call(
                ctx, "IAM", "global", f"get_login_profile({uname})",
                lambda n=uname: iam.get_login_profile(UserName=n),
                ignore_codes={"NoSuchEntity"},
            )
            has_console = bool(ok_lp)
            ok_mfa, mfa_resp, _, _ = safe_call(
                ctx, "IAM", "global", f"list_mfa_devices({uname})",
                lambda n=uname: iam.list_mfa_devices(UserName=n),
            )
            mfa_devices = mfa_resp.get("MFADevices", []) if ok_mfa and mfa_resp else []

            last_dt = u.get("PasswordLastUsed")
            ok_ak, ak_resp, _, _ = safe_call(
                ctx, "IAM", "global", f"list_access_keys({uname})",
                lambda n=uname: iam.list_access_keys(UserName=n),
            )
            keys: list[dict[str, Any]] = []
            if ok_ak and ak_resp:
                for k in ak_resp.get("AccessKeyMetadata", []):
                    created = k.get("CreateDate")
                    age_days = (now - created).days if created else 0
                    ok_lu, lu_resp, _, _ = safe_call(
                        ctx, "IAM", "global", f"get_access_key_last_used({uname})",
                        lambda kid=k["AccessKeyId"]: iam.get_access_key_last_used(AccessKeyId=kid),
                    )
                    lu_date = (
                        lu_resp.get("AccessKeyLastUsed", {}).get("LastUsedDate")
                        if ok_lu and lu_resp else None
                    )
                    if lu_date and (last_dt is None or lu_date > last_dt):
                        last_dt = lu_date
                    keys.append(
                        {
                            "AccessKeyId": k["AccessKeyId"],
                            "Status": k["Status"],
                            "AgeDays": max(0, age_days),
                            "LastUsedDaysAgo": (now - lu_date).days if lu_date else None,
                        }
                    )

            last_activity_days = (now - last_dt).days if last_dt else None

            ok_ap, ap_resp, _, _ = safe_call(
                ctx, "IAM", "global", f"list_attached_user_policies({uname})",
                lambda n=uname: iam.list_attached_user_policies(UserName=n),
            )
            attached_pols = []
            if ok_ap and ap_resp:
                for p in ap_resp.get("AttachedPolicies", []):
                    attached_pols.append(
                        {
                            "PolicyName": p["PolicyName"],
                            "PolicyArn": p["PolicyArn"],
                            "Document": get_managed_policy_doc(p["PolicyArn"]),
                        }
                    )

            ok_ip, ip_resp, _, _ = safe_call(
                ctx, "IAM", "global", f"list_user_policies({uname})",
                lambda n=uname: iam.list_user_policies(UserName=n),
            )
            inline_pols = []
            if ok_ip and ip_resp:
                for pn in ip_resp.get("PolicyNames", []):
                    ok_gp, gp_resp, _, _ = safe_call(
                        ctx, "IAM", "global", f"get_user_policy({uname}:{pn})",
                        lambda n=uname, p=pn: iam.get_user_policy(UserName=n, PolicyName=p),
                    )
                    if ok_gp and gp_resp:
                        inline_pols.append({"PolicyName": pn, "Document": gp_resp.get("PolicyDocument")})

            users.append(
                {
                    "UserName": uname,
                    "Arn": u.get("Arn"),
                    "HasConsolePassword": has_console,
                    "MfaDevices": mfa_devices,
                    "LastActivityDaysAgo": last_activity_days,
                    "AccessKeys": keys,
                    "AttachedPolicies": attached_pols,
                    "InlinePolicies": inline_pols,
                }
            )

    # Groups
    ok_g, raw_groups, _, _ = safe_call(
        ctx, "IAM", "global", "list_groups", lambda: paginate(iam, "list_groups", "Groups")
    )
    groups: list[dict[str, Any]] = []
    if ok_g:
        for g in raw_groups:
            gname = g["GroupName"]
            ok_ap, ap_resp, _, _ = safe_call(
                ctx, "IAM", "global", f"list_attached_group_policies({gname})",
                lambda n=gname: iam.list_attached_group_policies(GroupName=n),
            )
            attached_pols = [
                {"PolicyName": p["PolicyName"], "PolicyArn": p["PolicyArn"], "Document": get_managed_policy_doc(p["PolicyArn"])}
                for p in (ap_resp.get("AttachedPolicies", []) if ok_ap and ap_resp else [])
            ]
            ok_ip, ip_resp, _, _ = safe_call(
                ctx, "IAM", "global", f"list_group_policies({gname})",
                lambda n=gname: iam.list_group_policies(GroupName=n),
            )
            inline_pols = []
            if ok_ip and ip_resp:
                for pn in ip_resp.get("PolicyNames", []):
                    ok_gp, gp_resp, _, _ = safe_call(
                        ctx, "IAM", "global", f"get_group_policy({gname}:{pn})",
                        lambda n=gname, p=pn: iam.get_group_policy(GroupName=n, PolicyName=p),
                    )
                    if ok_gp and gp_resp:
                        inline_pols.append({"PolicyName": pn, "Document": gp_resp.get("PolicyDocument")})
            groups.append({"GroupName": gname, "Arn": g.get("Arn"), "AttachedPolicies": attached_pols, "InlinePolicies": inline_pols})

    # Roles
    ok_r, raw_roles, _, _ = safe_call(
        ctx, "IAM", "global", "list_roles", lambda: paginate(iam, "list_roles", "Roles")
    )
    roles: list[dict[str, Any]] = []
    if ok_r:
        for r in raw_roles:
            rname = r["RoleName"]
            ok_ap, ap_resp, _, _ = safe_call(
                ctx, "IAM", "global", f"list_attached_role_policies({rname})",
                lambda n=rname: iam.list_attached_role_policies(RoleName=n),
            )
            attached_pols = [
                {"PolicyName": p["PolicyName"], "PolicyArn": p["PolicyArn"], "Document": get_managed_policy_doc(p["PolicyArn"])}
                for p in (ap_resp.get("AttachedPolicies", []) if ok_ap and ap_resp else [])
            ]
            ok_ip, ip_resp, _, _ = safe_call(
                ctx, "IAM", "global", f"list_role_policies({rname})",
                lambda n=rname: iam.list_role_policies(RoleName=n),
            )
            inline_pols = []
            if ok_ip and ip_resp:
                for pn in ip_resp.get("PolicyNames", []):
                    ok_gp, gp_resp, _, _ = safe_call(
                        ctx, "IAM", "global", f"get_role_policy({rname}:{pn})",
                        lambda n=rname, p=pn: iam.get_role_policy(RoleName=n, PolicyName=p),
                    )
                    if ok_gp and gp_resp:
                        inline_pols.append({"PolicyName": pn, "Document": gp_resp.get("PolicyDocument")})
            roles.append(
                {
                    "RoleName": rname,
                    "Arn": r.get("Arn"),
                    "AssumeRolePolicyDocument": r.get("AssumeRolePolicyDocument"),
                    "AttachedPolicies": attached_pols,
                    "InlinePolicies": inline_pols,
                }
            )

    evaluate_iam_snapshot(
        ctx,
        {
            "account_summary": account_summary,
            "password_policy": password_policy,
            "users": users,
            "groups": groups,
            "roles": roles,
        },
    )
