"""Verified compliance framework alignment mappings for CloudGuard checks.

NOTE: These mappings provide informational alignment references only and do NOT
constitute formal compliance certification or attestation.
Sources:
- CIS AWS Foundations Benchmark v3.0
- AWS Well-Architected Framework Security Pillar (SEC01-SEC11)
- NIST Cybersecurity Framework (CSF) v2.0
- ISO/IEC 27001:2022 Annex A
"""

from __future__ import annotations

from typing import Any


COMPLIANCE_DISCLAIMER = (
    "Compliance mappings are informational alignment references to publicly documented "
    "framework controls (CIS AWS Foundations Benchmark v3.0, AWS Well-Architected "
    "Security Pillar, NIST CSF v2.0, ISO/IEC 27001:2022 Annex A). They do not "
    "constitute formal certification, attestation, or complete control coverage."
)


COMPLIANCE_MAPPINGS: dict[str, list[dict[str, str]]] = {
    # S3 Checks
    "S3-01": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "2.1.4", "title": "Ensure S3 buckets are configured with Block public access"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC08", "title": "Protect data at rest"},
        {"framework": "NIST CSF v2.0", "control": "PR.DS-01", "title": "Data-at-rest protection"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.3", "title": "Information access restriction"},
    ],
    "S3-02": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "2.1.4", "title": "Ensure S3 buckets are configured with Block public access"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC08", "title": "Protect data at rest"},
        {"framework": "NIST CSF v2.0", "control": "PR.AA-05", "title": "Access permissions and entitlements"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.3", "title": "Information access restriction"},
    ],
    "S3-03": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "2.1.4", "title": "Ensure S3 buckets are configured with Block public access"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC03", "title": "Manage permissions for people and machines"},
        {"framework": "NIST CSF v2.0", "control": "PR.AA-05", "title": "Access permissions and entitlements"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "5.15", "title": "Access control"},
    ],
    "S3-04": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "2.1.4", "title": "Ensure S3 buckets are configured with Block public access"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC03", "title": "Manage permissions for people and machines"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.3", "title": "Information access restriction"},
    ],
    "S3-05": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC08", "title": "Protect data at rest"},
        {"framework": "NIST CSF v2.0", "control": "PR.DS-01", "title": "Data-at-rest protection"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.24", "title": "Use of cryptography"},
    ],
    "S3-06": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC08", "title": "Protect data at rest"},
        {"framework": "NIST CSF v2.0", "control": "PR.DS-11", "title": "Backups of data"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.13", "title": "Information backup"},
    ],
    "S3-07": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC04", "title": "Detect and investigate security events"},
        {"framework": "NIST CSF v2.0", "control": "DE.CM-03", "title": "Monitoring personnel activity and technology usage"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.15", "title": "Logging"},
    ],
    "S3-08": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "2.1.1", "title": "Ensure S3 bucket policy denies HTTP requests"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC09", "title": "Protect data in transit"},
        {"framework": "NIST CSF v2.0", "control": "PR.DS-02", "title": "Data-in-transit protection"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.24", "title": "Use of cryptography"},
    ],
    "S3-09": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC03", "title": "Manage permissions for people and machines"},
        {"framework": "NIST CSF v2.0", "control": "PR.AA-05", "title": "Access permissions and entitlements"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "5.15", "title": "Access control"},
    ],
    # EC2 Checks
    "EC2-01": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "5.2", "title": "Restrict unrestricted ingress from 0.0.0.0/0"},
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "5.3", "title": "Restrict unrestricted ingress from ::/0"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC05", "title": "Protect network resources"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.20", "title": "Network security"},
    ],
    "EC2-02": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "5.2", "title": "Ensure no security groups allow 0.0.0.0/0 to remote admin ports"},
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "5.3", "title": "Ensure no security groups allow ::/0 to remote admin ports"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC05", "title": "Protect network resources"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.20", "title": "Network security"},
    ],
    "EC2-03": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "5.2", "title": "Ensure no security groups allow 0.0.0.0/0 to remote admin ports"},
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "5.3", "title": "Ensure no security groups allow ::/0 to remote admin ports"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC05", "title": "Protect network resources"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.20", "title": "Network security"},
    ],
    "EC2-04": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC05", "title": "Protect network resources"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.22", "title": "Segregation of networks"},
    ],
    "EC2-05": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC05", "title": "Protect network resources"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.20", "title": "Network security"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.22", "title": "Segregation of networks"},
    ],
    "EC2-06": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "2.2.1", "title": "Ensure EBS volume encryption is enabled"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC08", "title": "Protect data at rest"},
        {"framework": "NIST CSF v2.0", "control": "PR.DS-01", "title": "Data-at-rest protection"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.24", "title": "Use of cryptography"},
    ],
    "EC2-07": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC08", "title": "Protect data at rest"},
        {"framework": "NIST CSF v2.0", "control": "PR.DS-01", "title": "Data-at-rest protection"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.24", "title": "Use of cryptography"},
    ],
    "EC2-08": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC08", "title": "Protect data at rest"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.3", "title": "Information access restriction"},
    ],
    "EC2-09": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC05", "title": "Protect network resources"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.22", "title": "Segregation of networks"},
    ],
    "EC2-10": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "5.6", "title": "Ensure EC2 Metadata Service only allows IMDSv2"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC06", "title": "Protect compute resources"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.9", "title": "Configuration management"},
    ],
    # IAM Checks
    "IAM-01": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "1.5", "title": "Ensure MFA is enabled for the root user account"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC02", "title": "Manage authentication for people and machines"},
        {"framework": "NIST CSF v2.0", "control": "PR.AA-03", "title": "Authentication management"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.5", "title": "Secure authentication"},
    ],
    "IAM-02": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "1.4", "title": "Ensure no root user account access key exists"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC02", "title": "Manage authentication for people and machines"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.2", "title": "Privileged access rights"},
    ],
    "IAM-03": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "1.10", "title": "Ensure MFA is enabled for all IAM users with console password"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC02", "title": "Manage authentication for people and machines"},
        {"framework": "NIST CSF v2.0", "control": "PR.AA-03", "title": "Authentication management"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.5", "title": "Secure authentication"},
    ],
    "IAM-04": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "1.12", "title": "Ensure credentials unused for 45+ days are disabled"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC02", "title": "Manage authentication for people and machines"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "5.18", "title": "Access rights"},
    ],
    "IAM-05": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "1.14", "title": "Ensure access keys are rotated every 90 days or less"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC02", "title": "Manage authentication for people and machines"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "5.17", "title": "Authentication information"},
    ],
    "IAM-06": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC02", "title": "Manage authentication for people and machines"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "5.16", "title": "Identity management"},
    ],
    "IAM-07": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "1.16", "title": "Ensure IAM policies that allow full *:* admin privileges are not attached"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC03", "title": "Manage permissions for people and machines"},
        {"framework": "NIST CSF v2.0", "control": "PR.AA-05", "title": "Access permissions and entitlements"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.2", "title": "Privileged access rights"},
    ],
    "IAM-08": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "1.16", "title": "Ensure IAM policies that allow full *:* admin privileges are not attached"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC03", "title": "Manage permissions for people and machines"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.2", "title": "Privileged access rights"},
    ],
    "IAM-09": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "1.8", "title": "Ensure IAM password policy requires minimum length of 14+"},
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "1.9", "title": "Ensure IAM password policy prevents password reuse"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC02", "title": "Manage authentication for people and machines"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "5.17", "title": "Authentication information"},
    ],
    "IAM-10": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC03", "title": "Manage permissions for people and machines"},
        {"framework": "NIST CSF v2.0", "control": "PR.AA-05", "title": "Access permissions and entitlements"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "5.15", "title": "Access control"},
    ],
    "IAM-11": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC03", "title": "Manage permissions for people and machines"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.2", "title": "Privileged access rights"},
    ],
    # Optional / Additional Service Checks
    "CT-01": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "3.1", "title": "Ensure CloudTrail is enabled in all regions"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC04", "title": "Detect and investigate security events"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.15", "title": "Logging"},
    ],
    "CT-02": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "3.2", "title": "Ensure CloudTrail log file validation is enabled"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC04", "title": "Detect and investigate security events"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.15", "title": "Logging"},
    ],
    "GD-01": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC04", "title": "Detect and investigate security events"},
        {"framework": "NIST CSF v2.0", "control": "DE.CM-09", "title": "Computing hardware and software monitoring"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.16", "title": "Monitoring activities"},
    ],
    "CFG-01": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "3.5", "title": "Ensure AWS Config is enabled in all regions"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC04", "title": "Detect and investigate security events"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.9", "title": "Configuration management"},
    ],
    "SH-01": [
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC04", "title": "Detect and investigate security events"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.16", "title": "Monitoring activities"},
    ],
    "RDS-01": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "2.3.1", "title": "Ensure encryption is enabled for RDS instances"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC08", "title": "Protect data at rest"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.24", "title": "Use of cryptography"},
    ],
    "RDS-02": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "2.3.2", "title": "Ensure RDS instances are not publicly accessible"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC05", "title": "Protect network resources"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.20", "title": "Network security"},
    ],
    "KMS-01": [
        {"framework": "CIS AWS Foundations Benchmark v3.0", "control": "3.6", "title": "Ensure rotation for customer-created symmetric CMKs is enabled"},
        {"framework": "AWS Well-Architected Security Pillar", "control": "SEC08", "title": "Protect data at rest"},
        {"framework": "ISO/IEC 27001:2022 Annex A", "control": "8.24", "title": "Use of cryptography"},
    ],
}


def get_compliance_refs(check_id: str) -> list[dict[str, str]]:
    """Return verified compliance alignment mappings for a check ID."""
    return [dict(item) for item in COMPLIANCE_MAPPINGS.get(check_id, [])]


def build_compliance_summary(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate pass/fail/unknown counts by compliance framework & control."""
    buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
    for finding in findings:
        outcome = finding.get("outcome", "UNKNOWN")
        for ref in finding.get("compliance_refs") or []:
            key = (ref["framework"], ref["control"], ref["title"])
            if key not in buckets:
                buckets[key] = {
                    "framework": ref["framework"],
                    "control": ref["control"],
                    "title": ref["title"],
                    "pass_count": 0,
                    "fail_count": 0,
                    "unknown_count": 0,
                    "error_count": 0,
                }
            if outcome == "PASS":
                buckets[key]["pass_count"] += 1
            elif outcome == "FAIL":
                buckets[key]["fail_count"] += 1
            elif outcome == "ERROR":
                buckets[key]["error_count"] += 1
            else:
                buckets[key]["unknown_count"] += 1
    return sorted(buckets.values(), key=lambda item: (item["framework"], item["control"]))
