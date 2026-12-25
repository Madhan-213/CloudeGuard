# CloudGuard — Cloud Security Project Report

## 1. Executive Summary

**CloudGuard** is an automated, read-only AWS Security Configuration & IAM Auditing platform designed to strengthen cloud security posture across Amazon Web Services environments. By combining continuous configuration inspection, context-aware risk scoring, and executive-ready reporting, CloudGuard reduces the time required to detect and remediate critical cloud misconfigurations before they can be exploited.

## 2. How CloudGuard Improves Real-World Cloud Security

### 2.1 Eliminating Blind Spots Across Core AWS Services
Modern AWS environments frequently suffer from configuration drift across three high-risk domains:
1. **Storage Exposure (Amazon S3):** CloudGuard combines **account-level and bucket-level Block Public Access** settings with policy document analysis and ACL inspection to determine *effective* public exposure while also auditing encryption, versioning, access logging, HTTPS enforcement, and cross-account trust.
2. **Perimeter & Compute Exposure (Amazon EC2):** CloudGuard checks both **IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`)** rules for all-traffic ingress, SSH (22), RDP (3389), database ports, and broad ranges while factoring in **VPC route tables and attached instance IPs** to distinguish *confirmed* public exposure from *potential* risk. It also detects unencrypted/public EBS snapshots, unencrypted volumes, and IMDSv1 exposure that enables SSRF credential theft.
3. **Identity & Privilege Risk (AWS IAM):** CloudGuard inspects root MFA/keys, user MFA, unused users, stale (>90-day) & inactive access keys, password policies, role trust policies (confused deputy / wildcard principals), `AdministratorAccess`, wildcard actions/resources (accounting for `Condition` keys and explicit `Deny` statements), and common privilege escalation vectors (`iam:PassRole` + compute, policy-mutation permissions).

### 2.2 Honest Coverage & Zero False-Green Reporting
Many lightweight scripts silently ignore `AccessDenied` or API throttling exceptions, creating dangerous **false-green** dashboards. CloudGuard explicitly records failed or unauthorized API calls as **`UNKNOWN`** or **`ERROR`** findings, attaches structured coverage warnings, and penalizes the posture score so auditors never mistake blind spots for security.

### 2.3 Transparent, Prioritized Risk Assessment
Instead of flat pass/fail lists, CloudGuard computes a transparent **0–100 risk score** using severity, exposure type, business impact category, and exploitability factors. Engineering teams can triage `Critical` internet-confirmed exposures first rather than drowning in low-impact noise.

### 2.4 Security-by-Design Architecture
- **Read-Only Least Privilege:** Uses only metadata-read AWS APIs defined in `policies/cloudguard-readonly.json`. CloudGuard never modifies or deletes cloud resources.
- **No Stored Secrets:** Supports credential provider chains, AWS CLI profiles, IAM roles, and transient STS credentials validated via `sts:GetCallerIdentity`. A regex-based logging redaction filter strips keys and tokens before emission.
- **API Hardening:** Enforces fail-closed API key authentication (`X-API-Key` / `Bearer`), restricted CORS, SlowAPI rate limiting, strict security headers, path-traversal protection, and concurrency guards against duplicate scans.
- **XSS-Safe Printable Reports:** Uses Jinja2 auto-escaping and strict CSP headers on HTML reports so untrusted resource names or IAM policy strings cannot execute JavaScript.

### 2.5 Alignment With Industry Frameworks
CloudGuard maps findings to verified control objectives in:
- **CIS AWS Foundations Benchmark v3.0**
- **AWS Well-Architected Framework Security Pillar** (`SEC02`–`SEC09`)
- **NIST Cybersecurity Framework (CSF) v2.0**
- **ISO/IEC 27001:2022 Annex A**

This accelerates audit preparation while clearly disclaiming that automated checks provide informational alignment rather than formal certification.

## 3. Limitations & Responsible Use

1. **Effective IAM Permissions:** Static policy analysis cannot resolve AWS Organizations SCPs, permissions boundaries, or dynamic STS session policies.
2. **Network Reachability:** Security group evaluation does not simulate Network ACLs, VPC peering/Transit Gateway routing, WAFs, or OS-level firewalls.
3. **Authorized Accounts Only:** CloudGuard must only be executed against AWS accounts owned or explicitly authorized for auditing.
4. **No Automated Remediation:** Remediations are intentionally recommended as manual/IaC guidance to prevent accidental production outages.

## 4. Conclusion

CloudGuard demonstrates how a disciplined, production-oriented cloud security engineering approach—combining least-privilege read-only integration, context-aware scanners, transparent scoring, hardened APIs, and accessible reporting—directly lowers the risk of cloud data breaches and accelerates remediation workflows.
