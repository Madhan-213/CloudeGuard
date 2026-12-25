# CloudGuard — Complete Project Documentation

> **Project Title:** CloudGuard — AWS Security Configuration & IAM Auditor  
> **Domain:** Cloud Security Posture Management (CSPM) & Identity Auditing  
> **Mode:** Least-Privilege, Read-Only AWS Auditor + Offline Simulated Demo Mode  
> **Version:** 1.0.0

---

## Table of Contents

1. [Project Overview & Introduction](#1-project-overview--introduction)
2. [Problem Statement & Objectives](#2-problem-statement--objectives)
3. [How CloudGuard Helps Real-World Cloud Security](#3-how-cloudguard-helps-real-world-cloud-security)
4. [System Architecture](#4-system-architecture)
5. [End-to-End Working Procedure](#5-end-to-end-working-procedure)
6. [Dashboard Visual Overview](#6-dashboard-visual-overview)
7. [Security Auditing Modules](#7-security-auditing-modules)
8. [Risk Assessment Engine & Scoring Formula](#8-risk-assessment-engine--scoring-formula)
9. [Compliance Framework Alignment](#9-compliance-framework-alignment)
10. [API Reference & Application Security Controls](#10-api-reference--application-security-controls)
11. [Installation, Running & Testing](#11-installation-running--testing)
12. [Sample Audit Results (Simulated Demo)](#12-sample-audit-results-simulated-demo)
13. [Limitations & Future Enhancements](#13-limitations--future-enhancements)
14. [Conclusion](#14-conclusion)

---

## 1. Project Overview & Introduction

**CloudGuard** is a modular, production-oriented cloud security auditing application designed to automatically inspect **Amazon Web Services (AWS)** accounts for security misconfigurations, excessive IAM permissions, publicly exposed storage and network resources, and missing governance controls.

Unlike prototype scripts that only inspect one service or silently ignore API errors, CloudGuard provides:

- A **FastAPI REST backend** secured with API key authentication, rate limiting, restricted CORS, and secret-redacting logging.
- **Boto3/Botocore read-only scanners** with pagination, multi-region coverage, adaptive retry/backoff, and honest `AccessDenied`/error reporting.
- A **transparent 0–100 Risk Assessment Engine** that weighs severity, exposure, business impact, and exploitability.
- A **SQLite + SQLAlchemy** persistence layer storing audit history, resource inventories, and finding triage states.
- A **10-page dark-theme React + Tailwind CSS + Recharts cybersecurity dashboard**.
- **Automated JSON and XSS-safe printable HTML reports** ready for browser PDF conversion.
- An **offline Simulated Demo Mode** (`demo/demo_inventory.json`, account `123456789012`) clearly labelled as simulated so the full workflow can be tested safely without an AWS account.

---

## 2. Problem Statement & Objectives

### Problem Statement
Organizations adopting AWS frequently suffer from **configuration drift** caused by fast deployments, manual console edits, and complex IAM policies. Common high-risk mistakes include:
- Publicly readable/writable **S3 buckets** exposing sensitive customer data.
- **EC2 security groups** leaving SSH (22), RDP (3389), or database ports open to `0.0.0.0/0` or `::/0`.
- **IAM accounts** missing MFA, holding stale static access keys (>90 days), or carrying wildcard (`*:*`) administrator permissions.
- Disabled **CloudTrail**, **GuardDuty**, **AWS Config**, or **Security Hub** leaving attackers undetected.
- Manual audits that are slow, inconsistent, and prone to false-green reports when API permissions fail.

### Core Objectives
1. Automate read-only auditing across S3, EC2, IAM, CloudTrail, GuardDuty, AWS Config, Security Hub, RDS, and KMS.
2. Evaluate *effective* security posture using policy and network context (e.g., account + bucket S3 Block Public Access, VPC route tables, IAM `Condition` keys and explicit `Deny` statements).
3. Never treat missing permissions (`AccessDenied`) or API failures as passing checks.
4. Provide actionable, prioritized remediation guidance mapped to verified compliance references.
5. Maintain strict security-by-design: zero hardcoded credentials, zero destructive AWS calls, and XSS-safe masked reporting.

---

## 3. How CloudGuard Helps Real-World Cloud Security

![How CloudGuard Strengthens AWS Cloud Security](images/cloudguard_security_pillars.jpg)

CloudGuard improves real-world cloud security posture across four major pillars:

### 3.1 Preventing Cloud Data Breaches (S3 Storage Protection)
Instead of checking bucket policies in isolation, CloudGuard combines **account-level and bucket-level S3 Block Public Access** settings before classifying effective public exposure. It also enforces defense-in-depth by inspecting bucket ACLs, default encryption, versioning (ransomware/overwrite recovery), access logging (forensics), HTTPS-only policies (`aws:SecureTransport=false`), and unconditional cross-account access.

### 3.2 Reducing Attack Surface (EC2 Network & Compute Protection)
CloudGuard detects both **IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`)** internet exposure across all-traffic security groups, SSH, RDP, database ports (MSSQL, Oracle, MySQL, PostgreSQL, Redis, Elasticsearch, MongoDB, DB2), and broad port ranges. By inspecting **VPC route tables and instance attachments**, it differentiates *confirmed* internet-facing exposures from *potential* risks. It also flags **IMDSv1** (mitigating SSRF credential theft), unencrypted EBS volumes/snapshots, and publicly shared EBS snapshots.

### 3.3 Enforcing Least Privilege (IAM Identity & Privilege Protection)
CloudGuard audits root MFA and root access keys, console user MFA, inactive accounts, access key age (>90 days) and inactive keys, weak password policies, attached `AdministratorAccess`, wildcard actions/resources (properly adjusting risk when `Condition` keys or explicit `Deny` statements exist), overly permissive role trust policies (confused deputy risk), and privilege escalation vectors (such as `iam:PassRole` paired with compute launch actions).

### 3.4 Honest Coverage & Governance ("Zero False-Green")
Many security scripts silently catch exceptions and show clean dashboards even when they lacked permission to scan. CloudGuard uses five explicit check outcomes:

| Outcome | Meaning | Security Score Impact |
| --- | --- | --- |
| `PASS` | Verified compliant configuration | No penalty (`risk_score = 0.0`) |
| `FAIL` | Confirmed or potential misconfiguration | Weighted severity deduction |
| `UNKNOWN` | `AccessDenied` / missing read permission | Explicit coverage penalty |
| `ERROR` | API timeout, throttling exhaustion, or runtime error | Explicit coverage penalty |
| `NOT_APPLICABLE` | Check does not apply to resource | Excluded from score |

---

## 4. System Architecture

![CloudGuard System Architecture](images/cloudguard_system_architecture.jpg)

### Technology Stack

| Layer | Technologies |
| --- | --- |
| **Backend API** | Python 3.11+, FastAPI, Uvicorn, Pydantic v2, SlowAPI |
| **AWS Integration** | Boto3, Botocore (adaptive retry backoff, pagination) |
| **Database** | SQLite with SQLAlchemy 2.x ORM |
| **Frontend UI** | React 18, Vite, Tailwind CSS, Recharts, Lucide Icons |
| **Reporting** | Jinja2 (autoescaped printable HTML), structured JSON |
| **Testing** | Pytest, Moto, Botocore Stubber, HTTPX |
| **Deployment** | Docker, Docker Compose, Nginx |

### Modular Repository Structure

```text
CloudGuard/
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI app, middleware, security headers, lifespan
│   │   ├── config.py            # Typed environment settings
│   │   ├── api/                 # REST endpoints & rate limiter
│   │   ├── scanners/            # s3_scanner, ec2_scanner, iam_scanner, cloudtrail_scanner
│   │   ├── services/            # aws_client, scan_manager, risk_engine, report_generator
│   │   ├── models/              # SQLAlchemy Scan & Finding models
│   │   ├── schemas/             # Pydantic validation schemas
│   │   ├── templates/           # Jinja2 printable HTML report template
│   │   └── utils/               # API key auth, secret redaction, compliance mapping
│   ├── tests/                   # Unit, Moto, Stubber, API, XSS & pagination tests
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api.js               # Authenticated REST & download client
│   │   ├── components/          # Sidebar, Badges, ScoreRing, FindingDrawer
│   │   └── pages/               # 10 cybersecurity dashboard pages
│   ├── Dockerfile
│   ├── nginx.conf
│   └── package.json
├── policies/
│   └── cloudguard-readonly.json # Least-privilege IAM policy
├── demo/
│   └── demo_inventory.json      # Clearly labelled simulated AWS inventory
├── reports/                     # Saved JSON and HTML audit reports
├── docs/
│   ├── images/                  # Documentation visuals & diagrams
│   ├── CloudGuard_Security_Report.md
│   └── CloudGuard_Complete_Project_Documentation.md
├── docker-compose.yml
├── .env.example
└── README.md
```

---

## 5. End-to-End Working Procedure

![CloudGuard End-to-End Working Procedure](images/cloudguard_working_procedure.jpg)

Follow this step-by-step operational workflow to run a complete CloudGuard security audit:

### Step 1 — Attach Least-Privilege Read-Only IAM Policy
- Create a dedicated IAM role or read-only audit user in your authorized AWS account.
- Attach `policies/cloudguard-readonly.json`. This policy contains strictly read-only metadata inspection actions (`s3:Get*`, `ec2:Describe*`, `iam:Get*`/`List*`, `cloudtrail:Describe*`, `guardduty:List*`/`Get*`, `config:Describe*`, `securityhub:DescribeHub`, `rds:Describe*`, `kms:List*`/`Describe*`/`GetKeyRotationStatus`, and `sts:GetCallerIdentity`).
- CloudGuard **never** requests write/delete permissions or object-data read (`s3:GetObject`) permissions.

### Step 2 — Configure & Validate AWS Authentication (STS)
- Configure credentials via AWS CLI profile (`aws configure` or `aws configure sso`), IAM role, environment variables, STS `AssumeRole` (with optional `ExternalId`), or transient STS session credentials.
- Open the **AWS Connection** page in the dashboard and click **Validate Connection**.
- CloudGuard calls **`sts:GetCallerIdentity`** to verify the account ID, partition, and caller ARN. Secrets are kept only in memory and never stored in SQLite or written to logs.
- *(For offline demos, skip directly to Step 3 and choose Demo Mode.)*

### Step 3 — Launch an Asynchronous Security Scan
- Open the **Security Scanner** page.
- Select **Simulated Demo Environment** (offline fictional account `123456789012`) or **Live AWS Account**.
- Choose target AWS regions (e.g., `us-east-1`, `us-west-2`, `ap-south-1`) and select the desired security modules (`S3`, `EC2`, `IAM`, `CloudTrail`, `GuardDuty`, `Config`, `SecurityHub`, `RDS`, `KMS`).
- Click **Start Scan**. The backend `ScanManager` assigns a unique `scan_id`, prevents duplicate concurrent runs for the same mode/region scope, and executes the audit asynchronously while streaming live progress (`0%` → `100%`).

### Step 4 — Automated Evaluation & Risk Scoring
- In Live Mode, paginated Boto3 clients collect metadata across all selected regions using adaptive retry backoff.
- In Demo Mode, `demo/demo_inventory.json` is passed directly into the **exact same scanner evaluation logic**.
- Every check outputs `PASS`, `FAIL`, `UNKNOWN`, `ERROR`, or `NOT_APPLICABLE`.
- The **Risk Assessment Engine** computes a transparent `0–100` risk score per finding and an overall posture score (penalizing both failures and `UNKNOWN`/`ERROR` coverage blind spots).
- All scans, resource inventories, and findings are saved to SQLite.

### Step 5 — Investigate & Triage in the Security Dashboard
- Review high-level posture on the **Overview Dashboard** (security score ring, severity chart, service breakdown, posture trend, recent audits).
- Drill down into **S3 Security**, **EC2 Security**, **IAM Security**, or **Security Findings** with search, region, severity, outcome, and status filters.
- Click any finding row to open the **Finding Detail Drawer** showing technical evidence (with secrets masked), business impact, risk formula, remediation steps, and compliance mappings.
- Update triage status (`Open`, `Acknowledged`, `Resolved`, `Suppressed`).

### Step 6 — Export Reports, Remediate & Re-Audit
- Export a **JSON Report** for automation/SIEM pipelines or a **Printable HTML Report** (open in any browser and use *Print → Save as PDF*).
- Apply fixes manually or through Infrastructure-as-Code (Terraform / CloudFormation).
- **Re-audit** by returning to Step 3 to verify score improvements and confirm findings moved from `FAIL` to `PASS` on the trend chart.

---

## 6. Dashboard Visual Overview

![CloudGuard Dashboard Concept Illustration](images/cloudguard_dashboard_preview.jpg)

> *Note: The image above is a **conceptual UI illustration** of the CloudGuard dark cybersecurity dashboard layout and widgets (illustrative sample figures shown in the graphic).*

### All 10 Dashboard Pages

| # | Page | Purpose |
| --- | --- | --- |
| 1 | **Overview Dashboard** | Security score ring, KPI cards, findings by severity & service charts, posture trends, recent audits, top risks |
| 2 | **AWS Connection** | Profile, default chain, IAM role, STS `AssumeRole`, transient STS validation via `sts:GetCallerIdentity` |
| 3 | **Security Scanner** | Demo vs Live scan launcher, multi-region & module selection, live async progress bar |
| 4 | **S3 Security** | Dedicated S3 posture KPIs and bucket-level findings table |
| 5 | **EC2 Security** | Dedicated EC2 posture KPIs, IPv4/IPv6 SGs, EBS & IMDSv2 findings |
| 6 | **IAM Security** | Dedicated IAM MFA, key hygiene, wildcard, trust policy & escalation findings |
| 7 | **Security Findings** | Global searchable, filterable, paginated table with triage drawer |
| 8 | **Audit History** | Full historical scan list with quick-load and export buttons |
| 9 | **Reports** | Downloadable printable HTML & JSON report cards + compliance alignment table |
| 10 | **Settings** | Session API key auth manager and non-secret backend runtime configuration |

---

## 7. Security Auditing Modules

### S3 Security Auditor (`S3-01` to `S3-09`)
- `S3-01` Account-level + bucket-level Block Public Access (combined evaluation)
- `S3-02` Effective publicly accessible bucket policy status
- `S3-03` Wildcard `Principal: "*"` policy statements (condition & BPA aware)
- `S3-04` Public bucket ACLs (`AllUsers` / `AuthenticatedUsers`)
- `S3-05` Missing default encryption configuration
- `S3-06` Disabled or suspended bucket versioning
- `S3-07` Disabled server access logging
- `S3-08` Bucket policy not enforcing HTTPS (`aws:SecureTransport = false` Deny)
- `S3-09` Unconditional cross-account bucket policy access

### EC2 Security Auditor (`EC2-01` to `EC2-10`)
- `EC2-01` Security group allowing all traffic (`-1` or `0–65535`) from internet
- `EC2-02` SSH port `22` exposed to `0.0.0.0/0` or `::/0`
- `EC2-03` RDP port `3389` exposed to `0.0.0.0/0` or `::/0`
- `EC2-04` Broad inbound port ranges open to the internet
- `EC2-05` Publicly exposed database ports (`1433`, `1521`, `3306`, `5432`, `6379`, `9200`, `9300`, `27017`, `50000`)
- `EC2-06` Unencrypted EBS volumes
- `EC2-07` Unencrypted EBS snapshots
- `EC2-08` Publicly shared EBS snapshots (`createVolumePermission: all`)
- `EC2-09` EC2 instances with public IP addresses
- `EC2-10` EC2 instances allowing IMDSv1 (`HttpTokens != required`)

### IAM Security Auditor (`IAM-01` to `IAM-11`)
- `IAM-01` Root account without MFA
- `IAM-02` Root account access keys present
- `IAM-03` Console IAM users without MFA
- `IAM-04` Unused IAM users (>90 days inactive)
- `IAM-05` Active access keys older than 90 days
- `IAM-06` Inactive access keys
- `IAM-07` Excessive wildcard actions/resources (condition & explicit Deny aware)
- `IAM-08` `AdministratorAccess` managed policy attached
- `IAM-09` Weak IAM account password policy
- `IAM-10` Risky IAM role trust policies (wildcard or unguarded external account)
- `IAM-11` Potential privilege escalation permissions (`iam:PassRole` + compute, policy mutation)

### Optional Governance & Security Modules
- `CT-01` / `CT-02` AWS CloudTrail multi-region logging & log file validation
- `GD-01` Amazon GuardDuty detector status per region
- `CFG-01` AWS Config recorder status per region
- `SH-01` AWS Security Hub enabled status per region
- `RDS-01` / `RDS-02` Amazon RDS storage encryption & public accessibility
- `KMS-01` Customer-managed symmetric KMS key automatic rotation

---

## 8. Risk Assessment Engine & Scoring Formula

### Per-Finding Risk Score (`0–100`)
For every `FAIL` finding, CloudGuard computes a transparent score:

$$\text{Risk Score} = \text{clamp}(\text{Base Severity} + \text{Exposure} + \text{Impact} + \text{Exploitability},\; 1,\; 100)$$

- **Base Severity:** Critical (`85`), High (`65`), Medium (`42`), Low (`22`), Informational (`6`)
- **Exposure:** Internet Confirmed (`+10`), Internet Potential (`+5`), Cross-Account (`+4`), Account-Wide (`+3`), Internal (`0`), None (`-5`)
- **Impact:** Account Takeover (`+5`), Data Exposure (`+4`), Privilege Escalation (`+4`), Lateral Movement (`+2`), Visibility Loss (`+1`), Hardening (`-2`)
- **Exploitability:** Trivial (`+4`), Low Complexity (`+2`), Moderate (`0`), Conditional (`-8`), Mitigated (`-14`)

`PASS` / `NOT_APPLICABLE` checks score `0.0`. `UNKNOWN` / `ERROR` checks receive a baseline review marker (`15.0`) so blind spots stay visible.

### Overall Cloud Security Score (`0–100`)
- Starts at `100.0`.
- Applies **capped severity-weighted deductions** per failing finding (caps prevent large accounts from collapsing immediately to zero on minor issues): Critical (`14.0`, cap `45`), High (`7.5`, cap `30`), Medium (`3.5`, cap `16`), Low (`1.2`, cap `8`).
- Applies a **coverage penalty** proportional to `UNKNOWN` / `ERROR` checks (up to `20` points).
- Letter Grades: **A** (`90–100`), **B** (`80–89`), **C** (`65–79`), **D** (`45–64`), **F** (`< 45`).

---

## 9. Compliance Framework Alignment

CloudGuard maps checks to verified, publicly documented control objectives:

- **CIS AWS Foundations Benchmark v3.0:** e.g., `1.4`, `1.5`, `1.8`, `1.9`, `1.10`, `1.12`, `1.14`, `1.16`, `2.1.1`, `2.1.4`, `2.2.1`, `2.3.1`, `2.3.2`, `3.1`, `3.2`, `3.5`, `3.6`, `5.2`, `5.3`, `5.6`
- **AWS Well-Architected Framework Security Pillar:** `SEC02`, `SEC03`, `SEC04`, `SEC05`, `SEC06`, `SEC08`, `SEC09`
- **NIST Cybersecurity Framework (CSF) v2.0:** `PR.AA-03`, `PR.AA-05`, `PR.DS-01`, `PR.DS-02`, `PR.DS-11`, `DE.CM-03`, `DE.CM-09`
- **ISO/IEC 27001:2022 Annex A:** `5.15`, `5.16`, `5.17`, `5.18`, `8.2`, `8.3`, `8.5`, `8.9`, `8.13`, `8.15`, `8.16`, `8.20`, `8.22`, `8.24`

> **Disclaimer:** Compliance mappings are informational alignment references only and do **not** constitute formal compliance certification or attestation.

---

## 10. API Reference & Application Security Controls

### REST Endpoints (Swagger UI at `/docs`)
- `GET /api/health` *(public)*
- `GET /api/aws/identity`
- `POST /api/aws/validate`
- `POST /api/scans` *(async, rate-limited, conflict-guarded)*
- `GET /api/scans` *(paginated)*
- `GET /api/scans/{scan_id}`
- `GET /api/scans/{scan_id}/status`
- `GET /api/findings` *(filterable, searchable, paginated)*
- `GET /api/findings/{finding_id}`
- `PATCH /api/findings/{finding_id}` *(triage status update)*
- `GET /api/dashboard/summary`
- `GET /api/reports/{scan_id}/json`
- `GET /api/reports/{scan_id}/html`
- `GET /api/settings` *(non-secret metadata only)*

### Hardening Controls
- Fail-closed API authentication (`X-API-Key` or `Authorization: Bearer`) with constant-time `hmac.compare_digest`
- Restricted CORS allowlist
- SlowAPI rate limiting (default + stricter scan creation limits)
- Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`, and strict CSP on HTML reports)
- Regex-based secret redaction filter in logging and recursive evidence masking in API/reports
- Jinja2 `autoescape=True` preventing stored XSS from malicious AWS resource names or policy documents
- Path-traversal validation on report downloads and IDs

---

## 11. Installation, Running & Testing

### Local Development
```powershell
# 1. Start Backend
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload

# 2. Start Frontend (new terminal)
cd frontend
npm run dev
```
Open `http://127.0.0.1:5173` and authenticate with your `CLOUDGUARD_API_KEY` from `.env` (`.env.example` default: `cloudguard-dev-key-change-me`).

### Docker Compose
```bash
cp .env.example .env
# Change CLOUDGUARD_API_KEY to a strong secret
docker compose up --build -d
```
- Dashboard: `http://127.0.0.1:3000`
- Swagger UI: `http://127.0.0.1:8000/docs`

### Automated Verification Summary
```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -v
```
- **Backend Tests (`Pytest` + `Moto` + `Botocore Stubber`):** **12 passed** covering S3 Block Public Access overrides, EC2 IPv4/IPv6 + VPC route context + IMDSv1, IAM MFA/wildcards/conditions/privilege escalation, risk engine penalties, Moto live mocked scans & empty accounts, Botocore Stubber `sts:GetCallerIdentity` & `AccessDenied`, API authentication (401 fail-closed), async scan flow, XSS escaping & secret masking, throttling handling, multi-region pagination, and secret redaction.
- **Frontend Production Build (`vite build`):** Succeeded cleanly in 4.45s.

---

## 12. Sample Audit Results (Simulated Demo)

The generated reference simulated audit (`demo-3d984ed0bf`, Account `123456789012`, regions `us-east-1`, `us-west-2`, `ap-south-1`) evaluated an intentionally misconfigured AWS inventory and produced:

| Metric | Value |
| --- | --- |
| **Mode** | `SIMULATED DEMO` (fictional inventory) |
| **Resources Scanned** | 38 |
| **Total Checks Evaluated** | 70 |
| **Failing Findings** | 47 |
| **Critical** | 12 |
| **High** | 12 |
| **Medium** | 18 |
| **Low** | 5 |
| **Overall Security Score** | **3.0 / 100 (Grade F)** |
| **Exported Reports** | `reports/cloudguard-demo-3d984ed0bf.json` & `.html` |

---

## 13. Limitations & Future Enhancements

### Known Limitations
- **IAM Effective Access:** Static policy analysis cannot fully evaluate AWS Organizations SCPs, IAM permissions boundaries, or STS session policies.
- **Network Reachability:** Security group evaluation does not simulate Network ACLs, Transit Gateways, AWS Network Firewall, or host OS firewalls.
- **S3 Scope:** Object-level ACLs, S3 Access Points, and object content classification are outside current scope.
- **Single-Node Storage:** SQLite and in-memory scan locking are designed for single-node deployments; enterprise multi-tenant scale should use PostgreSQL + Redis/Celery.

### Future Enhancements
- AWS Organizations multi-account auditing via delegated administrator.
- Additional scanners for Lambda, EKS, VPC Flow Logs, S3 Access Points, and Secrets Manager.
- IAM Access Analyzer integration for true effective-access calculation.
- Scheduled automated scans with Slack, Teams, and email notifications.
- OIDC/SSO login and role-based access control (RBAC).

---

## 14. Conclusion

CloudGuard provides a complete, modular, and security-hardened foundation for automated AWS security auditing. By combining least-privilege read-only inspection, context-aware rules, transparent risk scoring, honest coverage reporting, modern visualization, and printable XSS-safe reports, CloudGuard helps teams discover and remediate critical cloud misconfigurations before attackers can exploit them.
