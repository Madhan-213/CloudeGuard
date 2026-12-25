# CloudGuard — AWS Security Configuration & IAM Auditor

CloudGuard is a modular, production-oriented AWS Cloud Security Posture & IAM Auditing platform built with **FastAPI**, **Boto3/Botocore**, **SQLAlchemy/SQLite**, **Jinja2**, and a **React + Tailwind CSS + Recharts** cybersecurity dashboard.

It identifies AWS security misconfigurations, excessive IAM permissions, publicly exposed storage and network resources, and insecure cloud governance settings using **least-privilege, read-only AWS API operations**.

> **Offline Demo Mode Included:** CloudGuard includes a clearly labelled simulated AWS inventory (`demo/demo_inventory.json`, account `123456789012`) so you can run full audits, explore the dashboard, and export reports without an AWS account.

---

## Problem Statement

Misconfigured cloud storage, unrestricted security groups, long-lived static credentials, missing MFA, and overly broad IAM policies remain the leading causes of cloud data breaches. Manual console reviews are slow, inconsistent, and error-prone across multi-region AWS accounts.

## Objectives

- Automate read-only security auditing across **S3**, **EC2**, **IAM**, and optional governance/security services (**CloudTrail**, **GuardDuty**, **AWS Config**, **Security Hub**, **RDS**, **KMS**).
- Evaluate effective exposure using network and policy context rather than naive string matching.
- Never mask missing permissions or API failures as passing checks (`PASS`, `FAIL`, `UNKNOWN`, `ERROR`, `NOT_APPLICABLE`).
- Calculate a transparent **0–100 risk score** per finding and overall security posture score.
- Produce **XSS-safe, printable HTML** and **structured JSON** audit reports with verified compliance framework alignment.

---

## Architecture Diagram

```mermaid
flowchart LR
    UI["React + Tailwind + Recharts\n(10 Security Dashboard Pages)"] -->|REST + X-API-Key| API["FastAPI Backend\n(Auth, Rate Limit, CORS, Swagger)"]
    API --> SM["Async Scan Manager\n(Lock & Concurrency Guard)"]
    SM -->|Demo Mode| DEMO["Simulated Inventory\ndemo/demo_inventory.json"]
    SM -->|Live Mode| AWS["AWSClientManager\n(Boto3 Chain / Profile / STS / Role)"]
    AWS -->|Read-Only + Adaptive Retry| AWSSVC["AWS APIs\n(S3, EC2, IAM, CloudTrail,\nGuardDuty, Config, SH, RDS, KMS)"]
    DEMO --> SC["Modular Scanners\n(s3, ec2, iam, cloudtrail/opt)"]
    AWSSVC --> SC
    SC --> RE["Risk Assessment Engine\n(0-100 Score + Factors)"]
    RE --> DB[("SQLite + SQLAlchemy\n(Scans & Findings)")]
    DB --> RG["Report Generator\n(Jinja2 HTML & JSON)"]
    RG --> REP["reports/"]
```

---

## Key Features

- **AWS Authentication:** Default credential provider chain, AWS CLI profiles, IAM roles, environment variables, STS `AssumeRole` (with optional `ExternalId`), and transient in-memory STS session validation via `sts:GetCallerIdentity`. Credentials are never stored or logged.
- **S3 Security Auditor (S3-01 to S3-09):** Account + bucket combined Block Public Access, public bucket policies & ACLs, missing default encryption, versioning, access logging, HTTPS enforcement (`aws:SecureTransport=false`), and unconditional cross-account grants.
- **EC2 Security Auditor (EC2-01 to EC2-10):** IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`) exposure detection with VPC route-table context, all-traffic SGs, SSH (22), RDP (3389), database ports, broad ranges, unencrypted EBS volumes/snapshots, public snapshots, public IPs, and IMDSv1.
- **IAM Security Auditor (IAM-01 to IAM-11):** Root MFA & access keys, console user MFA, inactive users, access key age (>90 days) & inactive keys, password policy hardening, wildcard actions/resources (condition & explicit Deny aware), `AdministratorAccess`, risky role trust policies, and privilege escalation paths.
- **Optional Governance & Security Modules:** CloudTrail multi-region logging & log file validation, GuardDuty status, AWS Config recorder status, Security Hub status, RDS encryption & public accessibility, and KMS automatic key rotation.
- **Risk Assessment Engine:** Transparent 0–100 risk score per finding combining severity, exposure, impact, and exploitability, plus an overall posture score that penalizes `UNKNOWN`/`ERROR` blind spots.
- **10-Page Cybersecurity Dashboard:** Overview Dashboard, AWS Connection, Security Scanner, S3 Security, EC2 Security, IAM Security, Security Findings, Audit History, Reports, and Settings.
- **Automated Printable Reports:** Downloadable JSON and XSS-safe auto-escaped Jinja2 HTML reports (ready for browser *Save as PDF*).

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| Backend | Python 3.11+, FastAPI, Uvicorn, Pydantic v2, SlowAPI |
| AWS Integration | Boto3, Botocore (adaptive retries, pagination) |
| Database | SQLite, SQLAlchemy 2.x |
| Frontend | React 18, Vite, Tailwind CSS, Recharts, Lucide Icons |
| Reporting | Jinja2 (autoescaped HTML), JSON |
| Testing | Pytest, Moto, Botocore Stubber, HTTPX |
| Deployment | Docker, Docker Compose, Nginx |

---

## Project Structure

```text
CloudGuard/
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py
│   │   ├── api/                 # Health, AWS auth, scans, findings, reports, dashboard
│   │   ├── scanners/            # s3_scanner, ec2_scanner, iam_scanner, cloudtrail_scanner
│   │   ├── services/            # aws_client, scan_manager, risk_engine, report_generator
│   │   ├── models/              # SQLAlchemy ORM (Scan, Finding)
│   │   ├── schemas/             # Pydantic request/response schemas
│   │   ├── templates/           # Printable Jinja2 HTML report template
│   │   └── utils/               # Security/auth, secret-redacting logger, compliance map
│   ├── tests/                   # Pytest + Moto + Botocore Stubber tests
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api.js
│   │   ├── components/          # Sidebar, Badges, FindingDrawer
│   │   └── pages/               # Overview, Connection, Scanner, Findings(S3/EC2/IAM), History, Reports, Settings
│   ├── Dockerfile
│   ├── nginx.conf
│   └── package.json
├── policies/
│   └── cloudguard-readonly.json # Least-privilege IAM policy
├── demo/
│   └── demo_inventory.json      # Clearly labelled simulated AWS dataset
├── reports/                     # Generated JSON & HTML reports
├── docs/
│   └── CloudGuard_Security_Report.md
├── docker-compose.yml
├── .env.example
├── .gitignore
├── LICENSE
└── README.md
```

---

## Installation & Quick Start (Local Development)

### 1. Configure Environment

```bash
cp .env.example .env
# Edit CLOUDGUARD_API_KEY in .env to a strong secret value
```

### 2. Run the Backend API

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

On first start, an empty database automatically runs one simulated demo audit (`demo-*`) so the dashboard has immediate data. Interactive **Swagger UI** documentation is served at `http://127.0.0.1:8000/docs`.

### 3. Run the React Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173`. When prompted for API authentication, enter your configured `CLOUDGUARD_API_KEY` (default in `.env.example`: `cloudguard-dev-key-change-me`).

---

## Docker Compose Deployment

```bash
cp .env.example .env
# Set a strong CLOUDGUARD_API_KEY in .env
docker compose up --build -d
```

- Dashboard: `http://127.0.0.1:3000`
- Backend API & Swagger UI: `http://127.0.0.1:8000/docs`

To scan live AWS profiles inside Docker, uncomment the read-only `~/.aws` volume mount in `docker-compose.yml`.

---

## Least-Privilege AWS IAM Setup

1. Create an IAM Role or read-only audit user in your target AWS account.
2. Attach [`policies/cloudguard-readonly.json`](policies/cloudguard-readonly.json), which grants strictly read-only metadata inspection permissions (no `Put`, `Delete`, `Modify`, or object-data read permissions).
3. Configure your local workstation via AWS CLI:

```bash
aws configure --profile cloudguard-audit
# OR using IAM Identity Center (SSO)
aws configure sso --profile cloudguard-audit
aws sso login --profile cloudguard-audit
```

4. In CloudGuard's **AWS Connection** page, choose **AWS CLI Profile** (or **Default Credential Chain** / **STS AssumeRole**) and click **Validate Connection** to verify via `sts:GetCallerIdentity`.

---

## REST API Reference

All endpoints except `GET /api/health` require `X-API-Key: <key>` or `Authorization: Bearer <key>`.

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Public liveness check and active scan count |
| `GET` | `/api/aws/identity` | Current AWS caller identity (`sts:GetCallerIdentity`) |
| `POST` | `/api/aws/validate` | Validate profile, chain, role ARN, or transient STS credentials |
| `POST` | `/api/scans` | Start asynchronous demo or live AWS scan (rate-limited, conflict-guarded) |
| `GET` | `/api/scans` | Paginated audit history |
| `GET` | `/api/scans/{scan_id}` | Full scan details, inventory, limitations, and score breakdown |
| `GET` | `/api/scans/{scan_id}/status` | Live polling status and progress percentage |
| `GET` | `/api/findings` | Paginated, searchable, filterable findings |
| `GET` | `/api/findings/{finding_id}` | Detailed finding with evidence and compliance refs |
| `PATCH` | `/api/findings/{finding_id}` | Update triage status (`Open`, `Acknowledged`, `Resolved`, `Suppressed`) |
| `GET` | `/api/dashboard/summary` | Aggregated KPIs, severity/service/trend chart datasets |
| `GET` | `/api/reports/{scan_id}/json` | Download sanitized JSON audit report |
| `GET` | `/api/reports/{scan_id}/html` | Download printable, XSS-safe HTML audit report |
| `GET` | `/api/settings` | Non-secret runtime configuration metadata |

---

## Testing

All tests use mocked AWS services (**Moto** and **Botocore Stubber**) and an isolated in-memory SQLite database. No real AWS infrastructure is created or modified.

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

Coverage includes public/private S3 + Block Public Access overrides, IPv4/IPv6 EC2 security groups + network context + IMDSv1, IAM MFA/wildcards/conditions/privilege escalation, risk score formula & coverage penalties, API auth (401 fail-closed), async scan lifecycle, XSS escaping & secret redaction in reports, `AccessDenied` & throttling handling, multi-region pagination, empty accounts, and Botocore Stubber verification.

---

## Compliance Alignment Disclaimer

CloudGuard maps checks to publicly documented control objectives from:
- **CIS AWS Foundations Benchmark v3.0** (e.g., `1.4`, `1.5`, `1.8`, `1.9`, `1.10`, `1.12`, `1.14`, `1.16`, `2.1.1`, `2.1.4`, `2.2.1`, `2.3.1`, `2.3.2`, `3.1`, `3.2`, `3.5`, `3.6`, `5.2`, `5.3`, `5.6`)
- **AWS Well-Architected Framework Security Pillar** (`SEC02`, `SEC03`, `SEC04`, `SEC05`, `SEC06`, `SEC08`, `SEC09`)
- **NIST Cybersecurity Framework (CSF) v2.0**
- **ISO/IEC 27001:2022 Annex A**

These mappings are **informational alignment references only** and do **not** constitute formal certification or attestation.

---

## Known Limitations

- Static IAM policy inspection cannot evaluate AWS Organizations Service Control Policies (SCPs), IAM permissions boundaries, or dynamic session policies.
- EC2 security group exposure uses VPC route tables and attached instance IPs, but does not trace Network ACLs, Transit Gateways, AWS Network Firewall, or host OS firewalls.
- S3 checks cover bucket-level posture; object-level ACLs, S3 Access Points, and object content classification are outside scope.
- Single-process SQLite & in-memory scan lock are designed for single-node deployment; high-scale multi-tenant production deployments should migrate to PostgreSQL + Redis/Celery.

## Future Enhancements

- AWS Organizations multi-account scanning via delegated administrator & cross-account role assumption.
- S3 Access Points, Lambda, EKS, and VPC Flow Logs security scanners.
- IAM Access Analyzer integration for true effective-access verification.
- Scheduled automated audits with Slack/email/Webhook alerting.
- OIDC/SSO dashboard authentication and RBAC.

## Legacy Reference

The earlier lightweight prototype under `cloudguard/`, `demo.cmd`, and `live.cmd` has been preserved untouched for reference. The complete modular application lives under `backend/` and `frontend/`.

## License

MIT License — see [`LICENSE`](LICENSE).
