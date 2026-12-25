"""Tests for API authentication, endpoints, XSS-safe report generation, and error handling."""

from __future__ import annotations

import time
from unittest.mock import MagicMock

from botocore.exceptions import ClientError

from app.models.base import SessionLocal
from app.scanners.base import ScanContext, record_api_error_finding, safe_call
from app.scanners.ec2_scanner import scan_ec2_live
from app.schemas.scan import CreateScanRequest
from app.services.report_generator import generate_html_report, generate_json_report
from app.services.scan_manager import scan_manager
from app.utils.logging import redact_secrets


def test_health_is_public_and_api_requires_auth(client):
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "healthy"

    # Unauthenticated requests MUST fail closed (401)
    assert client.get("/api/scans").status_code == 401
    assert client.get("/api/findings").status_code == 401
    assert client.get("/api/dashboard/summary").status_code == 401
    assert client.post("/api/scans", json={"mode": "demo"}).status_code == 401

    # Invalid API key MUST be rejected
    assert client.get("/api/scans", headers={"X-API-Key": "wrong-key"}).status_code == 401


def test_full_demo_scan_api_and_reports_flow(client, api_headers):
    # Launch demo scan asynchronously
    resp = client.post(
        "/api/scans",
        json={"mode": "demo", "regions": ["us-east-1", "us-west-2", "ap-south-1"]},
        headers=api_headers,
    )
    assert resp.status_code == 202
    scan_id = resp.json()["id"]

    # Poll until complete
    for _ in range(30):
        st = client.get(f"/api/scans/{scan_id}/status", headers=api_headers)
        assert st.status_code == 200
        if st.json()["status"].startswith("completed"):
            break
        time.sleep(0.1)

    detail = client.get(f"/api/scans/{scan_id}", headers=api_headers)
    assert detail.status_code == 200
    body = detail.json()
    assert body["is_simulated"] is True
    assert body["resources_scanned"] > 10
    assert body["total_findings"] > 5

    # Dashboard summary
    summary = client.get(f"/api/dashboard/summary?scan_id={scan_id}", headers=api_headers)
    assert summary.status_code == 200
    assert summary.json()["has_data"] is True
    assert len(summary.json()["findings_by_service"]) >= 3

    # Findings list + filtering + triage update
    findings = client.get(f"/api/findings?scan_id={scan_id}&service=S3&outcome=FAIL", headers=api_headers)
    assert findings.status_code == 200
    items = findings.json()["items"]
    assert len(items) >= 1
    fid = items[0]["finding_id"]

    upd = client.patch(f"/api/findings/{fid}", json={"status": "Acknowledged"}, headers=api_headers)
    assert upd.status_code == 200
    assert upd.json()["status"] == "Acknowledged"

    # Download JSON report
    r_json = client.get(f"/api/reports/{scan_id}/json", headers=api_headers)
    assert r_json.status_code == 200
    report_data = r_json.json()
    assert report_data["report_metadata"]["is_simulated"] is True
    assert report_data["executive_summary"]
    assert report_data["audit_limitations"]

    # Download HTML report (printable + CSP header)
    r_html = client.get(f"/api/reports/{scan_id}/html", headers=api_headers)
    assert r_html.status_code == 200
    assert "text/html" in r_html.headers["content-type"]
    assert "Content-Security-Policy" in r_html.headers
    assert "SIMULATED DEMO AUDIT" in r_html.text

    # Path traversal rejected
    assert client.get("/api/scans/..%2Fetc%2Fpasswd", headers=api_headers).status_code in {400, 404}


def test_html_report_escapes_xss_and_masks_secrets():
    db = SessionLocal()
    try:
        scan = scan_manager.run_sync(
            CreateScanRequest(mode="demo", regions=["us-east-1"], services=["S3"]),
            db,
        )
        # Inject untrusted XSS payload into resource_name and secret into evidence
        scan.findings[0].resource_name = "<script>alert('xss')</script>"
        scan.findings[0].evidence = {"aws_secret_access_key": "SUPERSECRETKEY123456"}
        db.commit()
        db.refresh(scan)

        html, _ = generate_html_report(scan, save_to_disk=False)
        assert "<script>alert('xss')</script>" not in html
        assert "&lt;script&gt;" in html
        assert "SUPERSECRETKEY123456" not in html
        assert "[REDACTED]" in html

        js, _ = generate_json_report(scan, save_to_disk=False)
        assert "SUPERSECRETKEY123456" not in js
    finally:
        db.close()


def test_access_denied_and_throttling_never_treated_as_pass():
    ctx = ScanContext(scan_id="err-test", account_id="123456789012", partition="aws", regions=["us-east-1"])

    def raise_denied():
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "Not authorized"}}, "ListBuckets")

    ok, val, code, msg = safe_call(ctx, "S3", "global", "list_buckets", raise_denied)
    assert not ok and val is None and code == "AccessDenied"
    assert len(ctx.warnings) == 1

    record_api_error_finding(
        ctx, service="S3", check_id="S3-01", resource_id="acct", resource_arn="arn:aws:s3:::*",
        resource_name="S3", resource_type="S3Account", region="global",
        operation="s3:ListAllMyBuckets", error_code=code, error_message=msg,
    )
    assert ctx.findings[0]["outcome"] == "UNKNOWN"

    def raise_throttle():
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "Rate exceeded"}}, "DescribeInstances")

    ok2, _, code2, msg2 = safe_call(ctx, "EC2", "us-east-1", "describe_instances", raise_throttle)
    assert not ok2 and code2 == "ThrottlingException"
    record_api_error_finding(
        ctx, service="EC2", check_id="EC2-10", resource_id="ec2", resource_arn="arn:aws:ec2:us-east-1:123456789012:instance/*",
        resource_name="EC2", resource_type="EC2Instance", region="us-east-1",
        operation="ec2:DescribeInstances", error_code=code2, error_message=msg2,
    )
    assert ctx.findings[1]["outcome"] == "ERROR"


def test_multi_region_pagination_with_mock_paginator():
    fake_ec2 = MagicMock()
    fake_ec2.can_paginate.return_value = True

    def make_paginator(op):
        pag = MagicMock()
        if op == "describe_security_groups":
            pag.paginate.return_value = [
                {"SecurityGroups": [{"GroupId": "sg-p1", "GroupName": "p1", "IpPermissions": []}]},
                {"SecurityGroups": [{"GroupId": "sg-p2", "GroupName": "p2", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]},
            ]
        else:
            pag.paginate.return_value = [{}]
        return pag

    fake_ec2.get_paginator.side_effect = make_paginator
    manager = MagicMock()
    manager.client.return_value = fake_ec2

    ctx = ScanContext(scan_id="pag-test", account_id="123456789012", partition="aws", regions=["us-east-1", "ap-south-1"])
    scan_ec2_live(ctx, manager)

    # 2 regions * 2 security groups scanned = 4 SG resources inventoried
    sg_res = [r for r in ctx.inventory if r["resource_type"] == "SecurityGroup"]
    assert len(sg_res) == 4
    rdp_fails = [f for f in ctx.findings if f["check_id"] == "EC2-03" and f["outcome"] == "FAIL"]
    assert len(rdp_fails) == 2


def test_secret_redaction():
    raw = "Error using AKIAIOSFODNN7EXAMPLE and aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    cleaned = redact_secrets(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "wJalrXUtnFEMI" not in cleaned
    assert "[REDACTED]" in cleaned
