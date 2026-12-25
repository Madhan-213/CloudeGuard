"""Botocore Stubber tests verifying AWS client STS validation & error handling."""

from __future__ import annotations

import boto3
from botocore.stub import Stubber

from app.scanners.base import ScanContext
from app.scanners.s3_scanner import scan_s3_live
from app.services.aws_client import AWSClientManager


def test_botocore_stubber_sts_identity_and_s3_access_denied():
    # 1. Stub STS GetCallerIdentity
    sts_client = boto3.client("sts", region_name="us-east-1")
    with Stubber(sts_client) as stub:
        stub.add_response(
            "get_caller_identity",
            {
                "UserId": "AIDATESTUSER123",
                "Account": "111122223333",
                "Arn": "arn:aws:iam::111122223333:role/CloudGuardAuditRole",
            },
        )
        manager = AWSClientManager()
        manager.client = lambda svc, region_name=None: sts_client  # type: ignore[method-assign]
        identity = manager.validate_identity()
        assert identity.connected is True
        assert identity.account_id == "111122223333"
        assert identity.partition == "aws"

    # 2. Stub S3 AccessDenied -> MUST produce UNKNOWN finding, never PASS
    s3_client = boto3.client("s3", region_name="us-east-1")
    s3control_client = boto3.client("s3control", region_name="us-east-1")
    with Stubber(s3control_client) as sc_stub, Stubber(s3_client) as s3_stub:
        sc_stub.add_client_error(
            "get_public_access_block",
            service_error_code="AccessDenied",
            service_message="Denied account BPA",
        )
        s3_stub.add_client_error(
            "list_buckets",
            service_error_code="AccessDenied",
            service_message="Denied list buckets",
        )
        manager2 = AWSClientManager()
        manager2.client = lambda svc, region_name=None: s3control_client if svc == "s3control" else s3_client  # type: ignore[method-assign]

        ctx = ScanContext(scan_id="stub-s3", account_id="111122223333", partition="aws", regions=["us-east-1"])
        scan_s3_live(ctx, manager2)

        assert any(f["outcome"] == "UNKNOWN" and f["check_id"] == "S3-01" for f in ctx.findings)
        assert not any(f["outcome"] == "PASS" for f in ctx.findings)
        assert len(ctx.warnings) >= 1
