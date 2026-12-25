"""Unit & Moto integration tests for S3, EC2, IAM, optional scanners & risk engine."""

from __future__ import annotations

import json

import boto3
from moto import mock_aws

from app.scanners.base import ScanContext
from app.scanners.ec2_scanner import evaluate_ec2_region, scan_ec2_live
from app.scanners.iam_scanner import evaluate_iam_snapshot, scan_iam_live
from app.scanners.s3_scanner import evaluate_s3_bucket, scan_s3_live
from app.services.aws_client import AWSClientManager
from app.services.risk_engine import calculate_finding_risk, calculate_overall_security_score


def test_s3_public_vs_private_and_bpa_override():
    ctx = ScanContext(scan_id="t-s3", account_id="123456789012", partition="aws", regions=["us-east-1"])

    # Public bucket with NO Block Public Access -> Critical FAIL
    evaluate_s3_bucket(
        ctx,
        {
            "name": "public-leak-bucket",
            "region": "us-east-1",
            "public_access_block": {"BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": False, "RestrictPublicBuckets": False},
            "policy_is_public": True,
            "policy": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::public-leak-bucket/*"}]},
            "acl_grants": [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}],
            "encryption": None,
            "versioning": "Disabled",
            "logging": None,
        },
        account_bpa=None,
    )

    # Same wildcard policy, BUT blocked by account-level Block Public Access -> no effective public FAIL on S3-02
    evaluate_s3_bucket(
        ctx,
        {
            "name": "protected-bucket",
            "region": "us-east-1",
            "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
            "policy_is_public": False,
            "policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:*",
                        "Resource": ["arn:aws:s3:::protected-bucket", "arn:aws:s3:::protected-bucket/*"],
                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                    }
                ],
            },
            "acl_grants": [],
            "encryption": {"SSEAlgorithm": "aws:kms"},
            "versioning": "Enabled",
            "logging": {"TargetBucket": "logs-bucket"},
        },
        account_bpa={"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
    )

    leak_s302 = [f for f in ctx.findings if f["resource_id"] == "public-leak-bucket" and f["check_id"] == "S3-02"]
    assert leak_s302 and leak_s302[0]["outcome"] == "FAIL" and leak_s302[0]["severity"] == "Critical"

    leak_acl = [f for f in ctx.findings if f["resource_id"] == "public-leak-bucket" and f["check_id"] == "S3-04"]
    assert leak_acl and leak_acl[0]["outcome"] == "FAIL" and leak_acl[0]["severity"] == "Critical"

    prot_s302 = [f for f in ctx.findings if f["resource_id"] == "protected-bucket" and f["check_id"] == "S3-02"]
    assert prot_s302 and prot_s302[0]["outcome"] == "PASS"

    prot_https = [f for f in ctx.findings if f["resource_id"] == "protected-bucket" and f["check_id"] == "S3-08"]
    assert prot_https and prot_https[0]["outcome"] == "PASS"


def test_ec2_ipv4_ipv6_network_context_and_imds():
    ctx = ScanContext(scan_id="t-ec2", account_id="123456789012", partition="aws", regions=["us-east-1"])
    evaluate_ec2_region(
        ctx,
        "us-east-1",
        security_groups=[
            {
                "GroupId": "sg-open-ssh",
                "GroupName": "open-ssh",
                "VpcId": "vpc-1",
                "IpPermissions": [
                    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
                    {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                ],
            },
            {
                "GroupId": "sg-safe",
                "GroupName": "internal-only",
                "VpcId": "vpc-1",
                "IpPermissions": [
                    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/16"}]},
                ],
            },
        ],
        instances=[
            {
                "InstanceId": "i-public",
                "Name": "web-01",
                "State": "running",
                "SubnetId": "subnet-pub",
                "PublicIpAddress": "1.2.3.4",
                "SecurityGroups": [{"GroupId": "sg-open-ssh"}],
                "MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": "optional"},
            }
        ],
        volumes=[
            {"VolumeId": "vol-unenc", "Encrypted": False, "Size": 20, "State": "in-use"},
            {"VolumeId": "vol-enc", "Encrypted": True, "Size": 20, "State": "in-use"},
        ],
        snapshots=[
            {"SnapshotId": "snap-pub", "Encrypted": False, "Public": True},
        ],
        route_tables=[
            {
                "RouteTableId": "rtb-1",
                "Associations": [{"SubnetId": "subnet-pub"}],
                "Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-123"}],
            }
        ],
    )

    ssh_findings = [f for f in ctx.findings if f["check_id"] == "EC2-02"]
    assert len(ssh_findings) == 1
    assert ssh_findings[0]["confidence"] == "confirmed"
    assert ssh_findings[0]["severity"] == "Critical"
    assert "::/0" in ssh_findings[0]["evidence"]["sources"]

    db_findings = [f for f in ctx.findings if f["check_id"] == "EC2-05"]
    assert len(db_findings) == 1 and db_findings[0]["outcome"] == "FAIL"

    imds_findings = [f for f in ctx.findings if f["check_id"] == "EC2-10"]
    assert len(imds_findings) == 1 and imds_findings[0]["outcome"] == "FAIL"

    snap_pub = [f for f in ctx.findings if f["check_id"] == "EC2-08"]
    assert len(snap_pub) == 1 and snap_pub[0]["severity"] == "Critical"

    safe_sg = [f for f in ctx.findings if f["resource_id"] == "sg-safe"]
    assert safe_sg and safe_sg[0]["outcome"] == "PASS"


def test_iam_mfa_wildcards_conditions_and_privesc():
    ctx = ScanContext(scan_id="t-iam", account_id="123456789012", partition="aws", regions=["us-east-1"])
    evaluate_iam_snapshot(
        ctx,
        {
            "account_summary": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1},
            "password_policy": {"MinimumPasswordLength": 8, "RequireSymbols": False},
            "users": [
                {
                    "UserName": "no-mfa-admin",
                    "HasConsolePassword": True,
                    "MfaDevices": [],
                    "LastActivityDaysAgo": 120,
                    "AccessKeys": [{"AccessKeyId": "AKIA1234567890ABCDEF", "Status": "Active", "AgeDays": 150}],
                    "AttachedPolicies": [
                        {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess", "Document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}
                    ],
                    "InlinePolicies": [
                        {
                            "PolicyName": "CondWildcard",
                            "Document": {
                                "Statement": [
                                    {"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}},
                                    {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"},
                                ]
                            },
                        }
                    ],
                },
                {
                    "UserName": "secure-user",
                    "HasConsolePassword": True,
                    "MfaDevices": [{"SerialNumber": "arn:aws:iam::123456789012:mfa/secure"}],
                    "LastActivityDaysAgo": 1,
                    "AccessKeys": [],
                    "AttachedPolicies": [],
                    "InlinePolicies": [],
                },
            ],
            "groups": [],
            "roles": [
                {
                    "RoleName": "WildcardTrust",
                    "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]},
                    "AttachedPolicies": [],
                    "InlinePolicies": [],
                }
            ],
        },
    )

    ids = {(f["check_id"], f["resource_name"], f["outcome"]) for f in ctx.findings}
    assert ("IAM-01", "AWS Root Account", "FAIL") in ids
    assert ("IAM-02", "AWS Root Account", "FAIL") in ids
    assert ("IAM-03", "no-mfa-admin", "FAIL") in ids
    assert ("IAM-03", "secure-user", "PASS") in ids
    assert ("IAM-04", "no-mfa-admin", "FAIL") in ids
    assert ("IAM-05", "no-mfa-admin", "FAIL") in ids
    assert ("IAM-08", "no-mfa-admin", "FAIL") in ids
    assert ("IAM-10", "WildcardTrust", "FAIL") in ids
    assert any(f["check_id"] == "IAM-11" for f in ctx.findings)

    # Conditional service wildcard must be downgraded vs unconditioned full wildcard
    cond_f = [f for f in ctx.findings if f["check_id"] == "IAM-07" and "CondWildcard" in f["resource_name"]]
    assert cond_f and cond_f[0]["severity"] == "Medium"
    assert cond_f[0]["confidence"] == "potential"


def test_risk_engine_transparency_and_incomplete_penalty():
    pass_score, _ = calculate_finding_risk("Critical", "PASS")
    assert pass_score == 0.0

    crit_score, factors = calculate_finding_risk(
        "Critical", "FAIL",
        exposure_type="internet_confirmed",
        impact_category="data_exposure",
        exploitability="trivial",
    )
    assert crit_score == 100.0
    assert "clamp(" in factors["formula"]

    # UNKNOWN/ERROR checks MUST penalize score (never treated as PASS)
    clean_score, _ = calculate_overall_security_score([{"outcome": "PASS", "severity": "Informational"}])
    with_err_score, breakdown = calculate_overall_security_score([
        {"outcome": "PASS", "severity": "Informational"},
        {"outcome": "ERROR", "severity": "Informational"},
    ])
    assert clean_score == 100.0
    assert with_err_score < clean_score
    assert breakdown["coverage_penalty"] > 0


@mock_aws
def test_moto_live_s3_ec2_iam_empty_and_populated():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="moto-test-bucket")
    s3.put_bucket_policy(
        Bucket="moto-test-bucket",
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::moto-test-bucket/*"}],
        }),
    )

    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(GroupName="moto-open-sg", Description="test")
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )

    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="moto-bob")
    iam.create_login_profile(UserName="moto-bob", Password="TempPassword123!")

    manager = AWSClientManager()
    ctx = ScanContext(scan_id="moto-1", account_id="123456789012", partition="aws", regions=["us-east-1"])
    scan_s3_live(ctx, manager)
    scan_ec2_live(ctx, manager)
    scan_iam_live(ctx, manager)

    assert any(f["check_id"] == "S3-03" and f["outcome"] == "FAIL" for f in ctx.findings)
    assert any(f["check_id"] == "EC2-02" and f["outcome"] == "FAIL" for f in ctx.findings)
    assert any(f["check_id"] == "IAM-03" and f["resource_name"] == "moto-bob" and f["outcome"] == "FAIL" for f in ctx.findings)

    # Empty region scan must succeed cleanly with zero crash
    ctx_empty = ScanContext(scan_id="moto-empty", account_id="123456789012", partition="aws", regions=["eu-west-1"])
    scan_ec2_live(ctx_empty, manager)
    assert ctx_empty.findings is not None
