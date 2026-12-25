"""Fictional inventory in the same shape returned by the live collector."""
from .checks import BLOCKS


def sample():
    protected = dict.fromkeys(BLOCKS, True)

    def bucket(name, public=False, versioning="Enabled", blocks=None):
        return ("S3", name, dict(account_block={}, bucket_block=protected if blocks is None else blocks,
                                 public_policy=public, grants=[], versioning=versioning))

    def policy(name, action):
        return (name, {"Statement": {"Effect": "Allow", "Action": action, "Resource": "*"}})

    def group(name, port):
        return ("EC2", name, {"ingress": [{"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                                          "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]})

    resources = [
        bucket("atlas-prod-exports", True, blocks={}),
        bucket("atlas-archive", versioning="Suspended"),
        bucket("atlas-build-artifacts"), bucket("atlas-logs"), bucket("atlas-staging", blocks={}),
        ("IAM", "Account root", {"root_mfa": 1, "root_keys": 0}),
        ("IAM", "Role / deploy-runner", {"policies": [policy("DeployAdmin", "*")]}),
        ("IAM", "User / ava.morgan", {"console": True, "mfa": False}),
        ("IAM", "User / dev.ops", {"console": True, "mfa": True}),
        ("IAM", "Group / analytics", {"policies": [policy("DataAccess", "s3:*")]}),
        ("IAM", "Role / backup", {"policies": [policy("Inventory", "s3:ListAllMyBuckets")]}),
        group("sg-0af128be245718c90", 22), group("sg-03021cbe245718c20", 5432),
        group("sg-0b209ac21874aa508", 443),
        ("EC2", "i-0f124ab68d70b6fa1", {"metadata": "optional"}),
        ("EC2", "i-08b46a87c70ed2af2", {"metadata": "required"}),
        ("EC2", "vol-013582bf6acec1207", {"encrypted": False}),
        ("EC2", "vol-0af589646b3941811", {"encrypted": True}),
        ("EC2", "vol-0da67b8119954bc22", {"encrypted": True}),
    ]
    return dict(account="123456789012", region="ap-south-1", resources=resources, warnings=[])
