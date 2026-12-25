"""Metadata-only Boto3 collection. Failed reads become visible coverage gaps."""
import json
from urllib.parse import unquote

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

ERRORS = (ClientError, BotoCoreError)


def error_code(exc):
    if isinstance(exc, ClientError):
        return exc.response["Error"]["Code"]
    return type(exc).__name__


class Collector:
    def __init__(self, region):
        self.region = region
        self.session = boto3.Session(region_name=region)
        self.config = Config(connect_timeout=5, read_timeout=20, retries={"mode": "standard", "max_attempts": 3})
        self.resources = []
        self.warnings = []

    def client(self, service):
        return self.session.client(service, config=self.config)

    def read(self, target, fn, *, absent=(), **params):
        try:
            return fn(**params)
        except ERRORS as exc:
            code = error_code(exc)
            if code in absent:
                return {}
            self.warnings.append(f"{target} · {fn.__name__} · {code}")
            return None

    def pages(self, client, operation, **params):
        try:
            yield from client.get_paginator(operation).paginate(**params)
        except ERRORS as exc:
            self.warnings.append(f"{operation} · {error_code(exc)}")

    def collect(self):
        self.account = self.client("sts").get_caller_identity()["Account"]
        for collect_service in (self.s3, self.iam, self.ec2):
            try:
                collect_service()
            except ERRORS as exc:
                self.warnings.append(f"{collect_service.__name__} · {error_code(exc)}")
        return dict(account=self.account, region=self.region, resources=self.resources, warnings=self.warnings)

    def s3(self):
        s3 = self.client("s3")
        absent = ("NoSuchPublicAccessBlockConfiguration",)
        account = self.read("S3 account", self.client("s3control").get_public_access_block,
                            AccountId=self.account, absent=absent)
        for page in self.pages(s3, "list_buckets", PaginationConfig={"PageSize": 1000}):
            for bucket in page.get("Buckets", []):
                name = bucket["Name"]
                params = dict(Bucket=name, ExpectedBucketOwner=self.account)
                block = self.read(name, s3.get_public_access_block, absent=absent, **params)
                policy = self.read(name, s3.get_bucket_policy_status, absent=("NoSuchBucketPolicy",), **params)
                acl = self.read(name, s3.get_bucket_acl, **params)
                version = self.read(name, s3.get_bucket_versioning, **params)
                grants = []
                for grant in (acl or {}).get("Grants", []):
                    group = grant["Grantee"].get("URI", "").split("/")[-1]
                    if group in ("AllUsers", "AuthenticatedUsers"):
                        grants.append(f"{group}: {grant['Permission']}")
                self.resources.append(("S3", name, dict(
                    account_block=None if account is None else account.get("PublicAccessBlockConfiguration", {}),
                    bucket_block=None if block is None else block.get("PublicAccessBlockConfiguration", {}),
                    public_policy=(policy or {}).get("PolicyStatus", {}).get("IsPublic", False),
                    grants=grants, versioning=None if version is None else version.get("Status", "Disabled"))))

    def ec2(self):
        ec2 = self.client("ec2")
        for page in self.pages(ec2, "describe_security_groups"):
            for group in page["SecurityGroups"]:
                self.resources.append(("EC2", group["GroupId"], {"ingress": group.get("IpPermissions", [])}))
        for page in self.pages(ec2, "describe_instances"):
            for reservation in page["Reservations"]:
                for instance in reservation["Instances"]:
                    if instance["State"]["Name"] in ("shutting-down", "terminated"):
                        continue
                    metadata = instance.get("MetadataOptions", {})
                    tokens = metadata.get("HttpTokens") if metadata.get("HttpEndpoint") != "disabled" else None
                    self.resources.append(("EC2", instance["InstanceId"], {"metadata": tokens}))
        for page in self.pages(ec2, "describe_volumes"):
            for volume in page["Volumes"]:
                self.resources.append(("EC2", volume["VolumeId"], {"encrypted": volume["Encrypted"]}))

    def iam(self):
        iam = self.client("iam")
        summary = self.read("IAM account", iam.get_account_summary)
        if summary:
            stats = summary["SummaryMap"]
            self.resources.append(("IAM", "Account root", dict(root_mfa=stats.get("AccountMFAEnabled"),
                                                                root_keys=stats.get("AccountAccessKeysPresent"))))
        cache = {}

        def managed(arn):
            policy = self.read(arn, iam.get_policy, PolicyArn=arn)
            if policy:
                version = self.read(arn, iam.get_policy_version, PolicyArn=arn,
                                    VersionId=policy["Policy"]["DefaultVersionId"])
                if version:
                    return version["PolicyVersion"]["Document"]

        def decode(doc):
            if isinstance(doc, dict):
                return doc
            return json.loads(doc if doc.lstrip().startswith("{") else unquote(doc))

        kinds = ["User", "Role", "Group"]
        for page in self.pages(iam, "get_account_authorization_details", Filter=kinds):
            for kind in kinds:
                for identity in page.get(kind + "DetailList", []):
                    name = identity[kind + "Name"]
                    policies = [(p["PolicyName"], decode(p["PolicyDocument"]))
                                for p in identity.get(kind + "PolicyList", [])]
                    for ref in identity.get("AttachedManagedPolicies", []):
                        arn = ref["PolicyArn"]
                        if arn not in cache:
                            cache[arn] = managed(arn)
                        if cache[arn]:
                            policies.append((ref["PolicyName"], decode(cache[arn])))
                    data = {"policies": policies}
                    if kind == "User":
                        login = self.read(name, iam.get_login_profile, UserName=name, absent=("NoSuchEntity",))
                        if login:
                            devices = self.read(name, iam.list_mfa_devices, UserName=name)
                            if devices is not None:
                                data.update(console=True, mfa=bool(devices["MFADevices"]))
                    self.resources.append(("IAM", f"{kind} / {name}", data))
