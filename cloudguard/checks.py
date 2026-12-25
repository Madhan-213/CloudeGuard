"""Pure configuration checks shared by the AWS collector and offline demo."""
from collections import Counter
from datetime import datetime, timezone
from uuid import uuid4

LEVELS = ("Critical", "High", "Medium", "Low")
SERVICES = ("S3", "IAM", "EC2")
BLOCKS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def items(value):
    return value if isinstance(value, list) else [value]


def bucket_checks(data):
    account, bucket = data["account_block"], data["bucket_block"]

    def enabled(key):
        if any(config and config.get(key) for config in (account, bucket)):
            return True
        if account is not None and bucket is not None:
            return False
        return None

    missing = [key for key in BLOCKS if enabled(key) is False]
    if data["public_policy"] and enabled("RestrictPublicBuckets") is not True:
        unknown = enabled("RestrictPublicBuckets") is None
        yield ("S3-01", "High" if unknown else "Critical", "Public S3 bucket policy",
               "AWS classifies this policy as public. RestrictPublicBuckets is "
               + ("unverified." if unknown else "off at both levels."),
               "The policy may allow people outside the account to access data.",
               "Review the public statements, restrict principals and enable RestrictPublicBuckets.")
    grants = data["grants"]
    if grants and enabled("IgnorePublicAcls") is not True:
        anonymous = any(g.startswith("AllUsers:") for g in grants)
        yield ("S3-02", "Critical" if anonymous and enabled("IgnorePublicAcls") is False else "High",
               "Broad S3 bucket ACL grants", ", ".join(grants)
               + (" (ACL enforcement unknown)" if enabled("IgnorePublicAcls") is None else ""),
               "Bucket permissions may extend to anonymous callers or unrelated AWS accounts.",
               "Remove group grants and enable IgnorePublicAcls. Migrate to bucket owner enforced ownership.")
    if missing:
        yield ("S3-03", "Medium", "Incomplete S3 public access protection",
               "Disabled at both levels: " + ", ".join(missing),
               "A future policy or ACL change could make data public.",
               "Enable all four Block Public Access settings after reviewing intended public access.")
    if data["versioning"] in ("Suspended", "Disabled"):
        yield ("S3-04", "Low", "Bucket versioning is off", "Versioning: " + data["versioning"],
               "Overwritten or deleted objects may be difficult to recover.",
               "Enable versioning and define lifecycle rules for older versions.")


def identity_checks(data):
    if data.get("root_mfa") == 0:
        yield ("IAM-01", "Critical", "Root account lacks MFA", "AccountMFAEnabled = 0",
               "A compromised root password could give an attacker control of the account.",
               "Register MFA for root. For centrally managed member accounts, verify root credential removal.")
    if data.get("root_keys"):
        yield ("IAM-02", "Critical", "Root access keys exist", "AccountAccessKeysPresent > 0",
               "Root keys can authorize highly privileged operations without a console sign-in.",
               "Move workloads to roles, verify dependencies and remove root access keys.")
    if data.get("console") and data.get("mfa") is False:
        yield ("IAM-03", "High", "Console user lacks MFA", "Login profile present, no registered MFA device.",
               "A stolen password could allow console access.",
               "Register MFA and require it for console access, or move sign-in to IAM Identity Center.")
    for name, doc in data.get("policies", []):
        for n, statement in enumerate(items(doc.get("Statement", [])), 1):
            if statement.get("Effect") != "Allow" or "*" not in items(statement.get("Resource")):
                continue
            actions = [a for a in items(statement.get("Action", [])) if a == "*" or a.endswith(":*")]
            if not actions:
                continue
            conditional = bool(statement.get("Condition"))
            level = "Critical" if "*" in actions else "High"
            if conditional:
                level = "High" if level == "Critical" else "Medium"
            yield ("IAM-04", level, "Wildcard IAM permissions",
                   f"{name}, statement {n}: Allow {', '.join(actions)} on *"
                   + (" with conditions" if conditional else " without conditions"),
                   "This statement grants broad permissions. Other controls may limit effective access.",
                   "Review actual usage and narrow actions and resources. Check conditions, boundaries and explicit denies.")


def ec2_checks(data):
    sensitive = {22, 3389, 1433, 3306, 5432, 6379, 27017, 9200}
    for rule in data.get("ingress", []):
        sources = {r["CidrIp"] for r in rule.get("IpRanges", [])}
        sources.update(r["CidrIpv6"] for r in rule.get("Ipv6Ranges", []))
        public = sources & {"0.0.0.0/0", "::/0"}
        proto = rule["IpProtocol"]
        if not public or proto not in ("-1", "tcp", "6", "udp", "17"):
            continue
        start, end = rule.get("FromPort", 0), rule.get("ToPort", 65535)
        ports = sorted(p for p in sensitive if start <= p <= end)
        all_ports = proto == "-1" or (start == 0 and end == 65535)
        if not ports and not all_ports:
            continue
        title = "All ports open to the internet" if all_ports else "Unrestricted ingress on " + ", ".join(map(str, ports))
        protocol = "all protocols" if proto == "-1" else f"{proto} {start}–{end}"
        yield ("EC2-01", "Critical" if all_ports else "High", title,
               f"{protocol} from {', '.join(sorted(public))}",
               "The security group allows unrestricted sources. Actual reachability depends on routing and other controls.",
               "Remove public CIDRs from this rule. Use trusted security groups, private networks or Session Manager.")
    if data.get("metadata") == "optional":
        yield ("EC2-02", "Medium", "IMDSv2 is optional", "Metadata endpoint enabled, HttpTokens = optional.",
               "Applications can retrieve instance metadata without a session token.",
               "Confirm client compatibility, then set the instance metadata option HttpTokens to required.")
    if data.get("encrypted") is False:
        yield ("EC2-03", "Medium", "Unencrypted EBS volume", "Encrypted = false",
               "Volume data and its snapshots lack EBS encryption at rest.",
               "Create an encrypted snapshot copy, restore and validate a replacement volume, then enable default encryption.")


CHECKS = {"S3": bucket_checks, "IAM": identity_checks, "EC2": ec2_checks}


def evaluate(inventory, mode):
    findings = []
    counts = Counter()
    for service, resource, data in inventory["resources"]:
        counts[service] += 1
        for code, severity, title, evidence, risk, remediation in CHECKS[service](data):
            findings.append(dict(code=code, service=service, resource=resource, severity=severity,
                                 title=title, evidence=evidence, risk=risk, remediation=remediation))
    findings.sort(key=lambda f: (LEVELS.index(f["severity"]), f["code"], f["resource"]))
    totals = Counter(f["severity"] for f in findings)
    return dict(id=uuid4().hex, mode=mode, account=inventory["account"], region=inventory["region"],
                timestamp=datetime.now(timezone.utc).isoformat(), warnings=inventory["warnings"],
                counts={s: counts[s] for s in SERVICES},
                severity={s: totals[s] for s in LEVELS}, findings=findings)
