"""AWS EC2 Security Scanner with IPv4, IPv6, and VPC route context.

Checks:
- EC2-01: Security groups allowing all traffic (-1 or 0-65535) from internet
- EC2-02: SSH port 22 exposed to internet (0.0.0.0/0 or ::/0)
- EC2-03: RDP port 3389 exposed to internet (0.0.0.0/0 or ::/0)
- EC2-04: Unrestricted inbound security group rules (broad port ranges)
- EC2-05: Publicly exposed database ports (1433, 1521, 3306, 5432, 6379, 9200, 9300, 27017, 50000)
- EC2-06: Unencrypted EBS volumes
- EC2-07: Unencrypted EBS snapshots
- EC2-08: Public EBS snapshots
- EC2-09: EC2 instances with public IP addresses
- EC2-10: EC2 instances allowing IMDSv1 (HttpTokens != required)
"""

from __future__ import annotations

from typing import Any

from app.scanners.base import CheckOutcome, ScanContext, paginate, record_api_error_finding, safe_call
from app.services.aws_client import AWSClientManager


DB_PORTS = {
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL/MariaDB",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    9300: "Elasticsearch Transport",
    27017: "MongoDB",
    50000: "DB2",
}


def _port_in_rule(rule: dict[str, Any], port: int) -> bool:
    proto = str(rule.get("IpProtocol", ""))
    if proto == "-1":
        return True
    from_p = rule.get("FromPort")
    to_p = rule.get("ToPort")
    if from_p is None or to_p is None:
        return True
    return int(from_p) <= port <= int(to_p)


def _internet_sources(rule: dict[str, Any]) -> list[str]:
    sources: list[str] = []
    for rng in rule.get("IpRanges", []):
        if rng.get("CidrIp") == "0.0.0.0/0":
            sources.append("0.0.0.0/0")
    for rng in rule.get("Ipv6Ranges", []):
        if rng.get("CidrIpv6") == "::/0":
            sources.append("::/0")
    return sources


def _public_subnet_ids(route_tables: list[dict[str, Any]]) -> set[str]:
    """Identify subnets whose associated route table routes 0.0.0.0/0 or ::/0 to an IGW."""
    pub_subnets: set[str] = set()
    for rt in route_tables:
        has_igw = any(
            str(r.get("GatewayId", "")).startswith("igw-")
            and (r.get("DestinationCidrBlock") == "0.0.0.0/0" or r.get("DestinationIpv6CidrBlock") == "::/0")
            for r in rt.get("Routes", [])
        )
        if has_igw:
            for assoc in rt.get("Associations", []):
                if assoc.get("SubnetId"):
                    pub_subnets.add(assoc["SubnetId"])
    return pub_subnets


def evaluate_ec2_region(
    ctx: ScanContext,
    region: str,
    security_groups: list[dict[str, Any]],
    instances: list[dict[str, Any]],
    volumes: list[dict[str, Any]],
    snapshots: list[dict[str, Any]],
    route_tables: list[dict[str, Any]] | None = None,
) -> None:
    """Evaluate all EC2 checks for a single AWS region."""
    public_subnets = _public_subnet_ids(route_tables or [])
    attached_sg_ids: set[str] = set()
    public_sg_ids: set[str] = set()

    for inst in instances:
        is_pub = bool(inst.get("PublicIpAddress")) or inst.get("SubnetId") in public_subnets
        for sg in inst.get("SecurityGroups", []):
            gid = sg.get("GroupId")
            if gid:
                attached_sg_ids.add(gid)
                if is_pub:
                    public_sg_ids.add(gid)

    # Security Groups
    for sg in security_groups:
        sg_id = sg["GroupId"]
        sg_name = sg.get("GroupName", sg_id)
        arn = f"arn:{ctx.partition}:ec2:{region}:{ctx.account_id}:security-group/{sg_id}"
        attached = sg_id in attached_sg_ids
        in_public_path = sg_id in public_sg_ids
        exposure = "internet_confirmed" if in_public_path else "internet_potential"
        confidence = "confirmed" if in_public_path else "potential"
        context_note = (
            "Attached to a publicly routed/IP instance."
            if in_public_path
            else ("Attached to private/internal instance(s); exposure depends on routing." if attached else "Unattached security group; potential exposure if attached later.")
        )

        ctx.add_resource(
            service="EC2",
            resource_type="SecurityGroup",
            resource_id=sg_id,
            resource_name=sg_name,
            region=region,
            arn=arn,
            metadata={"vpc_id": sg.get("VpcId"), "attached": attached, "in_public_path": in_public_path},
        )

        found_any_issue = False
        for rule in sg.get("IpPermissions", []):
            sources = _internet_sources(rule)
            if not sources:
                continue
            proto = str(rule.get("IpProtocol", ""))
            from_p = rule.get("FromPort")
            to_p = rule.get("ToPort")
            ev = {
                "security_group_id": sg_id,
                "protocol": proto,
                "from_port": from_p,
                "to_port": to_p,
                "sources": sources,
                "attached": attached,
                "in_public_path": in_public_path,
                "network_context": context_note,
            }

            # EC2-01: All traffic
            if proto == "-1" or (from_p == 0 and to_p == 65535):
                found_any_issue = True
                ctx.add_finding(
                    service="EC2", check_id="EC2-01",
                    resource_id=sg_id, resource_arn=arn, resource_name=sg_name,
                    resource_type="SecurityGroup", region=region,
                    title=f"Security group allows all traffic from {', '.join(sources)}",
                    description=f"Inbound rule permits unrestricted traffic across all ports/protocols. {context_note}",
                    severity="Critical" if in_public_path else "High",
                    outcome=CheckOutcome.FAIL,
                    exposure_type=exposure,
                    impact_category="lateral_movement",
                    exploitability="trivial" if in_public_path else "low_complexity",
                    confidence=confidence,
                    evidence=ev,
                    business_impact="Every listening network service on attached instances is exposed to automated scanning and exploitation.",
                    remediation="Replace the all-traffic rule with explicit least-privilege protocol, port, and CIDR/SG references.",
                )
                continue

            # EC2-02: SSH
            if _port_in_rule(rule, 22):
                found_any_issue = True
                ctx.add_finding(
                    service="EC2", check_id="EC2-02",
                    resource_id=sg_id, resource_arn=arn, resource_name=sg_name,
                    resource_type="SecurityGroup", region=region,
                    title=f"SSH (port 22) exposed to {', '.join(sources)}",
                    description=f"Security group exposes SSH to the internet. {context_note}",
                    severity="Critical" if in_public_path else "High",
                    outcome=CheckOutcome.FAIL,
                    exposure_type=exposure,
                    impact_category="account_takeover",
                    exploitability="trivial" if in_public_path else "moderate",
                    confidence=confidence,
                    evidence=ev,
                    business_impact="Exposed SSH invites brute-force attacks and exploitation of OpenSSH vulnerabilities.",
                    remediation="Restrict port 22 to corporate VPN CIDRs or migrate remote administration to AWS Systems Manager Session Manager.",
                )

            # EC2-03: RDP
            if _port_in_rule(rule, 3389):
                found_any_issue = True
                ctx.add_finding(
                    service="EC2", check_id="EC2-03",
                    resource_id=sg_id, resource_arn=arn, resource_name=sg_name,
                    resource_type="SecurityGroup", region=region,
                    title=f"RDP (port 3389) exposed to {', '.join(sources)}",
                    description=f"Security group exposes Windows RDP to the internet. {context_note}",
                    severity="Critical" if in_public_path else "High",
                    outcome=CheckOutcome.FAIL,
                    exposure_type=exposure,
                    impact_category="account_takeover",
                    exploitability="trivial" if in_public_path else "moderate",
                    confidence=confidence,
                    evidence=ev,
                    business_impact="Internet-exposed RDP is a leading ransomware and credential-stuffing entry vector.",
                    remediation="Remove 0.0.0.0/0 and ::/0 ingress on port 3389; use AWS Client VPN, bastion with MFA, or SSM Fleet Manager.",
                )

            # EC2-05: Database ports
            exposed_dbs = [f"{p} ({label})" for p, label in DB_PORTS.items() if _port_in_rule(rule, p)]
            if exposed_dbs:
                found_any_issue = True
                ctx.add_finding(
                    service="EC2", check_id="EC2-05",
                    resource_id=sg_id, resource_arn=arn, resource_name=sg_name,
                    resource_type="SecurityGroup", region=region,
                    title=f"Database port(s) exposed to {', '.join(sources)}: {', '.join(exposed_dbs)}",
                    description=f"Security group opens database port(s) to the public internet. {context_note}",
                    severity="Critical" if in_public_path else "High",
                    outcome=CheckOutcome.FAIL,
                    exposure_type=exposure,
                    impact_category="data_exposure",
                    exploitability="trivial" if in_public_path else "moderate",
                    confidence=confidence,
                    evidence={**ev, "exposed_database_ports": exposed_dbs},
                    business_impact="Direct exposure of database services risks unauthorized data extraction, deletion, or extortion.",
                    remediation="Restrict database ingress strictly to application tier security group IDs inside private subnets.",
                )

            # EC2-04: Broad unrestricted port ranges (excluding pure 80/443)
            if from_p is not None and to_p is not None and (int(to_p) - int(from_p)) >= 10:
                found_any_issue = True
                ctx.add_finding(
                    service="EC2", check_id="EC2-04",
                    resource_id=sg_id, resource_arn=arn, resource_name=sg_name,
                    resource_type="SecurityGroup", region=region,
                    title=f"Broad inbound port range ({from_p}-{to_p}) open to {', '.join(sources)}",
                    description=f"Security group allows wide range of inbound ports from the internet. {context_note}",
                    severity="High" if in_public_path else "Medium",
                    outcome=CheckOutcome.FAIL,
                    exposure_type=exposure,
                    impact_category="lateral_movement",
                    exploitability="low_complexity",
                    confidence=confidence,
                    evidence=ev,
                    business_impact="Overly broad firewall rules increase exposed attack surface.",
                    remediation="Narrow the port range to the exact ports required by the workload and restrict source CIDRs.",
                )

        if not found_any_issue:
            ctx.add_finding(
                service="EC2", check_id="EC2-01",
                resource_id=sg_id, resource_arn=arn, resource_name=sg_name,
                resource_type="SecurityGroup", region=region,
                title="Security group has no risky internet-facing ingress rules",
                description="No unrestricted all-traffic, SSH, RDP, database, or broad port range rules detected.",
                severity="Informational", outcome=CheckOutcome.PASS, exposure_type="none",
                evidence={"rules_checked": len(sg.get("IpPermissions", []))},
                business_impact="None.", remediation="No action needed.",
            )

    # EC2 Instances
    for inst in instances:
        inst_id = inst["InstanceId"]
        name = inst.get("Name") or inst_id
        arn = f"arn:{ctx.partition}:ec2:{region}:{ctx.account_id}:instance/{inst_id}"
        state = inst.get("State", "unknown")
        pub_ip = inst.get("PublicIpAddress")
        meta = inst.get("MetadataOptions") or {}
        http_endpoint = meta.get("HttpEndpoint", "enabled")
        http_tokens = meta.get("HttpTokens", "optional")

        ctx.add_resource(
            service="EC2", resource_type="EC2Instance",
            resource_id=inst_id, resource_name=name, region=region, arn=arn,
            metadata={"state": state, "public_ip": pub_ip, "imds_tokens": http_tokens},
        )

        # EC2-09: Public IP
        if pub_ip:
            is_running = state == "running"
            ctx.add_finding(
                service="EC2", check_id="EC2-09",
                resource_id=inst_id, resource_arn=arn, resource_name=name,
                resource_type="EC2Instance", region=region,
                title=f"EC2 instance has public IP address ({pub_ip})",
                description=f"Instance state is '{state}' with direct public IPv4 assignment.",
                severity="Medium" if is_running else "Low",
                outcome=CheckOutcome.FAIL,
                exposure_type="internet_potential",
                impact_category="lateral_movement",
                exploitability="moderate" if is_running else "limited",
                confidence="confirmed" if is_running else "potential",
                evidence={"public_ip": pub_ip, "state": state, "subnet_id": inst.get("SubnetId")},
                business_impact="Directly addressable instances enlarge the perimeter attack surface compared to private subnet workloads behind a load balancer.",
                remediation="Move internal compute instances to private subnets and expose only required web tiers via ALB/NLB.",
            )

        # EC2-10: IMDSv1
        imds_v1_allowed = http_endpoint == "enabled" and http_tokens != "required"
        ctx.add_finding(
            service="EC2", check_id="EC2-10",
            resource_id=inst_id, resource_arn=arn, resource_name=name,
            resource_type="EC2Instance", region=region,
            title=(
                "EC2 instance allows IMDSv1 (tokenless metadata requests)"
                if imds_v1_allowed
                else "EC2 instance enforces IMDSv2"
            ),
            description="IMDSv2 requires session-oriented tokens, mitigating SSRF credential theft attacks.",
            severity="High" if (imds_v1_allowed and pub_ip) else ("Medium" if imds_v1_allowed else "Informational"),
            outcome=CheckOutcome.FAIL if imds_v1_allowed else CheckOutcome.PASS,
            exposure_type="internet_potential" if (imds_v1_allowed and pub_ip) else ("internal" if imds_v1_allowed else "none"),
            impact_category="privilege_escalation" if imds_v1_allowed else "hardening",
            exploitability="low_complexity" if imds_v1_allowed else "limited",
            evidence={"metadata_options": meta, "state": state},
            business_impact="SSRF vulnerabilities on the instance can steal temporary IAM role credentials via IMDSv1.",
            remediation="Enforce IMDSv2 by setting HttpTokens='required' via modify-instance-metadata-options.",
        )

    # EBS Volumes
    for vol in volumes:
        vol_id = vol["VolumeId"]
        arn = f"arn:{ctx.partition}:ec2:{region}:{ctx.account_id}:volume/{vol_id}"
        encrypted = bool(vol.get("Encrypted", False))
        ctx.add_resource(
            service="EC2", resource_type="EBSVolume",
            resource_id=vol_id, resource_name=vol_id, region=region, arn=arn,
            metadata={"encrypted": encrypted, "size_gb": vol.get("Size"), "state": vol.get("State")},
        )
        ctx.add_finding(
            service="EC2", check_id="EC2-06",
            resource_id=vol_id, resource_arn=arn, resource_name=vol_id,
            resource_type="EBSVolume", region=region,
            title="EBS volume is encrypted" if encrypted else "EBS volume is unencrypted",
            description="Checks EBS volume encryption at rest.",
            severity="Informational" if encrypted else "Medium",
            outcome=CheckOutcome.PASS if encrypted else CheckOutcome.FAIL,
            exposure_type="none" if encrypted else "internal",
            impact_category="data_exposure" if not encrypted else "hardening",
            evidence={"encrypted": encrypted, "size_gb": vol.get("Size"), "state": vol.get("State")},
            business_impact="Unencrypted storage increases risk of data exposure and fails encryption-at-rest compliance requirements.",
            remediation="Enable EBS encryption by default per region and migrate data to encrypted replacement volumes.",
        )

    # EBS Snapshots
    for snap in snapshots:
        snap_id = snap["SnapshotId"]
        arn = f"arn:{ctx.partition}:ec2:{region}:{ctx.account_id}:snapshot/{snap_id}"
        encrypted = bool(snap.get("Encrypted", False))
        is_public = bool(snap.get("Public", False))
        ctx.add_resource(
            service="EC2", resource_type="EBSSnapshot",
            resource_id=snap_id, resource_name=snap_id, region=region, arn=arn,
            metadata={"encrypted": encrypted, "public": is_public},
        )
        if not encrypted:
            ctx.add_finding(
                service="EC2", check_id="EC2-07",
                resource_id=snap_id, resource_arn=arn, resource_name=snap_id,
                resource_type="EBSSnapshot", region=region,
                title="EBS snapshot is unencrypted",
                description="Snapshot lacks encryption at rest.",
                severity="Medium", outcome=CheckOutcome.FAIL,
                exposure_type="internal", impact_category="data_exposure",
                evidence={"encrypted": False, "description": snap.get("Description", "")},
                business_impact="Unencrypted snapshots risk leaking sensitive disk images if copied or shared.",
                remediation="Copy the snapshot with encryption enabled and delete the unencrypted copy.",
            )
        if is_public:
            ctx.add_finding(
                service="EC2", check_id="EC2-08",
                resource_id=snap_id, resource_arn=arn, resource_name=snap_id,
                resource_type="EBSSnapshot", region=region,
                title="EBS snapshot is shared publicly with all AWS accounts",
                description="createVolumePermission grants 'all' access to this snapshot.",
                severity="Critical", outcome=CheckOutcome.FAIL,
                exposure_type="internet_confirmed", impact_category="data_exposure",
                exploitability="trivial",
                evidence={"public": True, "encrypted": encrypted},
                business_impact="Any AWS account worldwide can mount and read the entire snapshot contents.",
                remediation="Remove the 'all' createVolumePermission immediately and rotate any secrets that may have resided on the volume.",
            )


def scan_ec2_live(ctx: ScanContext, client_manager: AWSClientManager) -> None:
    """Collect EC2 metadata across all requested regions with pagination."""
    for region in ctx.regions:
        ec2 = client_manager.client("ec2", region_name=region)

        ok_sg, sgs, sg_err, sg_msg = safe_call(
            ctx, "EC2", region, "describe_security_groups",
            lambda c=ec2: paginate(c, "describe_security_groups", "SecurityGroups"),
        )
        if not ok_sg:
            record_api_error_finding(
                ctx, service="EC2", check_id="EC2-01",
                resource_id=f"ec2-sg-{region}",
                resource_arn=f"arn:{ctx.partition}:ec2:{region}:{ctx.account_id}:security-group/*",
                resource_name=f"EC2 Security Groups ({region})",
                resource_type="SecurityGroup", region=region,
                operation="ec2:DescribeSecurityGroups",
                error_code=sg_err or "Error", error_message=sg_msg or "",
            )
            sgs = []

        ok_rt, route_tables, _, _ = safe_call(
            ctx, "EC2", region, "describe_route_tables",
            lambda c=ec2: paginate(c, "describe_route_tables", "RouteTables"),
        )
        route_tables = route_tables if ok_rt else []

        ok_inst, reservations, inst_err, inst_msg = safe_call(
            ctx, "EC2", region, "describe_instances",
            lambda c=ec2: paginate(
                c, "describe_instances", "Reservations",
                Filters=[{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}],
            ),
        )
        instances: list[dict[str, Any]] = []
        if ok_inst:
            for res in reservations:
                for inst in res.get("Instances", []):
                    name_tag = next((t["Value"] for t in inst.get("Tags", []) if t.get("Key") == "Name"), inst["InstanceId"])
                    instances.append(
                        {
                            "InstanceId": inst["InstanceId"],
                            "Name": name_tag,
                            "State": inst.get("State", {}).get("Name", "unknown"),
                            "SubnetId": inst.get("SubnetId"),
                            "VpcId": inst.get("VpcId"),
                            "PublicIpAddress": inst.get("PublicIpAddress"),
                            "SecurityGroups": inst.get("SecurityGroups", []),
                            "MetadataOptions": inst.get("MetadataOptions", {}),
                        }
                    )
        else:
            record_api_error_finding(
                ctx, service="EC2", check_id="EC2-10",
                resource_id=f"ec2-instances-{region}",
                resource_arn=f"arn:{ctx.partition}:ec2:{region}:{ctx.account_id}:instance/*",
                resource_name=f"EC2 Instances ({region})",
                resource_type="EC2Instance", region=region,
                operation="ec2:DescribeInstances",
                error_code=inst_err or "Error", error_message=inst_msg or "",
            )

        ok_vol, volumes, vol_err, vol_msg = safe_call(
            ctx, "EC2", region, "describe_volumes",
            lambda c=ec2: paginate(c, "describe_volumes", "Volumes"),
        )
        if not ok_vol:
            record_api_error_finding(
                ctx, service="EC2", check_id="EC2-06",
                resource_id=f"ec2-volumes-{region}",
                resource_arn=f"arn:{ctx.partition}:ec2:{region}:{ctx.account_id}:volume/*",
                resource_name=f"EBS Volumes ({region})",
                resource_type="EBSVolume", region=region,
                operation="ec2:DescribeVolumes",
                error_code=vol_err or "Error", error_message=vol_msg or "",
            )
            volumes = []

        ok_snap, raw_snaps, _, _ = safe_call(
            ctx, "EC2", region, "describe_snapshots",
            lambda c=ec2: paginate(c, "describe_snapshots", "Snapshots", OwnerIds=["self"]),
        )
        snapshots: list[dict[str, Any]] = []
        if ok_snap:
            for s in raw_snaps:
                is_pub = False
                ok_attr, attr_resp, _, _ = safe_call(
                    ctx, "EC2", region, f"describe_snapshot_attribute({s['SnapshotId']})",
                    lambda c=ec2, sid=s["SnapshotId"]: c.describe_snapshot_attribute(
                        SnapshotId=sid, Attribute="createVolumePermission"
                    ),
                )
                if ok_attr and attr_resp:
                    is_pub = any(p.get("Group") == "all" for p in attr_resp.get("CreateVolumePermissions", []))
                snapshots.append(
                    {
                        "SnapshotId": s["SnapshotId"],
                        "Encrypted": s.get("Encrypted", False),
                        "Public": is_pub,
                        "Description": s.get("Description", ""),
                    }
                )

        evaluate_ec2_region(ctx, region, sgs, instances, volumes, snapshots, route_tables)
