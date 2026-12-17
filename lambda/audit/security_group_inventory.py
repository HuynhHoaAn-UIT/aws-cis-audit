"""Shared regional VPC, security group, rule and optional ENI inventory."""
import re
from collections import defaultdict


def ec2_id(value, kind):
    return isinstance(value, str) and bool(re.fullmatch(fr"{kind}-(?:[0-9a-f]{{8}}|[0-9a-f]{{17}})", value))


def collect(inventory, enabled, catalogue):
    resource = {"scope": inventory.scope, "gaps": list(inventory.gaps), "regional": {}}
    ports, complete = {22, 3389}, False
    if catalogue:
        try:
            additional = {int(port.strip()) for port in catalogue.split(",")}
            if not all(1 <= port <= 65535 for port in additional):
                raise ValueError()
            ports.update(additional)
            complete = True
        except ValueError:
            resource["catalogue_error"] = "AUDIT_MANAGEMENT_PORTS is not a valid comma-separated port list"
    resource.update(admin_ports=sorted(ports), catalogue_complete=complete)
    for region in inventory.scope["regions"]:
        gaps, membership_gaps = [], []
        view = {"gaps": gaps, "membership_gaps": membership_gaps}
        resource["regional"][region] = view
        for key, method, items in (("vpcs", "describe_vpcs", "Vpcs"),
                                   ("groups", "describe_security_groups", "SecurityGroups"),
                                   ("rules", "describe_security_group_rules", "SecurityGroupRules")):
            view[key] = list(inventory.pages(gaps, "ec2", method, region, items, MaxResults=100))
        view["interfaces"] = []
        if "6.5" in enabled:
            view["interfaces"] = list(inventory.pages(membership_gaps, "ec2", "describe_network_interfaces", region,
                "NetworkInterfaces", MaxResults=100, IncludeManagedResources=True))
    return resource


def validate_view(resource, region, view, gaps):
    account = resource["scope"].get("account")
    groups, vpcs, rule_ids = {}, {}, set()
    for vpc in view["vpcs"]:
        vpc_id = vpc.get("VpcId")
        if not ec2_id(vpc_id, "vpc") or vpc_id in vpcs or vpc.get("OwnerId") != account:
            gaps.append(f"{region}: invalid, duplicate or out-of-account VPC")
            continue
        vpcs[vpc_id] = vpc
    for group in view["groups"]:
        group_id = group.get("GroupId")
        if (not ec2_id(group_id, "sg") or group_id in groups
                or group.get("OwnerId") != account or not isinstance(group.get("GroupName"), str)):
            gaps.append(f"{region}: invalid, duplicate or out-of-account security group")
            continue
        vpc_id = group.get("VpcId")
        if not ec2_id(vpc_id, "vpc") or vpc_id not in vpcs:
            gaps.append(f"{region} {group_id}: security group VPC absent from verified inventory")
        groups[group_id] = group
    rules = defaultdict(list)
    for row in view["rules"]:
        rule_id, group_id = row.get("SecurityGroupRuleId"), row.get("GroupId")
        if (not ec2_id(rule_id, "sgr") or rule_id in rule_ids or not isinstance(group_id, str) or group_id not in groups
                or row.get("GroupOwnerId", account) != account or type(row.get("IsEgress")) is not bool):
            gaps.append(f"{region}: rule with invalid, duplicate or out-of-scope identity")
            continue
        expected = f"arn:{resource['scope'].get('partition')}:ec2:{region}:{account}:security-group-rule/{rule_id}"
        if row.get("SecurityGroupRuleArn", expected) != expected:
            gaps.append(f"{region} {rule_id}: rule ARN differs from verified scope")
            continue
        rule_ids.add(rule_id)
        rules[group_id].append(row)
    return vpcs, groups, rules


def permissions(group, direction, gaps, label):
    key = "IpPermissionsEgress" if direction == "egress" else "IpPermissions"
    rules = group.get(key)
    if not isinstance(rules, list) or any(not isinstance(row, dict) for row in rules):
        gaps.append(f"{label}: {key} missing or invalid")
        return [row for row in rules if isinstance(row, dict)] if isinstance(rules, list) else []
    return rules
