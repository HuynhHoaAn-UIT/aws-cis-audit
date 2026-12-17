"""Verify and revoke exact rules on one owned security group."""
from collections import Counter
from hashlib import sha256
from ipaddress import IPv4Network, IPv6Network
import json
import re

from safety import UnsafeState, allowed_resources, attempt, blocked, prepare
from security_group_inventory import ec2_id


SOURCES = (
    ("IpRanges", "CidrIp", "CidrIpv4"),
    ("Ipv6Ranges", "CidrIpv6", "CidrIpv6"),
    ("PrefixListIds", "PrefixListId", "PrefixListId"),
    ("UserIdGroupPairs", "GroupId", "ReferencedGroupInfo"),
)
PROTOCOLS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}
OPERATIONS = {"ingress": "RevokeSecurityGroupIngress", "egress": "RevokeSecurityGroupEgress"}


def fingerprint(mapping):
    fields = dict(mapping)
    if isinstance(fields.get("Tags"), list):
        fields["Tags"] = sorted(fields["Tags"], key=lambda tag: json.dumps(tag, sort_keys=True))
    return sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def source_value(kind, value):
    try:
        if kind == "CidrIpv4" and isinstance(value, str) and "/" in value:
            return str(IPv4Network(value))
        if kind == "CidrIpv6" and isinstance(value, str) and "/" in value:
            return str(IPv6Network(value))
        if kind == "PrefixListId" and ec2_id(value, "pl"):
            return value
        if kind == "ReferencedGroupInfo" and ec2_id(value, "sg"):
            return value
    except ValueError as exc:
        raise UnsafeState(f"Malformed {kind} on security group rule") from exc
    raise UnsafeState(f"Malformed {kind} on security group rule")


def signature(direction, row, kind, value):
    protocol = row.get("IpProtocol")
    if not isinstance(protocol, str) or not re.fullmatch(r"(?:-1|[a-zA-Z][a-zA-Z0-9]*|\d{1,3})", protocol):
        raise UnsafeState("Security group rule has an invalid protocol")
    protocol = PROTOCOLS.get(protocol.lower(), protocol.lower())
    first, last = (None, None) if protocol == "-1" else (row.get("FromPort"), row.get("ToPort"))
    if any(port is not None and type(port) is not int for port in (first, last)):
        raise UnsafeState("Security group rule has invalid port fields")
    if protocol in {"tcp", "udp"} and (first is None or last is None or not 0 <= first <= last <= 65535):
        raise UnsafeState("Security group rule has an invalid TCP/UDP port range")
    return direction, protocol, first, last, kind, source_value(kind, value)


def grouped_rules(group):
    counts = Counter()
    for direction, key in (("ingress", "IpPermissions"), ("egress", "IpPermissionsEgress")):
        permissions = group.get(key)
        if not isinstance(permissions, list) or any(not isinstance(row, dict) for row in permissions):
            raise UnsafeState(f"Security group {direction} permissions unavailable")
        for row in permissions:
            sources = []
            for collection, field, kind in SOURCES:
                values = row.get(collection, [])
                if not isinstance(values, list) or any(not isinstance(value, dict) for value in values):
                    raise UnsafeState(f"Invalid {collection} on grouped security rule")
                sources.extend(signature(direction, row, kind, value.get(field)) for value in values)
            if not sources:
                raise UnsafeState("Grouped security rule has no source")
            counts.update(sources)
    return counts


def rule_inventory(rows, group, target):
    grouped = grouped_rules(group)
    rules, observed = {}, Counter()
    for row in rows:
        rule_id = row.get("SecurityGroupRuleId")
        if (not ec2_id(rule_id, "sgr") or rule_id in rules or row.get("GroupId") != target.resource_id
                or row.get("GroupOwnerId") != target.account or type(row.get("IsEgress")) is not bool):
            raise UnsafeState("Rule ID, direction or ownership could not be verified")
        arn = target.arn.rsplit("/", 1)[0].replace(":security-group", ":security-group-rule") + "/" + rule_id
        if row.get("SecurityGroupRuleArn", arn) != arn:
            raise UnsafeState("Rule ARN does not match the verified security group scope")
        sources = [kind for _, _, kind in SOURCES if kind in row]
        if len(sources) != 1:
            raise UnsafeState("Rule source is missing or ambiguous")
        kind = sources[0]
        value = row[kind]
        if kind == "ReferencedGroupInfo":
            value = value.get("GroupId") if isinstance(value, dict) else None
        key = signature("egress" if row["IsEgress"] else "ingress", row, kind, value)
        observed[key] += 1
        direction, protocol, first, last, kind, value = key
        rules[rule_id] = {"direction": direction, "protocol": protocol, "from_port": first, "to_port": last,
                          "source_type": kind, "source": value, "fingerprint": fingerprint(row)}
    if grouped != observed:
        raise UnsafeState("Grouped permission and exact-rule inventories differ")
    return rules


def read_state(calls, target, *, default_only):
    region, group_id = target.region, target.resource_id
    group_filter = [{"Name": "group-id", "Values": [group_id]}]
    groups = calls.ec2_pages("describe_security_groups", "SecurityGroups", region, Filters=group_filter)
    group = groups[0] if len(groups) == 1 else {}
    name, vpc_id = group.get("GroupName"), group.get("VpcId")
    if (group.get("GroupId") != group_id or group.get("OwnerId") != target.account or not ec2_id(vpc_id, "vpc")
            or not isinstance(name, str) or not name or group.get("SecurityGroupArn", target.arn) != target.arn):
        raise UnsafeState("Security group not found or group identity, VPC or ownership could not be verified")
    if default_only and name != "default":
        raise UnsafeState("CIS 6.5 target is not the default security group")
    vpcs = calls.ec2_pages("describe_vpcs", "Vpcs", region, Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])
    if (len(vpcs) != 1 or vpcs[0].get("VpcId") != vpc_id or vpcs[0].get("OwnerId") != target.account
            or vpcs[0].get("State") != "available"):
        raise UnsafeState("VPC identity, availability or ownership could not be verified")
    rows = calls.ec2_pages("describe_security_group_rules", "SecurityGroupRules", region, Filters=group_filter)
    rules = rule_inventory(rows, group, target)
    interfaces = calls.ec2_pages("describe_network_interfaces", "NetworkInterfaces", region,
                                 Filters=group_filter, IncludeManagedResources=True)
    members = set()
    for row in interfaces:
        eni, attachments = row.get("NetworkInterfaceId"), row.get("Groups")
        if (not ec2_id(eni, "eni") or eni in members or not isinstance(attachments, list)
                or any(not isinstance(item, dict) or not ec2_id(item.get("GroupId"), "sg") for item in attachments)
                or not any(item["GroupId"] == group_id for item in attachments)):
            raise UnsafeState("ENI membership could not be verified")
        members.add(eni)
    return {"group_id": group_id, "group_name": name, "vpc_id": vpc_id, "owner_account": target.account,
            "rules": rules, "member_eni_ids": sorted(members),
            "group_fingerprint": fingerprint({key: value for key, value in group.items()
                                              if key not in {"IpPermissions", "IpPermissionsEgress"}}),
            "vpc_fingerprint": fingerprint(vpcs[0])}


def acknowledged(response, action, target):
    if response.get("Return") is not True or response.get("UnknownIpPermissions", []) != []:
        return False
    if "RevokedSecurityGroupRules" not in response:
        return True
    observed = response["RevokedSecurityGroupRules"]
    return (isinstance(observed, list) and len(observed) == len(action["rule_ids"])
            and all(isinstance(row, dict) and isinstance(row.get("SecurityGroupRuleId"), str)
                    and row.get("GroupId", target.resource_id) == target.resource_id
                    and row.get("IsEgress", action["direction"] == "egress") is (action["direction"] == "egress")
                    for row in observed)
            and {row["SecurityGroupRuleId"] for row in observed} == set(action["rule_ids"]))


def run(calls, target, options, result, select_rules, *, default_only=False):
    def read():
        return read_state(calls, target, default_only=default_only)

    try:
        before = read()
        result["before"] = before
        selected, reason = select_rules(before, options, target, result)
        violation = bool(selected)
        findings = {"status": "FAIL" if violation else "PASS", "reason": reason if violation else None,
                    "rule_ids": sorted(selected)}
        plan = [{"operation": OPERATIONS[direction], "direction": direction, "rule_ids": ids}
                for direction in OPERATIONS
                if (ids := sorted(key for key in selected if before["rules"][key]["direction"] == direction))]
        preserved = {key: row for key, row in before["rules"].items() if key not in selected}
        expected = {**before, "rules": preserved, "member_eni_ids": [] if violation else before["member_eni_ids"]}
        result.update(finding=findings, planned_actions=plan, expected=expected)
        if violation and result["mode"] != "audit-only" and before["member_eni_ids"]:
            raise UnsafeState("Security group has attached network interfaces")
        if violation and result["mode"] != "audit-only" and not default_only:
            # An allowlist alone does not attest to the management access review.
            if not options.get("AUDIT_MANAGEMENT_PORTS"):
                raise UnsafeState("Management port catalogue requires an explicit reviewed value")
            reviewed = allowed_resources("6.4", "REMEDIATION_64_ACCESS_REVIEW_ARNS", options, target)
            if target not in reviewed:
                raise UnsafeState("Management access safety review is missing for this group")
        if not prepare(result, before, expected, findings, plan):
            return
    except UnsafeState as exc:
        blocked(result, str(exc))
        return

    anticipated = dict(before["rules"])
    failure = None
    for action in plan:
        try:
            current = read()
            if current["member_eni_ids"]:
                raise UnsafeState("ENI appeared before a security group write")
            if current != {**before, "rules": anticipated}:
                raise UnsafeState("Security group, VPC or rule state changed before write")
            calls.write_budget()
        except UnsafeState as exc:
            failure = str(exc)
            blocked(result, failure)
            break
        direction = action["direction"]
        response = attempt(calls, result, "ec2", f"revoke_security_group_{direction}", target.region, action,
                           GroupId=target.resource_id, SecurityGroupRuleIds=action["rule_ids"])
        executed = result["executed_actions"][-1]
        if response is None or not acknowledged(response, action, target):
            failure = executed["error"] or "AWS response did not confirm the requested rule IDs"
            executed.update(outcome="UNCONFIRMED", error=failure)
            break
        for rule_id in action["rule_ids"]:
            del anticipated[rule_id]

    if not result["executed_actions"]:
        return
    try:
        after = read()
        result["after"] = after
        remaining = sorted(set(selected) & after["rules"].keys())
        removed = sorted(set(selected) - after["rules"].keys())
        observed_preserved = {key: row for key, row in after["rules"].items() if key not in selected}
        drifted = sorted(key for key in preserved.keys() | observed_preserved.keys()
                         if preserved.get(key) != observed_preserved.get(key))
        same_identity = all(after[key] == before[key] for key in ("group_fingerprint", "vpc_fingerprint"))
        attempted_ids = {rule_id for action in result["executed_actions"] for rule_id in action["rule_ids"]}
        if after == expected:
            completed = set(selected) == attempted_ids and result["safety_gate"]["status"] == "PASSED"
            result.update(status="REMEDIATED" if completed else "PARTIAL", error=None if completed else failure,
                          reaudit={"status": "PASS", "reason": None if completed else
                                   "Desired state observed after some planned actions were blocked",
                                   "remaining_rule_ids": []})
        elif drifted or not same_identity or (not remaining and after["member_eni_ids"]):
            reason = "Preserved rules, resource identity or ENI state could not be verified"
            result.update(status="PARTIAL" if removed else "NOT_VERIFIED", error=failure or reason,
                          reaudit={"status": "NOT_VERIFIED", "reason": reason,
                                   "remaining_rule_ids": sorted(after["rules"]) if default_only else remaining,
                                   "unexpected_rule_ids": drifted})
        else:
            reason = "Target rule IDs still present"
            result.update(status="PARTIAL" if removed else "FAILED", error=failure or reason,
                          reaudit={"status": "FAIL", "reason": reason, "remaining_rule_ids": remaining})
    except UnsafeState as exc:
        result.update(status="NOT_VERIFIED", error=str(exc),
                      reaudit={"status": "NOT_VERIFIED", "reason": str(exc)})
