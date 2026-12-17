"""CIS 6.5 (Automated L2). All VPC default groups restrict ingress and egress."""
from collections import Counter, defaultdict

from audit_inventory import audit_result
from security_group_inventory import ec2_id, permissions, validate_view


CONTROL_ID = "6.5"


def interface_membership(interfaces, region, gaps):
    members, seen = defaultdict(set), set()
    for interface in interfaces:
        eni, attached = interface.get("NetworkInterfaceId"), interface.get("Groups")
        if (not ec2_id(eni, "eni") or eni in seen or not isinstance(attached, list) or not attached
                or any(not isinstance(row, dict) or not ec2_id(row.get("GroupId"), "sg") for row in attached)):
            gaps.append(f"{region}: malformed or duplicate ENI membership")
            continue
        seen.add(eni)
        for group in attached:
            members[group["GroupId"]].add(eni)
    return members


def summarize_permissions(permissions_list, group_id, gaps, label):
    count, self_reference = 0, False
    for permission in permissions_list:
        for field in ("UserIdGroupPairs", "IpRanges", "Ipv6Ranges", "PrefixListIds"):
            sources = permission.get(field, [])
            if not isinstance(sources, list) or any(not isinstance(row, dict) for row in sources):
                gaps.append(f"{label}: malformed {field}")
                continue
            count += len(sources)
            if field == "UserIdGroupPairs":
                self_reference |= any(row.get("GroupId") == group_id for row in sources)
    return count, self_reference


def check(resource):
    gaps, observations, findings = list(resource["gaps"]), [], []
    for region, view in resource["regional"].items():
        gaps.extend(view["gaps"])
        vpcs, groups, rules = validate_view(resource, region, view, gaps)
        defaults = {group_id: group for group_id, group in groups.items() if group["GroupName"] == "default"}
        counts = Counter(group["VpcId"] for group in defaults.values() if isinstance(group.get("VpcId"), str))
        for vpc_id in vpcs:
            if counts[vpc_id] != 1:
                gaps.append(f"{region} {vpc_id}: expected exactly one default security group, found {counts[vpc_id]}")
        eni_gaps = list(view["membership_gaps"])
        members = interface_membership(view["interfaces"], region, eni_gaps)
        gaps.extend(eni_gaps)
        for group_id, group in defaults.items():
            label = f"{region} {group_id}"
            vpc_id = group.get("VpcId")
            vpc = vpcs.get(vpc_id, {}) if isinstance(vpc_id, str) else {}
            row = {"resource": group_id, "region": region, "vpc": vpc_id,
                   "default_vpc": vpc.get("IsDefault"),
                   "member_eni_ids": sorted(members[group_id]), "membership_complete": not eni_gaps,
                   "self_reference": False}
            any_traffic = False
            for direction in ("ingress", "egress"):
                grouped = permissions(group, direction, gaps, label)
                flat = [rule for rule in rules[group_id] if rule["IsEgress"] == (direction == "egress")]
                any_traffic |= bool(grouped or flat)
                source_count, self_reference = summarize_permissions(grouped, group_id, gaps, label)
                row[direction] = {"permission_entries": len(grouped),
                                  "grouped_sources": source_count,
                                  "rule_ids": sorted(rule["SecurityGroupRuleId"] for rule in flat)}
                row["self_reference"] |= self_reference or any(
                    isinstance(rule.get("ReferencedGroupInfo"), dict)
                    and rule["ReferencedGroupInfo"].get("GroupId") == group_id for rule in flat)
                if source_count != len(flat):
                    gaps.append(f"{label}: grouped and per-rule {direction} inventories disagree")
            observations.append(row)
            if any_traffic:
                findings.append({**row, "reason": "Default security group contains ingress or egress rules"})
    return audit_result(CONTROL_ID, resource, "Every VPC default security group has zero inbound and outbound rules.",
        "Identify attached workloads, plan migration to workload-specific groups, then review removal of every default group rule.",
        {"default_groups": observations}, findings, gaps, manual=not observations)
