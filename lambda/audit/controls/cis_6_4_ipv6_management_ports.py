"""CIS 6.4 (Automated L1). Public IPv6 ingress to remote administration ports."""
from collections import Counter
from ipaddress import IPv6Network

from audit_inventory import audit_result
from security_group_inventory import permissions, validate_view


CONTROL_ID = "6.4"


def signature(row, cidr):
    protocol = str(row.get("IpProtocol")).lower()
    protocol = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}.get(protocol, protocol)
    first, last = row.get("FromPort"), row.get("ToPort")
    if type(first) not in (int, type(None)) or type(last) not in (int, type(None)):
        raise ValueError()
    return str(IPv6Network(cidr)), protocol, first, last


def port_match(protocol, first, last, ports, complete):
    if protocol == "-1":
        return ports, None
    if protocol in ("tcp", "udp"):
        if type(first) is not int or type(last) is not int or not 0 <= first <= last <= 65535:
            return [], "Invalid management port range"
        matched = [port for port in ports if first <= port <= last]
        return matched, None if matched or complete else "Management port catalogue is incomplete for unrestricted ingress"
    return [], None if protocol in ("icmp", "icmpv6") else "Unexpected protocol on unrestricted IPv6 ingress"


def check(resource):
    gaps, findings, reviewed, public_rules = list(resource["gaps"]), [], 0, 0
    ports, complete = resource["admin_ports"], resource["catalogue_complete"]
    if resource.get("catalogue_error"):
        gaps.append(resource["catalogue_error"])
    for region, view in resource["regional"].items():
        gaps.extend(view["gaps"])
        _, groups, rules = validate_view(resource, region, view, gaps)
        reviewed += len(groups)
        for group_id, group in groups.items():
            label = f"{region} {group_id}"
            grouped, flat = Counter(), Counter()
            for row in permissions(group, "ingress", gaps, label):
                ranges = row.get("Ipv6Ranges", [])
                if not isinstance(ranges, list):
                    gaps.append(f"{label}: malformed grouped IPv6 ranges")
                    continue
                for source in ranges:
                    try:
                        address = source["CidrIpv6"]
                        if not isinstance(address, str) or "/" not in address:
                            raise ValueError()
                        grouped[signature(row, address)] += 1
                    except (KeyError, ValueError, TypeError):
                        gaps.append(f"{label}: malformed grouped IPv6 rule")
            candidates = []
            for row in rules[group_id]:
                if row["IsEgress"] or "CidrIpv6" not in row:
                    continue
                try:
                    address = row["CidrIpv6"]
                    if not isinstance(address, str) or "/" not in address:
                        raise ValueError()
                    sig = signature(row, address)
                except (ValueError, TypeError):
                    gaps.append(f"{label}: malformed IPv6 rule {row['SecurityGroupRuleId']}")
                    continue
                flat[sig] += 1
                candidates.append((sig, row["SecurityGroupRuleId"]))
            if grouped != flat:
                gaps.append(f"{label}: grouped and per-rule IPv6 ingress inventories disagree")
                candidates.extend((sig, None) for sig in (grouped - flat).elements())
            for (cidr, protocol, first, last), rule_id in candidates:
                if cidr != "::/0":
                    continue
                public_rules += 1
                matched, error = port_match(protocol, first, last, ports, complete)
                if error:
                    gaps.append(f"{label} {rule_id or 'unknown rule'}: {error}")
                if matched:
                    findings.append({"resource": group_id, "region": region, "rule_id": rule_id, "cidr_ipv6": cidr,
                                     "direction": "ingress", "protocol": protocol, "from_port": first, "to_port": last,
                                     "management_ports": matched, "reason": "Public IPv6 ingress to a management port"})
    return audit_result(CONTROL_ID, resource,
        "No IPv6 ::/0 ingress reaches SSH, RDP or another declared administrative port.",
        "Review management access and restrict or remove the specific IPv6 ingress rule under a change approval.",
        {"security_groups_reviewed": reviewed, "public_ipv6_ingress_rules": public_rules,
         "management_ports": ports, "management_port_catalogue_complete": complete}, findings, gaps,
        manual=reviewed == 0)
