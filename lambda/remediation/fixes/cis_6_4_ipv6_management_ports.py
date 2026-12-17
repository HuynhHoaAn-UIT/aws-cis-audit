"""Remove only exact unrestricted IPv6 management ingress rules."""
from controls.cis_6_4_ipv6_management_ports import port_match
from fixes.network import run
from safety import UnsafeState


def selected_rules(before, options, target, result):
    ports = {22, 3389}
    configured = options.get("AUDIT_MANAGEMENT_PORTS", "")
    if configured:
        try:
            additional = {int(port.strip()) for port in configured.split(",")}
        except ValueError as exc:
            raise UnsafeState("AUDIT_MANAGEMENT_PORTS contains invalid ports") from exc
        if not all(1 <= port <= 65535 for port in additional):
            raise UnsafeState("AUDIT_MANAGEMENT_PORTS contains invalid ports")
        ports.update(additional)
    result["management_ports"] = sorted(ports)
    matches = {}
    for rule_id, rule in before["rules"].items():
        if (rule["direction"], rule["source_type"], rule["source"]) != ("ingress", "CidrIpv6", "::/0"):
            continue
        affected, error = port_match(rule["protocol"], rule["from_port"], rule["to_port"], sorted(ports), bool(configured))
        if error:
            raise UnsafeState(f"{rule_id}: {error}")
        if affected:
            matches[rule_id] = affected
    if matches:
        result["affected_management_ports"] = matches
    return matches, "Unrestricted IPv6 ingress includes management ports"


def apply(calls, target, options, result):
    run(calls, target, options, result, selected_rules)
