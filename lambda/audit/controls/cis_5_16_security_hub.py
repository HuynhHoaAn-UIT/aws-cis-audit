"""CIS v7 5.16: Security Hub enabled in the audited region."""

CONTROL_ID = "5.16"


def check(resource):
    identifier = resource.get("region", "(unknown region)")
    if not resource.get("region") or "hub" not in resource:
        return CONTROL_ID, "ERROR", identifier, "Missing region or Hub inventory evidence"
    hub = resource.get("hub")
    if hub is None:
        return CONTROL_ID, "FAIL", identifier, "Security Hub is not enabled in this region"
    if not isinstance(hub, dict) or not hub.get("HubArn"):
        return CONTROL_ID, "ERROR", identifier, "Missing HubArn evidence"
    return CONTROL_ID, "PASS", identifier, f"HubArn={hub['HubArn']}; regional scope only"
