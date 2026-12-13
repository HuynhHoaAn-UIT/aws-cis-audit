"""CIS 4.10 (Manual L1). Evidence of HTTP(S) frontend access logging."""
from audit_inventory import audit_result


CONTROL_ID = "4.10"


def check(resource):
    gaps, findings = list(resource["gaps"]), []
    frontends = resource["frontends"]
    protected_frontends = {(row["resource"], row["service"], row["region"]) for row in frontends
                           if row.get("logging") is True and row.get("required_fields_present") is not False
                           and row.get("destination_protection") == "protected"}
    for row in frontends:
        if row.get("applicability") == "review":
            continue
        key = row["resource"], row["service"], row["region"]
        reason = None
        if row.get("destination_protection") == "public":
            reason = "Log destination has a public bucket policy"
        elif key in protected_frontends:
            continue
        elif row.get("logging") is False:
            reason = "Access logging is disabled or missing"
        elif row.get("logging") is True and row.get("required_fields_present") is False:
            reason = "Required HTTP request fields are missing"
        elif row.get("logging") is True and row.get("destination_protection") == "missing":
            reason = "Configured access log destination was not found"
        if reason:
            findings.append({**row, "reason": reason})
    if gaps:
        inventory = "incomplete"
    elif frontends:
        inventory = "observed frontend configuration"
    else:
        inventory = "no applicable frontends in completed inventory"
    observations = {"frontends": frontends, "inventory": inventory,
                    "classic_elb_in_scope": resource.get("classic_elb_in_scope", True),
                    "delivery_and_request_correlation": "pending reviewer"}
    return audit_result(CONTROL_ID, resource,
        "All in-scope HTTP(S) frontends log required request fields to protected S3 or CloudWatch Logs destinations.",
        "Enable service access logs, protect each destination and correlate approved sample requests with delivered records.",
        observations, findings, gaps, manual=True)
