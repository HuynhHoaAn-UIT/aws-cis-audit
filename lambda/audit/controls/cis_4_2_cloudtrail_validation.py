"""CIS 4.2 (Automated L2). CloudTrail log file validation configuration."""
from audit_inventory import audit_result


CONTROL_ID = "4.2"


def check(resource):
    gaps = list(resource["gaps"])
    observations, findings = [], []
    for arn, item in resource["trails"].items():
        trail = item["trail"] or {}
        flag = trail.get("LogFileValidationEnabled")
        row = {"resource": arn, "region": trail.get("HomeRegion"), "LogFileValidationEnabled": flag}
        observations.append(row)
        if flag is False:
            findings.append({**row, "expected": True, "reason": "Log file validation is disabled"})
        elif flag is not True:
            gaps.append(f"{arn}: missing or malformed LogFileValidationEnabled")
    applicability = "applicable" if resource["trails"] else "unknown" if gaps else "not_applicable"
    return audit_result(CONTROL_ID, resource, "LogFileValidationEnabled=true on every trail in scope.",
        "Enable log file validation on each identified trail in its Home Region and re-audit.",
        {"trails": observations, "applicability": applicability, "digest_verification": "not performed"},
        findings, gaps, not_applicable=applicability == "not_applicable")
