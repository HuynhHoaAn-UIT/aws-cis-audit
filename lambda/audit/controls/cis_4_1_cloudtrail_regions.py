"""CIS 4.1 (Manual L1). Evidence of CloudTrail coverage in enabled Regions."""
from audit_inventory import audit_result
from trail_inventory import trail_evidence


CONTROL_ID = "4.1"
TRAIL_FLAGS = ("multi_region", "global_events", "logging", "all_management_reads_and_writes")


def check(resource):
    gaps = list(resource["gaps"])
    observations, eligible = [], []
    for arn, item in resource["trails"].items():
        row = trail_evidence(arn, item)
        flags = [row[key] for key in TRAIL_FLAGS]
        gaps.extend(item["detail_gaps"])
        missing_regions = sorted(set(resource["scope"]["regions"]) - set(item["seen_regions"]))
        row["missing_regions"] = missing_regions
        if all(flag is True for flag in flags):
            if missing_regions:
                gaps.append(f"{arn}: qualifying trail not visible in {', '.join(missing_regions)}")
            else:
                eligible.append(arn)
        elif any(type(flag) is not bool for flag in flags) and not any(flag is False for flag in flags):
            gaps.append(f"{arn}: trail settings, logging status or selectors unavailable")
        observations.append(row)
    findings = []
    if not eligible and not gaps:
        findings.append({"reason": "No active multi-Region trail with global events and all management reads/writes",
                         "resources_reviewed": [row["resource"] for row in observations]})
    return audit_result(CONTROL_ID, resource,
        "Active multi-Region trail captures global service events and all management reads/writes. Reviewer verifies delivery.",
        "Review all enabled Regions, correct trail settings and verify log delivery with approved evidence.",
        {"trails": observations, "qualifying_trails": eligible, "delivery_review": "pending"}, findings, gaps, manual=True)
