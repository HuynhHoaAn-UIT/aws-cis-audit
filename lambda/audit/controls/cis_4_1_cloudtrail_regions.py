"""CIS 4.1 (Manual L1). Evidence of CloudTrail coverage in enabled Regions."""
from audit_inventory import audit_result
from trail_inventory import trail_evidence


CONTROL_ID = "4.1"
TRAIL_FLAGS = ("multi_region", "logging", "all_management_reads_and_writes")


def check(resource):
    gaps = list(resource.get("inventory_gaps", resource["gaps"]))
    trail_gaps = list(resource.get("trail_lookup_gaps", []))
    observations, eligible = [], []
    for arn, item in resource["trails"].items():
        row = trail_evidence(arn, item)
        flags = [row[key] for key in TRAIL_FLAGS]
        trail_gaps.extend(f"{arn}: {gap}" for gap in item["detail_gaps"])
        missing_regions = sorted(set(resource["scope"]["regions"]) - set(item["seen_regions"]))
        row["missing_regions"] = missing_regions
        if all(flag is True for flag in flags):
            if missing_regions:
                trail_gaps.append(f"{arn}: qualifying trail not visible in {', '.join(missing_regions)}")
            else:
                eligible.append(arn)
        elif any(type(flag) is not bool for flag in flags) and not any(flag is False for flag in flags):
            trail_gaps.append(f"{arn}: trail settings, logging status or selectors unavailable")
        observations.append(row)
    if not eligible:
        gaps.extend(trail_gaps)
    findings = []
    if not eligible and not gaps:
        findings.append({"reason": "No active multi-Region trail with all management reads/writes",
                         "resources_reviewed": [row["resource"] for row in observations]})
    return audit_result(CONTROL_ID, resource,
        "An active multi-Region trail captures all management reads/writes.",
        "Review enabled Regions, turn on logging and configure management events for all reads and writes.",
        {"trails": observations, "qualifying_trails": eligible,
         "supplemental_trail_gaps": sorted(set(trail_gaps)) if eligible else []}, findings, gaps, manual=True)
