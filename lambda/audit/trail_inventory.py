"""Discover CloudTrail resources and read each trail once at its Home Region."""
import re


def trail_arn(value):
    if isinstance(value, str):
        return re.fullmatch(r"arn:([a-z0-9-]+):cloudtrail:([a-z0-9-]+):(\d{12}):trail/([^/]+)", value)
    return None


def collect(inventory, enabled):
    scope, gaps, trails = inventory.scope, list(inventory.gaps), {}
    for region in scope["regions"]:
        response = inventory.read(gaps, "cloudtrail", "describe_trails", region, includeShadowTrails=True)
        if response is None:
            continue
        rows = response.get("trailList")
        if not isinstance(rows, list):
            gaps.append(f"{region}: missing CloudTrail trailList")
            continue
        seen = set()
        for row in rows:
            arn = row.get("TrailARN") if isinstance(row, dict) else None
            parts = trail_arn(arn)
            if (not parts or parts[1] != scope["partition"] or row.get("HomeRegion") != parts[2]
                    or (parts[3] != scope["account"] and row.get("IsOrganizationTrail") is not True)):
                gaps.append(f"{region}: trail with invalid ARN, Home Region, partition or owner")
                continue
            if arn in seen:
                gaps.append(f"{region} {arn}: duplicate regional trail entry")
                continue
            seen.add(arn)
            trails.setdefault(arn, {"seen_regions": [], "trail": None, "detail_gaps": []})["seen_regions"].append(region)

    lookup_gaps = []
    for arn, item in trails.items():
        parts = trail_arn(arn)
        home = parts[2]
        if home not in scope["regions"]:
            lookup_gaps.append(f"{arn}: Home Region {home} outside selected scope")
            continue
        if home not in item["seen_regions"]:
            lookup_gaps.append(f"{arn}: Home Region inventory did not corroborate shadow trail")
        read_gaps = []
        response = inventory.read(read_gaps, "cloudtrail", "get_trail", home, Name=arn)
        lookup_gaps.extend(f"{arn}: {gap}" for gap in read_gaps)
        if response is None:
            continue
        data = response.get("Trail")
        if (not isinstance(data, dict) or data.get("TrailARN") != arn or data.get("HomeRegion") != home
                or (parts[3] != scope["account"] and data.get("IsOrganizationTrail") is not True)):
            lookup_gaps.append(f"{arn}: GetTrail returned mismatched identity, Home Region or owner")
            continue
        item["trail"] = data
        if {"4.1", "5.5"} & enabled:
            details = item["detail_gaps"]
            item["status"] = inventory.read(details, "cloudtrail", "get_trail_status", home, Name=arn)
            item["selectors"] = inventory.read(details, "cloudtrail", "get_event_selectors", home, TrailName=arn)
            if item["selectors"] and item["selectors"].get("TrailARN", arn) != arn:
                item["selectors"] = None
                details.append(f"{arn}: GetEventSelectors returned a different ARN")
    return {"scope": scope, "gaps": gaps + lookup_gaps, "inventory_gaps": gaps,
            "trail_lookup_gaps": lookup_gaps, "trails": trails}


def all_management(selectors):
    """True for an unrestricted management selector, None for unknown data."""
    if not isinstance(selectors, dict):
        return None
    basic = selectors.get("EventSelectors", [])
    advanced = selectors.get("AdvancedEventSelectors", [])
    if not isinstance(basic, list) or not isinstance(advanced, list) or not (basic or advanced):
        return None
    if any(not isinstance(selector, dict) for selector in basic + advanced):
        return None
    if any(selector.get("IncludeManagementEvents") is True and selector.get("ReadWriteType") == "All"
           and selector.get("ExcludeManagementEventSources", []) == [] for selector in basic):
        return True
    if any(selector.get("FieldSelectors") == [{"Field": "eventCategory", "Equals": ["Management"]}]
           for selector in advanced):
        return True
    if any(type(selector.get("IncludeManagementEvents")) is not bool
           or selector.get("ReadWriteType") not in ("All", "ReadOnly", "WriteOnly")
           or not isinstance(selector.get("ExcludeManagementEventSources", []), list) for selector in basic):
        return None
    if any(not isinstance(selector.get("FieldSelectors"), list) or
           not selector["FieldSelectors"] or not all(isinstance(field, dict) and isinstance(field.get("Field"), str)
                                                     for field in selector["FieldSelectors"]) for selector in advanced):
        return None
    return False


def trail_evidence(arn, item):
    trail = item["trail"] or {}
    status = item.get("status") or {}
    return {
        "resource": arn, "region": trail.get("HomeRegion"), "observed_regions": item["seen_regions"],
        "multi_region": trail.get("IsMultiRegionTrail"), "global_events": trail.get("IncludeGlobalServiceEvents"),
        "logging": status.get("IsLogging"), "all_management_reads_and_writes": all_management(item.get("selectors")),
        "s3_bucket": trail.get("S3BucketName"), "latest_s3_delivery": str(status["LatestDeliveryTime"])
        if status.get("LatestDeliveryTime") else None, "s3_delivery_error_reported": bool(status.get("LatestDeliveryError")),
        "log_group": trail.get("CloudWatchLogsLogGroupArn"),
        "latest_cloudwatch_delivery": str(status["LatestCloudWatchLogsDeliveryTime"])
        if status.get("LatestCloudWatchLogsDeliveryTime") else None,
        "cloudwatch_delivery_error_reported": bool(status.get("LatestCloudWatchLogsDeliveryError")),
    }
