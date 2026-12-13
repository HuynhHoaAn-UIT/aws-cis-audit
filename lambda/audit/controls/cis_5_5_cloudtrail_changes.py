"""CIS 5.5 (Manual L1). Evaluate the native change monitoring pipeline."""
import re

from audit_inventory import audit_result
from cloudtrail_monitoring import REQUIRED_EVENTS, alarm_matches, filter_events, log_group_arn, metrics
from trail_inventory import trail_evidence


CONTROL_ID = "5.5"


def check(resource):
    gaps, observations = list(resource["gaps"]), []
    verified = 0
    for arn, item in resource["trails"].items():
        trail = trail_evidence(arn, item)
        gaps.extend(item["detail_gaps"])
        observation = {"trail": arn, "region": trail["region"], "seen_regions": trail["observed_regions"],
                       "logging": trail["logging"], "all_management_reads_and_writes": trail["all_management_reads_and_writes"]}
        observations.append(observation)
        flags = [trail[key] for key in ("multi_region", "global_events", "logging", "all_management_reads_and_writes")]
        if not all(flag is True for flag in flags):
            if not any(flag is False for flag in flags):
                gaps.append(f"{arn}: trail prerequisite state unavailable")
            observation["reason"] = "Active multi-Region management trail prerequisites unverified or unmet"
            continue
        missing = sorted(set(resource["scope"]["regions"]) - set(trail["observed_regions"]))
        if missing:
            gaps.append(f"{arn}: trail coverage missing in {', '.join(missing)}")
        group_arn = trail["log_group"]
        if not group_arn:
            observation["reason"] = "Native log group absent; review a documented SIEM or equivalent path"
            observation["equivalent_path_review"] = True
            continue
        observation["log_group"] = group_arn
        if trail["cloudwatch_delivery_error_reported"]:
            observation["reason"] = "CloudTrail reports a CloudWatch Logs delivery error"
            observation["broken_native_path"] = True
            continue
        parts = log_group_arn(group_arn) if isinstance(group_arn, str) else None
        path = resource.get("monitoring", {}).get(group_arn) if parts else None
        if path is None:
            gaps.append(f"{arn}: log group inventory unavailable")
            continue
        gaps.extend(path["gaps"])
        if not any(row.get("logGroupName") == parts[4]
                   and (row.get("logGroupArn") or row.get("arn") or "").removesuffix(":*") == group_arn.removesuffix(":*")
                   for row in path["groups"]):
            observation["reason"] = "CloudWatch log group was not verified"
            if not path["gaps"]:
                gaps.append(f"{arn}: log group identity or existence could not be confirmed")
            continue
        selected = list(metrics(path["filters"], parts[4]))
        observation["metric_filters_observed"] = [row.get("filterName") for row in path["filters"]]
        if not selected:
            parsed = [filter_events(row.get("filterPattern")) for row in path["filters"]]
            observation["observed_event_sets"] = [sorted(events) for events in parsed if events is not None]
            covered_events = set().union(*(events for events in parsed if events is not None))
            if parsed and all(events is not None for events in parsed) and not REQUIRED_EVENTS <= covered_events:
                observation["reason"] = "Native metric filters omit required events or a usable metric transformation"
                observation["broken_native_path"] = not path["gaps"]
            else:
                observation["reason"] = "Benchmark metric filter unavailable; review custom filters or SIEM"
                observation["equivalent_path_review"] = True
            continue
        observation["metrics"] = []
        for metric_filter, metric in selected:
            detail = {"filter": metric_filter.get("filterName"), "events": sorted(REQUIRED_EVENTS),
                      "name": metric["metricName"], "namespace": metric["metricNamespace"],
                      "dimensions": metric.get("dimensions", {}), "alarms": []}
            observation["metrics"].append(detail)
            for alarm in path["alarms"]:
                matches = alarm_matches(alarm, metric)
                if matches is None:
                    gaps.append(f"{arn}: alarm dimensions are malformed or dynamic")
                if matches is not True:
                    continue
                alarm_detail = {"name": alarm.get("AlarmName"), "topics": []}
                detail["alarms"].append(alarm_detail)
                for topic in alarm.get("AlarmActions") or []:
                    info = path["topics"].get(topic)
                    if not info:
                        continue
                    confirmed = sum(bool(re.fullmatch(re.escape(topic) + r":[A-Za-z0-9-]+", subscriber))
                                    for row in info["subscriptions"]
                                    if isinstance(subscriber := row.get("SubscriptionArn"), str))
                    alarm_detail["topics"].append({"arn": topic, "exists": info["exists"],
                                                   "confirmed_subscriptions": confirmed})
                    if info["exists"] is True and confirmed:
                        verified += 1
        if not any(topic["exists"] is True and topic["confirmed_subscriptions"]
                   for metric in observation["metrics"] for alarm in metric["alarms"] for topic in alarm["topics"]):
            observation["reason"] = "No matching enabled alarm with a confirmed SNS subscription"
            observation["broken_native_path"] = not path["gaps"]

    broken = [row for row in observations if row.get("broken_native_path")]
    unresolved = any(row.get("equivalent_path_review") for row in observations)
    findings = broken if not verified and not unresolved else []
    if not observations and not gaps:
        findings.append({"reason": "No trail in scope to supply CloudTrail change monitoring"})
    return audit_result(CONTROL_ID, resource,
        "An active multi-Region trail feeds a filter covering the five trail changes, a matching enabled alarm and confirmed subscribers, or a reviewer-verified equivalent.",
        "Correct the native monitoring chain or document the SIEM equivalent; verify event-to-notification delivery with reviewer approval.",
        {"verified_native_paths": verified, "trails": observations, "notification_delivery": "pending reviewer"},
        findings, gaps, manual=True)
