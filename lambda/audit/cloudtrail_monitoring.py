"""Collect the AWS-native pipeline for CIS 5.5 only."""
from math import isfinite
import re

from trail_inventory import trail_evidence


REQUIRED_EVENTS = {"CreateTrail", "UpdateTrail", "DeleteTrail", "StartLogging", "StopLogging"}


def log_group_arn(arn):
    return re.fullmatch(r"arn:([a-z0-9-]+):logs:([a-z0-9-]+):(\d{12}):log-group:([^:]+)(?::\*)?", arn)


def filter_events(pattern):
    """Recognize the benchmark's simple OR predicate, including quoted names."""
    pattern = pattern.strip() if isinstance(pattern, str) else ""
    if not pattern.startswith("{") or not pattern.endswith("}"):
        return None
    events = set()
    for atom in pattern[1:-1].split("||"):
        atom = atom.strip()
        if atom.startswith("(") and atom.endswith(")"):
            atom = atom[1:-1].strip()
        match = re.fullmatch(r'\$\.eventName\s*=\s*(?:"([A-Za-z]+)"|([A-Za-z]+))', atom)
        if not match:
            return None
        events.add(match[1] or match[2])
    return events


def metrics(filters, group):
    for item in filters:
        events = filter_events(item.get("filterPattern"))
        if item.get("logGroupName") != group or events is None or not REQUIRED_EVENTS <= events:
            continue
        transforms = item.get("metricTransformations")
        if not isinstance(transforms, list):
            continue
        for metric in transforms:
            if isinstance(metric, dict) and all(isinstance(metric.get(key), str) and metric[key]
                                                for key in ("metricName", "metricNamespace")):
                yield item, metric


def alarm_matches(alarm, metric):
    if (alarm.get("Namespace") != metric["metricNamespace"] or alarm.get("MetricName") != metric["metricName"]
            or alarm.get("Metrics")):
        return False
    observed, expected = alarm.get("Dimensions", []), metric.get("dimensions", {})
    if (not isinstance(observed, list) or not isinstance(expected, dict)
            or any(not isinstance(d, dict) or not isinstance(d.get("Name"), str)
                   or not isinstance(d.get("Value"), str) for d in observed)
            or any(not isinstance(value, str) or value.startswith("$") for value in expected.values())):
        return None
    dimensions = {d["Name"]: d["Value"] for d in observed}
    if len(dimensions) != len(observed):
        return None
    return dimensions == expected and alarm.get("ActionsEnabled") is True


def alarm_trigger_assessment(alarm, metric):
    """Assess an upper bound for this filter's values, independent of other metric sources."""
    comparison = alarm.get("ComparisonOperator")
    if alarm.get("Statistic") == "Maximum" and comparison in (
            "GreaterThanThreshold", "GreaterThanOrEqualToThreshold"):
        try:
            value = float(metric["metricValue"])
            default = float(metric.get("defaultValue", value))
            threshold = float(alarm["Threshold"])
        except (KeyError, TypeError, ValueError, OverflowError):
            return "requires_manual_review"
        if all(isfinite(number) for number in (value, default, threshold)):
            bound = max(value, default)
            if bound < threshold or (bound == threshold and comparison == "GreaterThanThreshold"):
                return "unreachable_on_filter_values"
    return "requires_manual_review"


def read_topic(inventory, topic):
    gaps = []
    parts = re.fullmatch(r"arn:([a-z0-9-]+):sns:([a-z0-9-]+):(\d{12}):[^:]+", topic)
    scope = inventory.scope
    if not parts or (parts[1], parts[3]) != (scope["partition"], scope["account"]):
        return {"exists": None, "subscriptions": [], "gaps": [f"{topic}: SNS topic outside caller scope"]}
    attributes = inventory.read(gaps, "sns", "get_topic_attributes", parts[2], TopicArn=topic)
    if attributes is None and gaps[-1].endswith((": NotFound", ": NotFoundException", ": ResourceNotFoundException")):
        return {"exists": False, "subscriptions": [], "gaps": []}
    metadata = attributes.get("Attributes") if attributes else None
    verified = isinstance(metadata, dict) and metadata.get("TopicArn") == topic
    if attributes and not verified:
        gaps.append(f"{topic}: SNS topic identity could not be verified")
    subscriptions = list(inventory.pages(gaps, "sns", "list_subscriptions_by_topic", parts[2],
                                        "Subscriptions", TopicArn=topic)) if verified else []
    if any(not isinstance(row.get("SubscriptionArn"), str) for row in subscriptions):
        gaps.append(f"{topic}: malformed subscription identity")
    return {"exists": True if verified else None, "subscriptions": subscriptions, "gaps": gaps}


def collect(inventory, trails):
    paths, alarm_cache, topic_cache = {}, {}, {}
    for arn, item in trails.items():
        trail = trail_evidence(arn, item)
        flags = ("multi_region", "logging", "all_management_reads_and_writes")
        if not all(trail[key] is True for key in flags):
            continue
        group_arn = trail["log_group"]
        if not isinstance(group_arn, str) or not group_arn or group_arn in paths:
            continue
        path = {"groups": [], "filters": [], "alarms": [], "topics": {}, "gaps": []}
        paths[group_arn] = path
        gaps = path["gaps"]
        parts = log_group_arn(group_arn)
        if not parts or (parts[1], parts[3]) != (inventory.scope["partition"], inventory.scope["account"]):
            gaps.append(f"{arn}: invalid or cross-account CloudWatch log group")
            continue
        region, group = parts[2], parts[4]
        path["groups"] = list(inventory.pages(gaps, "logs", "describe_log_groups", region, "logGroups",
                                              token_out="nextToken", logGroupNamePrefix=group))
        if not any(row.get("logGroupName") == group for row in path["groups"]):
            continue
        path["filters"] = list(inventory.pages(gaps, "logs", "describe_metric_filters", region, "metricFilters",
                                               token_out="nextToken", logGroupName=group))
        selected = list(metrics(path["filters"], group))
        if not selected:
            continue
        if region not in alarm_cache:
            alarm_gaps = []
            alarms = list(inventory.pages(alarm_gaps, "cloudwatch", "describe_alarms", region, "MetricAlarms",
                                          AlarmTypes=["MetricAlarm"]))
            alarm_cache[region] = alarms, alarm_gaps
        path["alarms"], alarm_gaps = alarm_cache[region]
        gaps.extend(alarm_gaps)
        for alarm in path["alarms"]:
            if not any(alarm_matches(alarm, metric) is True for _, metric in selected):
                continue
            actions = alarm.get("AlarmActions")
            if not isinstance(actions, list) or any(not isinstance(action, str) for action in actions):
                gaps.append(f"{region} {alarm.get('AlarmName')}: invalid alarm actions")
                continue
            for topic in (action for action in actions if ":sns:" in action):
                if topic not in topic_cache:
                    topic_cache[topic] = read_topic(inventory, topic)
                path["topics"][topic] = topic_cache[topic]
                gaps.extend(topic_cache[topic]["gaps"])
    return paths
