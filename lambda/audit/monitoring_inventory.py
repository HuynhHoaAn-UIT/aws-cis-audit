"""Read-only regional inventory shared by both monitoring checks."""
import boto3
from controls.monitoring_pipeline import alarm_matches


def collect(region):
    trail_client = boto3.client("cloudtrail", region_name=region)
    logs = boto3.client("logs", region_name=region)
    cloudwatch = boto3.client("cloudwatch", region_name=region)
    sns = boto3.client("sns", region_name=region)
    groups = set()
    for trail in trail_client.describe_trails(includeShadowTrails=False)["trailList"]:
        arn = trail.get("CloudWatchLogsLogGroupArn", "")
        if (trail.get("IsMultiRegionTrail") is True
                and trail.get("IncludeGlobalServiceEvents") is True
                and ":log-group:" in arn
                and trail_client.get_trail_status(Name=trail["TrailARN"]).get("IsLogging") is True):
            groups.add(arn.split(":log-group:", 1)[1].removesuffix(":*"))
    filters = []
    for group in sorted(groups):
        for page in logs.get_paginator("describe_metric_filters").paginate(logGroupName=group):
            filters.extend({**item, "logGroupName": group} for item in page["metricFilters"])
    alarms = []
    for page in cloudwatch.get_paginator("describe_alarms").paginate(AlarmTypes=["MetricAlarm"]):
        alarms.extend(page["MetricAlarms"])
    # Unrelated alarm topics can belong to other accounts. Only query candidate pipelines.
    metrics = [metric for item in filters for metric in item.get("metricTransformations", [])]
    subscriptions = {}
    for topic in sorted({topic for alarm in alarms
                         if any(alarm_matches(alarm, metric) for metric in metrics)
                         for topic in alarm.get("AlarmActions", [])
                         if topic.startswith("arn:") and ":sns:" in topic}):
        # A cross-region action needs a client in that SNS topic's region.
        topic_region = topic.split(":")[3]
        client = sns if topic_region == region else boto3.client("sns", region_name=topic_region)
        subscriptions[topic] = [
            item for page in client.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic)
            for item in page["Subscriptions"]
        ]
    return {"region": region, "filters": filters, "alarms": alarms, "subscriptions": subscriptions}
