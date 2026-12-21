"""Scoped evidence for Manual CIS monitoring controls; no cloud writes.

Adapted from boto3-final/boto3/controls/cloudwatch/{patterns,pipeline}.py.
Custom equivalent filters and complete management-event coverage need review.
"""
import json
import re

IAM_EVENTS = (
    "DeleteGroupPolicy", "DeleteRolePolicy", "DeleteUserPolicy", "PutGroupPolicy",
    "PutRolePolicy", "PutUserPolicy", "CreatePolicy", "DeletePolicy",
    "CreatePolicyVersion", "DeletePolicyVersion", "AttachRolePolicy",
    "DetachRolePolicy", "AttachUserPolicy", "DetachUserPolicy",
    "AttachGroupPolicy", "DetachGroupPolicy",
)
SG_EVENTS = (
    "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress",
    "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress",
    "CreateSecurityGroup", "DeleteSecurityGroup",
    "ModifySecurityGroupRules",
)
PATTERNS = {
    "5.3": '{$.userIdentity.type="Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType !="AwsServiceEvent"}',
    "5.4": '{($.eventSource=iam.amazonaws.com) && (' +
           " || ".join(f"($.eventName={name})" for name in IAM_EVENTS) + ')}',
    "5.10": '{' + " || ".join(f"($.eventName={name})" for name in SG_EVENTS) + '}',
}


def tokens(pattern):
    parts = re.findall(r'"(?:\\.|[^"\\])*"|&&|\|\||!=|[{}()=]|[^\s{}()=!&|]+', pattern)
    return [json.loads(part) if part.startswith('"') else part for part in parts]


def alarm_matches(alarm, metric):
    return (
        alarm.get("Namespace") == metric.get("metricNamespace")
        and alarm.get("MetricName") == metric.get("metricName")
        and not alarm.get("Metrics") and not alarm.get("Dimensions")
        and not metric.get("dimensions") and metric.get("metricValue") == "1"
        and alarm.get("Statistic") == "Sum"
        and alarm.get("ComparisonOperator") == "GreaterThanOrEqualToThreshold"
        and alarm.get("Threshold") == 1
        and alarm.get("EvaluationPeriods") == 1
        and alarm.get("DatapointsToAlarm", 1) == 1
        and alarm.get("Period", 0) > 0
        and alarm.get("ActionsEnabled") is True
    )


def check_pipeline(resource, control_id):
    identifier = resource["region"]
    candidates = resource["filters"]
    matches = []
    for item in candidates:
        if tokens(item.get("filterPattern", "")) != tokens(PATTERNS[control_id]):
            continue
        for metric in item.get("metricTransformations", []):
            for alarm in resource["alarms"]:
                if not alarm_matches(alarm, metric):
                    continue
                for topic in alarm.get("AlarmActions", []):
                    if any(s.get("SubscriptionArn", "").startswith("arn:")
                           for s in resource["subscriptions"].get(topic, [])):
                        matches.append({
                            "filter": item.get("filterName"), "log_group": item["logGroupName"],
                            "alarm": alarm["AlarmName"], "topic": topic,
                        })
    if matches:
        return control_id, "MANUAL", identifier, json.dumps({
            "verified_pipelines": matches,
            "review": "Verify full management-event/account/region coverage and benchmark Manual requirements",
        }, sort_keys=True)
    if candidates:
        return control_id, "MANUAL", identifier, "No supported complete pipeline; inspect custom filters, metrics, alarms and confirmed SNS subscriptions"
    return control_id, "FAIL", identifier, "No metric filters on an active multi-region CloudTrail log group"
