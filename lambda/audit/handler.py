# Điểm vào của Lambda là handler.handler. Khi chạy theo lịch, Lambda xét mọi nhóm.
# Với sự kiện RDS hoặc CloudTrail, Lambda chỉ xét nhóm có tài nguyên khớp.
# DB_ID và TRAIL_ARN xác định tài nguyên. ENABLED_CONTROLS lọc các mã cần chạy.
# Lambda ghi kết quả vào log rồi chuyển dữ liệu cho report.py để gửi báo cáo.
import json
import os
from collections import Counter

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from monitoring_inventory import collect
from registry import GROUPS
from report import send_report


def select_groups(event, db, trail):
    # Scheduler truyền Input cố định. EventBridge rule chuyển nguyên event dịch vụ.
    if event.get("mode") == "scheduled":
        return "scheduled", list(GROUPS)
    detail = event.get("detail", {})
    if (event.get("detail-type") == "AWS API Call via CloudTrail"
            and not detail.get("errorCode")):
        service = detail.get("eventSource")
        name = detail.get("eventName")
        if ((event.get("source") == "aws.cloudwatch" and service == "monitoring.amazonaws.com"
             and name in ("PutMetricAlarm", "DeleteAlarms", "EnableAlarmActions", "DisableAlarmActions"))
                or (event.get("source") == "aws.logs" and service == "logs.amazonaws.com"
                    and name in ("PutMetricFilter", "DeleteMetricFilter"))):
            return "monitoring-event", ["monitoring"]
    if (event.get("source") == "aws.rds" and event.get("detail-type") == "RDS DB Instance Event"
            and detail.get("SourceIdentifier") == db):
        return "rds-event", ["rds"]
    if (event.get("source") == "aws.cloudtrail" and event.get("detail-type") == "AWS API Call via CloudTrail"
            and detail.get("eventSource") == "cloudtrail.amazonaws.com"
            and detail.get("eventName") in ("CreateTrail", "UpdateTrail", "DeleteTrail",
                                            "StartLogging", "StopLogging", "PutEventSelectors")
            and not detail.get("errorCode")
            and ((detail.get("requestParameters") or {}).get("name") or
                 (detail.get("requestParameters") or {}).get("trailName")) in (trail, trail.split("/")[-1])):
        return "trail-event", ["trail"]
    return "ignored", []


def read_resource(group, identifier):
    # Một lần đọc RDS dùng chung cho mọi control RDS đang bật.
    if group == "rds":
        return boto3.client("rds").describe_db_instances(
            DBInstanceIdentifier=identifier)["DBInstances"][0]
    if group == "trail":
        return boto3.client("cloudtrail").get_trail(Name=identifier)["Trail"]
    if group == "monitoring":
        return collect(identifier)
    if group == "securityhub":
        client = boto3.client("securityhub", region_name=identifier)
        try:
            return {"region": identifier, "hub": client.describe_hub()}
        except client.exceptions.ResourceNotFoundException:
            return {"region": identifier, "hub": None}
        # InvalidAccessException is ambiguous (disabled Hub or permission issue).
        # Let the handler report ERROR instead of claiming a proven FAIL.
    raise ValueError(f"Unsupported resource group: {group}")


def handler(event, context):
    def log(action, **fields):
        print(json.dumps({"request_id": context.aws_request_id, "action": action, **fields},
                         ensure_ascii=False))

    targets = {"rds": os.environ.get("DB_ID", ""), "trail": os.environ.get("TRAIL_ARN", ""),
               "monitoring": os.environ.get("AWS_REGION", ""),
               "securityhub": os.environ.get("AWS_REGION", "")}
    mode, groups = select_groups(event, targets["rds"], targets["trail"])
    enabled = set(os.environ.get("ENABLED_CONTROLS", "3.2.1,3.2.2,4.5").replace(" ", "").split(","))
    rows = []
    log("audit_started", mode=mode, trigger_ref=event.get("id") or event.get("schedule_arn"))
    for group in groups:
        checks = [module for module in GROUPS[group] if module.CONTROL_ID in enabled]
        if not checks:
            continue
        identifier = targets[group]
        if not identifier:
            rows.extend((module.CONTROL_ID, "ERROR", "(not configured)",
                         f"Missing target configuration for {group}") for module in checks)
            continue
        try:
            resource = read_resource(group, identifier)
        except (BotoCoreError, ClientError) as exc:
            rows.extend((module.CONTROL_ID, "ERROR", identifier, str(exc)) for module in checks)
            continue
        for module in checks:
            try:
                rows.append(module.check(resource))
            except (BotoCoreError, ClientError) as exc:
                rows.append((module.CONTROL_ID, "ERROR", identifier, str(exc)))
    if not rows:
        log("ignored", reason="no matching enabled control")
        return {"status": "ignored"}
    for control, status, resource_id, note in rows:
        log("control_result", control=control, status=status, resource=resource_id, evidence=note)
    counts = Counter(row[1] for row in rows)
    log("audit_summary", total=len(rows), counts=dict(counts))
    topic = os.environ.get("AUDIT_TOPIC_ARN")
    service = "sns" if topic else "ses"
    result = send_report(boto3.client(service), counts, rows, topic)
    log(f"{service}_accepted", message_id=result[f"{service}_message_id"])
    return result
