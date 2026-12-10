# Điểm vào của Lambda là handler.handler. Khi chạy theo lịch, Lambda xét mọi nhóm.
# Với sự kiện RDS hoặc CloudTrail, Lambda chỉ xét nhóm có tài nguyên khớp.
# DB_ID và TRAIL_ARN xác định tài nguyên. ENABLED_CONTROLS lọc các mã cần chạy.
# Lambda ghi kết quả vào log rồi chuyển dữ liệu cho report.py để gửi báo cáo.
import json
import os
from collections import Counter

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from registry import GROUPS
from report import send_report


def select_groups(event, db, trail):
    # Scheduler truyền Input cố định. EventBridge rule chuyển nguyên event dịch vụ.
    if event.get("mode") == "scheduled":
        return "scheduled", list(GROUPS)
    detail = event.get("detail", {})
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
    return boto3.client("cloudtrail").get_trail(Name=identifier)["Trail"]


def handler(event, context):
    def log(action, **fields):
        print(json.dumps({"request_id": context.aws_request_id, "action": action, **fields},
                         ensure_ascii=False))

    targets = {"rds": os.environ["DB_ID"], "trail": os.environ["TRAIL_ARN"]}
    mode, groups = select_groups(event, targets["rds"], targets["trail"])
    enabled = set(os.environ.get("ENABLED_CONTROLS", "3.2.1,3.2.2,4.5").replace(" ", "").split(","))
    rows = []
    log("audit_started", mode=mode, trigger_ref=event.get("id") or event.get("schedule_arn"))
    for group in groups:
        checks = [module for module in GROUPS[group] if module.CONTROL_ID in enabled]
        if not checks:
            continue
        identifier = targets[group]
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
