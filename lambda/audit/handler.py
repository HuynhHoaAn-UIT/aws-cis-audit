import json
import os
from collections import Counter

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from registry import GROUPS
from report import send_report


def get_region():
    return os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"


def select_groups(event, db, trail):
    if event.get("mode") == "scheduled":
        return "scheduled", list(GROUPS)
    detail = event.get("detail", {})
    if (
        event.get("source") == "aws.rds"
        and event.get("detail-type") == "RDS DB Instance Event"
        and detail.get("SourceIdentifier") == db
    ):
        return "rds-event", ["rds"]
    if (
        event.get("source") == "aws.cloudtrail"
        and event.get("detail-type") == "AWS API Call via CloudTrail"
        and detail.get("eventSource") == "cloudtrail.amazonaws.com"
        and detail.get("eventName")
        in (
            "CreateTrail",
            "UpdateTrail",
            "DeleteTrail",
            "StartLogging",
            "StopLogging",
            "PutEventSelectors",
        )
        and not detail.get("errorCode")
        and (
            (detail.get("requestParameters") or {}).get("name")
            or (detail.get("requestParameters") or {}).get("trailName")
        )
        in (trail, trail.split("/")[-1])
    ):
        return "trail-event", ["trail"]
    return "ignored", []


def read_s3_resources(bucket_name=None):
    s3 = boto3.client("s3", region_name=get_region())
    buckets = [bucket_name] if bucket_name else [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
    results = []
    for b in buckets:
        try:
            policy = s3.get_bucket_policy(Bucket=b)["Policy"]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchBucketPolicy":
                policy = None
            else:
                raise
        try:
            bpa = s3.get_public_access_block(Bucket=b)["PublicAccessBlockConfiguration"]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchPublicAccessBlockConfiguration":
                bpa = {}
            else:
                raise
        results.append(
            {
                "BucketName": b,
                "Policy": policy,
                "PublicAccessBlockConfiguration": bpa,
            }
        )
    return results


def read_ec2_resources(instance_id=None):
    ec2 = boto3.client("ec2", region_name=get_region())
    kwargs = {"InstanceIds": [instance_id]} if instance_id else {}
    resp = ec2.describe_instances(**kwargs)
    instances = []
    for res in resp.get("Reservations", []):
        for inst in res.get("Instances", []):
            if instance_id or (inst.get("State") or {}).get("Name") != "terminated":
                instances.append(inst)
    return instances


def read_resource(group, identifier):
    region = get_region()
    if group == "rds":
        return boto3.client("rds", region_name=region).describe_db_instances(
            DBInstanceIdentifier=identifier
        )["DBInstances"][0]
    if group == "trail":
        return boto3.client("cloudtrail", region_name=region).get_trail(Name=identifier)["Trail"]
    if group == "s3":
        return read_s3_resources(identifier or None)
    if group == "ec2":
        return read_ec2_resources(identifier or None)
    raise ValueError(f"Unsupported group: {group}")


def handler(event, context):
    def log(action, **fields):
        print(
            json.dumps(
                {"request_id": context.aws_request_id, "action": action, **fields},
                ensure_ascii=False,
            )
        )

    targets = {
        "rds": os.environ.get("DB_ID", ""),
        "trail": os.environ.get("TRAIL_ARN", ""),
        "s3": os.environ.get("S3_BUCKET", ""),
        "ec2": os.environ.get("EC2_INSTANCE_ID", ""),
    }
    mode, groups = select_groups(event, targets["rds"], targets["trail"])
    enabled = set(
        os.environ.get("ENABLED_CONTROLS", "3.2.1,3.2.2,4.5,3.1.1,3.1.4,6.7")
        .replace(" ", "")
        .split(",")
    )
    rows = []
    log("audit_started", mode=mode, trigger_ref=event.get("id") or event.get("schedule_arn"))
    for group in groups:
        checks = [module for module in GROUPS.get(group, []) if module.CONTROL_ID in enabled]
        if not checks:
            continue
        identifier = targets.get(group, "")
        try:
            data = read_resource(group, identifier)
        except (BotoCoreError, ClientError) as exc:
            rows.extend((module.CONTROL_ID, "ERROR", identifier or group, str(exc)) for module in checks)
            continue

        items = data if isinstance(data, list) else [data]
        for item in items:
            for module in checks:
                try:
                    rows.append(module.check(item))
                except (BotoCoreError, ClientError) as exc:
                    rows.append((module.CONTROL_ID, "ERROR", identifier or group, str(exc)))

    if not rows:
        log("ignored", reason="no matching enabled control")
        return {"status": "ignored"}
    for control, status, resource_id, note in rows:
        log("control_result", control=control, status=status, resource=resource_id, evidence=note)
    counts = Counter(row[1] for row in rows)
    log("audit_summary", total=len(rows), counts=dict(counts))
    topic = os.environ.get("AUDIT_TOPIC_ARN")
    service = "sns" if topic else "ses"
    result = send_report(boto3.client(service, region_name=get_region()), counts, rows, topic)
    log(f"{service}_accepted", message_id=result[f"{service}_message_id"])
    return result