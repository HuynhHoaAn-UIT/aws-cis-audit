"""AWS Lambda gọi handler() để chọn luồng audit. Cả hai luồng dùng finish_audit() để báo cáo."""
import json
import os
from collections import Counter, defaultdict

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from audit_inventory import AuditInventory
from controls.monitoring_pipeline import alarm_matches
from monitoring_inventory import collect
from registry import GROUPS
from report import CONTROL_NAMES, send_message, send_report
from reporting.runtime import audit_document, notification_text, publish_live, save_notification
import cloudtrail_monitoring
import frontend_inventory
import security_group_inventory
import trail_inventory


# DÙNG CHUNG — Nhận dữ liệu từ EventBridge và chọn luồng audit.
def handler(event, context):
    def log(action, **fields):
        print(json.dumps({"request_id": context.aws_request_id, "action": action, **fields},
                         ensure_ascii=False))

    # ID cấu hình dùng để đối chiếu sự kiện và để audit theo lịch khi tắt Discovery.
    targets = {"rds": os.environ.get("DB_ID", ""), "trail": os.environ.get("TRAIL_ARN", ""),
               "s3": os.environ.get("S3_BUCKET", ""),
               "ec2": os.environ.get("EC2_INSTANCE_ID", ""),
               "kms": os.environ.get("KEY_ID", ""),
               "monitoring": os.environ.get("AWS_REGION", "")}
    mode, groups = select_groups(event, targets["rds"], targets["trail"])
    log("audit_started", mode=mode, trigger_ref=event.get("id") or event.get("schedule_arn"))
    if mode == "scheduled":
        return audit_scheduled(groups, targets, context, log, controls=event.get("controls"))
    return audit_event(groups, targets, context, log)


def select_groups(event, db, trail):
    """Lịch xét mọi nhóm. Sự kiện chỉ xét nhóm vượt qua điều kiện lọc."""
    if event.get("mode") == "scheduled":
        return "scheduled", list(GROUPS)
    return select_event_groups(event, db, trail)


def audit_configured_groups(groups, targets, context):
    """Đọc cấu hình AWS rồi gọi check() cho từng tiêu chí được bật."""
    enabled = set(os.environ.get("ENABLED_CONTROLS", "3.2.1,3.2.2,4.5").replace(" ", "").split(","))
    rows = []
    inventory = None
    for group in groups:
        checks = [module for module in GROUPS[group] if module.CONTROL_ID in enabled]
        if not checks:
            continue
        identifier = targets.get(group, "scheduled account scope")
        if not identifier and group not in ("s3", "ec2"):
            rows.extend((module.CONTROL_ID, "ERROR", "(not configured)", f"Missing target for {group}")
                        for module in checks)
            continue
        try:
            if group in targets:
                resource = read_resource(group, identifier)
            else:
                if inventory is None:
                    inventory = AuditInventory(os.environ["AWS_REGION"], os.environ.get("AUDIT_REGIONS", ""),
                                               os.environ.get("AUDIT_EXPECTED_ACCOUNT", ""),
                                               getattr(context, "get_remaining_time_in_millis", None))
                if group == "trail_inventory":
                    resource = trail_inventory.collect(inventory, enabled)
                    if "5.5" in enabled:
                        resource["monitoring"] = cloudtrail_monitoring.collect(inventory, resource["trails"])
                elif group == "security_group_inventory":
                    resource = security_group_inventory.collect(
                        inventory, enabled, os.environ.get("AUDIT_MANAGEMENT_PORTS", ""))
                elif group == "frontend_inventory":
                    resource = frontend_inventory.collect(
                        inventory, include_classic=os.environ.get("AUDIT_CLASSIC_ELB", "true").lower() != "false")
                else:
                    raise ValueError(f"Unsupported audit group: {group}")
        except (BotoCoreError, ClientError) as exc:
            rows.extend((module.CONTROL_ID, "ERROR", identifier or group, str(exc)) for module in checks)
            continue
        for item in (resource if group in ("s3", "ec2") else [resource]):
            for module in checks:
                try:
                    rows.append(module.check(item))
                except (BotoCoreError, ClientError) as exc:
                    rows.append((module.CONTROL_ID, "ERROR", identifier or group, str(exc)))
    return rows


def get_region():
    return os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"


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
    # Một lần đọc RDS dùng chung cho mọi control RDS đang bật.
    if group == "rds":
        return boto3.client("rds").describe_db_instances(
            DBInstanceIdentifier=identifier)["DBInstances"][0]
    if group == "trail":
        return boto3.client("cloudtrail").get_trail(Name=identifier)["Trail"]
    if group == "s3":
        return read_s3_resources(identifier)
    if group == "ec2":
        return read_ec2_resources(identifier)
    if group == "monitoring":
        return collect(identifier)
    if group == "kms":
        client = boto3.client("kms", region_name=get_region())
        meta = dict(client.describe_key(KeyId=identifier)["KeyMetadata"])
        if (meta.get("KeyManager") == "CUSTOMER" and meta.get("KeyState") == "Enabled"
                and meta.get("KeySpec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT"):
            meta["KeyRotationEnabled"] = client.get_key_rotation_status(
                KeyId=meta["KeyId"])["KeyRotationEnabled"]
        return meta
    raise ValueError(f"Unsupported resource group: {group}")


def finish_audit(rows, scan, context, log):
    """Mỗi dòng kết quả gồm mã CIS, trạng thái, ID tài nguyên và bằng chứng."""
    if scan and not rows:
        log("audit_summary", total=0, counts={})
        return {"status": "incomplete" if scan.gaps else "empty", "total": 0}
    if not rows:
        log("ignored", reason="no matching enabled control")
        return {"status": "ignored"}
    for control, status, resource_id, note in rows:
        if len(note) <= 16000:
            log("control_result", control=control, status=status, resource=resource_id, evidence=note)
            continue
        parts = range(0, len(note), 16000)
        log("control_result", control=control, status=status, resource=resource_id, evidence_chunks=len(parts))
        for part, start in enumerate(parts, 1):
            log("control_evidence_chunk", control=control, resource=resource_id, part=part,
                evidence=note[start:start + 16000])
    counts = Counter(row[1] for row in rows)
    log("audit_summary", total=len(rows), counts=dict(counts))
    # Emit an opt-in EventBridge finding only for the explicitly approved CIS 4.5 trail.
    # Never publish a write-trigger for missing/incomplete evidence or other controls.
    if os.environ.get("AUTO_REMEDIATE_CIS_4_5") == "true":
        approved_arn = os.environ.get("REMEDIATION_TRAIL_ARN", "")
        approved_region = os.environ.get("AWS_REGION", "")
        for control, status, resource_id, note in rows:
            if (control, status, resource_id, note) != ("4.5", "FAIL", approved_arn, "KmsKeyId is empty"):
                continue
            if resource_id.split(":")[3] != approved_region:
                log("remediation_event_skipped", reason="trail outside remediation region")
                continue
            try:
                response = boto3.client("events", region_name=approved_region).put_events(Entries=[{
                    "Source": "custom.cis.audit",
                    "DetailType": "CIS Control Failed",
                    "Detail": json.dumps({"control_id": "4.5", "resource_arn": resource_id,
                                          "finding": "KmsKeyId is empty",
                                          "audit_request_id": context.aws_request_id}),
                    "EventBusName": "default",
                }])
                if response.get("FailedEntryCount"):
                    log("remediation_event_failed", failed=response.get("Entries", []))
                else:
                    log("remediation_event_published", control=control, resource=resource_id)
            except (BotoCoreError, ClientError) as exc:
                log("remediation_event_failed", error=type(exc).__name__)
    publication = publish_live("audit", os.environ, context, boto3.client,
                               lambda *identity: audit_document(rows, *identity))
    topic = os.environ.get("AUDIT_TOPIC_ARN")
    service = "sns" if topic else "ses"
    options = {"report_info": notification_text(publication)} if publication else {}
    if scan:
        return scan.notify(context, topic, publication, **options)
    try:
        result = send_report(boto3.client(service), counts, rows, topic, **options)
    except Exception as exc:
        save_notification(publication, {"status": "FAILED", "error": type(exc).__name__})
        raise
    log(f"{service}_accepted", message_id=result[f"{service}_message_id"])
    save_notification(publication, {"status": "ACCEPTED", "service": service,
                                    "message_id": result[f"{service}_message_id"]})
    return result


# 1. AUDIT THEO SỰ KIỆN
def audit_event(groups, targets, context, log):
    """Chỉ kiểm tra nhóm đã khớp với sự kiện do EventBridge gửi đến."""
    # Nếu sự kiện không khớp, groups rỗng nên không đọc tài nguyên và không gửi mail.
    rows = audit_configured_groups(groups, targets, context)
    return finish_audit(rows, None, context, log)


def select_event_groups(event, db, trail):
    # Ví dụ RDS: SourceIdentifier phải trùng DB_ID. Sau đó read_resource()
    # gọi describe_db_instances để lấy cấu hình hiện tại của đúng DB này.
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
    if (db and event.get("source") == "aws.rds" and event.get("detail-type") == "RDS DB Instance Event"
            and detail.get("SourceIdentifier") == db):
        return "rds-event", ["rds"]
    if (trail and event.get("source") == "aws.cloudtrail" and event.get("detail-type") == "AWS API Call via CloudTrail"
            and detail.get("eventSource") == "cloudtrail.amazonaws.com"
            and detail.get("eventName") in ("CreateTrail", "UpdateTrail", "DeleteTrail",
                                            "StartLogging", "StopLogging", "PutEventSelectors")
            and not detail.get("errorCode")
            and ((detail.get("requestParameters") or {}).get("name") or
                 (detail.get("requestParameters") or {}).get("trailName")) in (trail, trail.split("/")[-1])):
        return "trail-event", ["trail"]
    return "ignored", []


# 2. AUDIT THEO LỊCH
def audit_scheduled(groups, targets, context, log, controls=None):
    """Tự tìm tài nguyên trong phạm vi audit hoặc dùng các mục tiêu đã cấu hình."""
    scan = None
    if discovery_enabled():
        scan = Discovery(context, log, controls=controls)
        rows = scan.run()
    else:
        # Khi tắt Discovery, vẫn kiểm tra các nhóm có tiêu chí được bật.
        rows = audit_configured_groups(groups, targets, context)
    return finish_audit(rows, scan, context, log)


def discovery_enabled():
    # Keep existing explicitly targeted deployments compatible until updated.
    legacy = any(os.getenv(key) for key in ("DB_ID", "TRAIL_ARN", "ENABLED_CONTROLS"))
    return os.getenv("AUDIT_DISCOVERY", "false" if legacy else "true").lower() == "true"


def monitoring_views(inv, trails, gaps):
    groups = defaultdict(set)
    for item in trails.values():
        trail = item["trail"] or {}
        if not (trail.get("IsMultiRegionTrail") is True and trail.get("IncludeGlobalServiceEvents") is True
                and (item.get("status") or {}).get("IsLogging") is True):
            continue
        arn = trail.get("CloudWatchLogsLogGroupArn")
        if not arn:
            continue
        parts = cloudtrail_monitoring.log_group_arn(arn)
        if (not parts or parts[1] != inv.scope["partition"] or parts[3] != inv.scope["account"]
                or parts[2] not in inv.scope["regions"]):
            gaps.append("Monitoring log group outside verified scope")
            continue
        groups[parts[2]].add(parts[4])

    for region, names in groups.items():
        errors, filters, subscriptions = [], [], {}
        for name in sorted(names):
            filters.extend({**item, "logGroupName": name} for item in inv.pages(
                errors, "logs", "describe_metric_filters", region, "metricFilters",
                token_out="nextToken", logGroupName=name))
        metrics = [metric for f in filters for metric in f.get("metricTransformations", [])]
        alarms = list(inv.pages(errors, "cloudwatch", "describe_alarms", region,
                                "MetricAlarms", AlarmTypes=["MetricAlarm"])) if metrics else []
        for alarm in alarms:
            if not any(alarm_matches(alarm, m) for m in metrics):
                continue
            for topic in alarm.get("AlarmActions", []):
                if topic in subscriptions or ":sns:" not in topic:
                    continue
                parts = topic.split(":")
                if (len(parts) != 6 or parts[1] != inv.scope["partition"]
                        or parts[3] not in inv.scope["regions"] or parts[4] != inv.scope["account"]):
                    errors.append("Monitoring topic outside verified scope")
                    continue
                subscriptions[topic] = list(inv.pages(errors, "sns", "list_subscriptions_by_topic",
                                                      parts[3], "Subscriptions", TopicArn=topic))
        if errors:
            gaps.extend(errors)
            continue
        yield dict(region=region, filters=filters, alarms=alarms, subscriptions=subscriptions)


class Discovery:
    """run() chọn dịch vụ theo các tiêu chí đang bật, check() lưu kết quả vào self.rows."""

    def __init__(self, context, log, controls=None):
        self.log = log
        self.rows = []
        self.inv = AuditInventory(os.environ["AWS_REGION"], os.getenv("AUDIT_REGIONS", ""),
                                  os.getenv("AUDIT_EXPECTED_ACCOUNT", ""),
                                  getattr(context, "get_remaining_time_in_millis", None))
        self.gaps = list(self.inv.gaps)
        registered = {m.CONTROL_ID for modules in GROUPS.values() for m in modules}
        if isinstance(controls, (list, tuple, set)):
            requested = {str(x).strip() for x in controls if str(x).strip()}
        elif isinstance(controls, str) and controls.strip():
            requested = {x.strip() for x in controls.split(",") if x.strip()}
        else:
            requested = {x.strip() for x in os.getenv("AUDIT_DISCOVERY_CONTROLS", "").split(",") if x.strip()}
        self.enabled = (requested or registered) & registered
        if requested - registered:
            self.gaps.append("Unknown controls: " + ", ".join(sorted(requested - registered)))
        self.checks = {group: [m for m in modules if m.CONTROL_ID in self.enabled]
                       for group, modules in GROUPS.items()}

    def check(self, group, resource, region=""):
        for module in self.checks[group]:
            if module.CONTROL_ID == "6.5" and not any(
                    g.get("GroupName") == "default" for v in resource["regional"].values() for g in v["groups"]):
                continue
            try:
                cid, status, name, note = module.check(resource)
                if status == "ERROR":
                    self.gaps.append(f"{cid}: incomplete evidence for {name}")
                elif note.startswith("{") and json.loads(note).get("coverage_gaps"):
                    self.gaps.append(f"{cid}: partial coverage")
                self.rows.append((cid, status, f"{region}/{name}" if region else name, note))
            except (BotoCoreError, ClientError, ValueError, TypeError, KeyError) as exc:
                self.gaps.append(f"{module.CONTROL_ID}: {type(exc).__name__}")

    def instances(self):
        for region in self.inv.scope["regions"]:
            for reservation in self.inv.pages(self.gaps, "ec2", "describe_instances", region, "Reservations"):
                for instance in reservation.get("Instances", []):
                    if (instance.get("State") or {}).get("Name") != "terminated":
                        self.check("ec2", instance, region)

    def buckets(self):
        for region in self.inv.scope["regions"]:
            for bucket in self.inv.pages(self.gaps, "s3", "list_buckets", region, "Buckets",
                                         BucketRegion=region, MaxBuckets=1000, token_out="ContinuationToken"):
                name = bucket.get("Name")
                if not name:
                    self.gaps.append(f"{region}: missing bucket name")
                    continue
                for module in self.checks["s3"]:
                    if module.CONTROL_ID == "3.1.1":
                        op, key, absent = "get_bucket_policy", "Policy", "NoSuchBucketPolicy"
                    else:
                        op, key = "get_public_access_block", "PublicAccessBlockConfiguration"
                        absent = "NoSuchPublicAccessBlockConfiguration"
                    errors = []
                    response = self.inv.read(errors, "s3", op, region, Bucket=name)
                    if errors and not all(err.endswith(": " + absent) for err in errors):
                        self.gaps.extend(errors)
                        continue
                    try:
                        cid, status, _, note = module.check({"BucketName": name, key: (response or {}).get(key)})
                        self.rows.append((cid, status, f"{region}/{name}", note))
                    except (ValueError, TypeError, AttributeError) as exc:
                        self.gaps.append(f"{name}: {type(exc).__name__}")

    def databases(self):
        seen = set()
        for region in self.inv.scope["regions"]:
            for db in self.inv.pages(self.gaps, "rds", "describe_db_instances", region,
                                     "DBInstances", token_out="Marker"):
                key = region, db.get("DBInstanceIdentifier")
                if not key[1]:
                    self.gaps.append(f"{region}: missing database identifier")
                elif key not in seen:
                    seen.add(key)
                    self.check("rds", db, region)

    def trails(self):
        enabled = self.enabled | ({"4.1"} if self.checks["monitoring"] else set())
        data = trail_inventory.collect(self.inv, enabled)
        self.gaps.extend(data["gaps"])
        trails = data["trails"]
        if not any(item["trail"] for item in trails.values()):
            return
        for item in trails.values():
            self.gaps.extend(item["detail_gaps"])
            trail = item["trail"]
            if not trail or not self.checks["trail"]:
                continue
            if trail.get("KmsKeyId"):
                key = self.inv.read(self.gaps, "kms", "describe_key", trail["HomeRegion"],
                                    KeyId=trail["KmsKeyId"])
                manager = (key or {}).get("KeyMetadata", {}).get("KeyManager")
                if manager not in ("AWS", "CUSTOMER"):
                    self.gaps.append(f'{trail["TrailARN"]}: unverified key manager')
                    continue
                trail = dict(trail, _verified_manager=manager)
            self.check("trail", trail)
        if "5.5" in self.enabled:
            data["monitoring"] = cloudtrail_monitoring.collect(self.inv, trails)
        self.check("trail_inventory", data)
        if self.checks["monitoring"]:
            for view in monitoring_views(self.inv, trails, self.gaps):
                self.check("monitoring", view)

    def network(self):
        data = security_group_inventory.collect(self.inv, self.enabled, os.getenv("AUDIT_MANAGEMENT_PORTS", ""))
        views = data["regional"].values()
        for view in views:
            self.gaps.extend(view["gaps"] + view["membership_gaps"])
        if any(g.get("GroupId") for v in views for g in v["groups"]):
            self.check("security_group_inventory", data)

    def frontends(self):
        data = frontend_inventory.collect(self.inv, include_classic=os.getenv("AUDIT_CLASSIC_ELB", "true").lower() != "false")
        self.gaps.extend(data["gaps"])
        if data["frontends"]:
            self.check("frontend_inventory", data)

    def kms_keys(self):
        seen = set()
        for region in self.inv.scope["regions"]:
            for key in self.inv.pages(self.gaps, "kms", "list_keys", region, "Keys", token_out="Marker"):
                key_id = key.get("KeyId")
                if not key_id or (region, key_id) in seen:
                    continue
                seen.add((region, key_id))
                described = self.inv.read(self.gaps, "kms", "describe_key", region, KeyId=key_id)
                meta = dict((described or {}).get("KeyMetadata") or {})
                if (meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") != "Enabled"
                        or meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT"):
                    continue
                rotation = self.inv.read(self.gaps, "kms", "get_key_rotation_status", region, KeyId=key_id)
                if not rotation or "KeyRotationEnabled" not in rotation:
                    continue
                meta["KeyRotationEnabled"] = rotation["KeyRotationEnabled"]
                self.check("kms", meta, region)

    def run(self):
        self.log("discovery_started", scope=self.inv.scope, controls=sorted(self.enabled))
        if self.inv.scope["regions"]:
            for groups, collect in [(("rds",), self.databases),
                                    (("ec2",), self.instances),
                                    (("s3",), self.buckets),
                                    (("kms",), self.kms_keys),
                                    (("trail", "trail_inventory", "monitoring"), self.trails),
                                    (("security_group_inventory",), self.network),
                                    (("frontend_inventory",), self.frontends)]:
                if any(self.checks[group] for group in groups):
                    collect()
        for gap in dict.fromkeys(self.gaps):
            self.log("discovery_gap", reason=gap)
        if not any(row[1] in ("PASS", "FAIL", "MANUAL") for row in self.rows):
            self.log("notification_skipped", reason="no verified results", incomplete=bool(self.gaps))
        return self.rows

    def notify(self, context, topic, publication, report_info=""):
        rows = [r for r in self.rows if r[1] in ("PASS", "FAIL", "MANUAL")]
        if not rows:
            return {"status": "incomplete" if self.gaps else "empty", "total": 0}
        counts = Counter(row[1] for row in rows)
        scope = self.inv.scope
        lines = [f"AWS CIS Audit | Account {scope['account']}",
                 f"{len(set(r[0] for r in rows))} controls | {len(rows)} checks | "
                 + " | ".join(f"{s}: {counts[s]}" for s in ("PASS", "FAIL", "MANUAL")),
                 f"CloudWatch request ID: {context.aws_request_id}"]
        if self.gaps:
            lines.append("Incomplete coverage. See discovery_gap in CloudWatch Logs.")
        for cid, status, name, note in rows:
            evidence = json.loads(note) if note.startswith("{") else {}
            if cid == "4.10":
                services = sorted({f["service"] for f in evidence["actual"]["frontends"]})
                name += " (" + ", ".join(services) + ")"
            lines.append(f"[{status}] {cid} {CONTROL_NAMES.get(cid, cid)} | {name}")
            if status == "FAIL":
                findings = evidence.get("findings", [])
                for finding in findings[:3]:
                    target = finding.get("resource") or finding.get("trail") or name
                    lines.append(f"  {target} | {finding.get('reason', 'See CloudWatch Logs')}")
                if not evidence:
                    lines.append("  " + note[:300])
        body = ("\n".join(lines) + report_info).encode("utf-8")
        if len(body) > 240000:
            body = body[:239900].rsplit(b"\n", 1)[0] + b"\nMore results in CloudWatch Logs."
        service = "sns" if topic else "ses"
        try:
            client = boto3.client("sns", region_name=topic.split(":")[3]) if topic and topic.count(":") == 5 else boto3.client(service)
            result = send_message(client, "AWS CIS Audit - Discovery", body.decode("utf-8"), topic)
        except Exception as exc:
            save_notification(publication, {"status": "FAILED", "error": type(exc).__name__})
            raise
        message_id = result[f"{service}_message_id"]
        self.log(f"{service}_accepted", message_id=message_id)
        save_notification(publication, {"status": "ACCEPTED", "service": service, "message_id": message_id})
        return {**result, "total": len(rows)}
