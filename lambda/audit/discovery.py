"""Scheduled, read-only discovery. Never derive account or region scope from events."""
import json
import os
from collections import Counter, defaultdict

import boto3
from botocore.exceptions import BotoCoreError, ClientError

import cloudtrail_monitoring
import frontend_inventory
import security_group_inventory
import trail_inventory
from audit_inventory import AuditInventory
from controls.monitoring_pipeline import alarm_matches
from registry import GROUPS
from report import CONTROL_NAMES, send_message
from reporting.runtime import save_notification


def active():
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
    def __init__(self, context, log):
        self.log = log
        self.rows = []
        self.inv = AuditInventory(os.environ["AWS_REGION"], os.getenv("AUDIT_REGIONS", ""),
                                  os.getenv("AUDIT_EXPECTED_ACCOUNT", ""),
                                  getattr(context, "get_remaining_time_in_millis", None))
        self.gaps = list(self.inv.gaps)
        registered = {m.CONTROL_ID for modules in GROUPS.values() for m in modules}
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

    def hubs(self):
        for region in self.inv.scope["regions"]:
            hub = self.inv.read(self.gaps, "securityhub", "describe_hub", region)
            if hub and hub.get("HubArn"):
                self.check("securityhub", {"region": region, "hub": hub})

    def run(self):
        self.log("discovery_started", scope=self.inv.scope, controls=sorted(self.enabled))
        if self.inv.scope["regions"]:
            for groups, collect in [(("rds",), self.databases),
                                    (("trail", "trail_inventory", "monitoring"), self.trails),
                                    (("securityhub",), self.hubs),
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
