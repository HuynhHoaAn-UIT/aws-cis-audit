"""Offline evidence only: no AWS credentials, account access or network calls."""
import contextlib
import copy
import importlib.util
import io
import json
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import boto3
from botocore.exceptions import ClientError
from botocore.stub import Stubber

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lambda" / "audit"))
import handler
from controls import cis_3_2_3_rds_private as private
from controls import cis_3_2_4_rds_multi_az as multi
from controls import cis_5_3_root_usage as root_usage
from controls import cis_5_4_iam_changes as iam_changes
from controls import cis_5_16_security_hub as securityhub
from controls import rds_extra_01_deletion_protection as deletion
from controls.monitoring_pipeline import PATTERNS, tokens
from monitoring_inventory import collect
from registry import GROUPS
from report import CONTROL_NAMES, send_report

spec = importlib.util.spec_from_file_location(
    "deletion_fix", ROOT / "lambda/remediation/fixes/rds_extra_01_deletion_protection.py")
fix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fix)

REGION = "ap-southeast-1"
TOPIC = f"arn:aws:sns:{REGION}:123456789012:audit"
ENV = {"AWS_REGION": REGION, "DB_ID": "lab-db", "TRAIL_ARN": "trail",
       "AUDIT_TOPIC_ARN": TOPIC}


def sdk_client(service):
    return boto3.client(service, region_name=REGION, aws_access_key_id="testing",
                        aws_secret_access_key="testing", aws_session_token="testing")


def inventory(control="5.3"):
    metric = {"metricNamespace": "CIS", "metricName": "Events", "metricValue": "1"}
    alarm = {
        "AlarmName": "CIS", "Namespace": "CIS", "MetricName": "Events",
        "Statistic": "Sum", "ComparisonOperator": "GreaterThanOrEqualToThreshold",
        "Threshold": 1, "EvaluationPeriods": 1, "Period": 300,
        "ActionsEnabled": True, "AlarmActions": [TOPIC],
    }
    return {
        "region": REGION,
        "filters": [{"filterName": "CIS", "logGroupName": "trail-logs",
                     "filterPattern": PATTERNS[control], "metricTransformations": [metric]}],
        "alarms": [alarm],
        "subscriptions": {TOPIC: [{"SubscriptionArn": TOPIC + ":confirmed"}]},
    }


class ControlTests(unittest.TestCase):
    def test_rds_flags_and_missing_evidence(self):
        for module, field, expected in (
                (private, "PubliclyAccessible", False), (multi, "MultiAZ", True),
                (deletion, "DeletionProtection", True)):
            with self.subTest(control=module.CONTROL_ID):
                db = {"DBInstanceIdentifier": "lab-db", field: expected}
                self.assertEqual(module.check(db)[1], "PASS" if module is deletion else "MANUAL")
                db[field] = not expected
                self.assertEqual(module.check(db)[1], "FAIL")
                for bad in (None, "true", 1):
                    db[field] = bad
                    self.assertEqual(module.check(db)[1], "ERROR")
                self.assertEqual(module.check({})[1], "ERROR")

    def test_securityhub_states(self):
        self.assertEqual(securityhub.check({"region": REGION})[1], "ERROR")
        self.assertEqual(securityhub.check({"region": REGION, "hub": None})[1], "FAIL")
        self.assertEqual(securityhub.check({"region": REGION, "hub": {}})[1], "ERROR")
        self.assertEqual(securityhub.check({"region": REGION, "hub": {"HubArn": "arn:hub"}})[1], "PASS")

    def test_monitoring_complete_pipeline_is_not_full_cis_pass(self):
        for module in (root_usage, iam_changes):
            row = module.check(inventory(module.CONTROL_ID))
            self.assertEqual(row[1], "MANUAL")
            self.assertEqual(len(json.loads(row[3])["verified_pipelines"]), 1)

    def test_missing_filters_is_fail(self):
        data = inventory()
        data["filters"] = []
        self.assertEqual(root_usage.check(data)[1], "FAIL")

    def test_broken_or_custom_pipeline_never_passes(self):
        for change in ("disabled", "pending", "wrong_metric", "custom", "dimensions"):
            data = inventory()
            if change == "disabled":
                data["alarms"][0]["ActionsEnabled"] = False
            elif change == "pending":
                data["subscriptions"][TOPIC][0]["SubscriptionArn"] = "PendingConfirmation"
            elif change == "wrong_metric":
                data["alarms"][0]["MetricName"] = "different"
            elif change == "custom":
                data["filters"][0]["filterPattern"] = '{$.userIdentity.type="Root"}'
            else:
                data["alarms"][0]["Dimensions"] = [{"Name": "X", "Value": "Y"}]
            row = root_usage.check(data)
            self.assertEqual(row[1], "MANUAL")
            self.assertNotIn("verified_pipelines", row[3])

    def test_whitespace_and_quotes_normalization(self):
        self.assertEqual(tokens('{ $.x = "Root" }'), tokens("{$.x=Root}"))
        self.assertNotEqual(tokens('{$.x="a b"}'), tokens('{$.x="ab"}'))

    def test_registry_ids_unique_and_all_named(self):
        ids = [module.CONTROL_ID for checks in GROUPS.values() for module in checks]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), set(CONTROL_NAMES))
        self.assertEqual(len(ids), 18)
        self.assertTrue({"3.1.1", "3.1.4", "6.7"} <= set(ids))


class HandlerTests(unittest.TestCase):
    def invoke(self, event, env, read):
        client = Mock()
        client.publish.return_value = {"MessageId": "local-message"}
        client.describe_key.return_value = {"KeyMetadata": {"KeyManager": "CUSTOMER"}}
        output = io.StringIO()
        with patch.dict(os.environ, env, clear=True), patch.object(
                handler, "read_resource", side_effect=read) as reader, patch.object(
                handler.boto3, "client", return_value=client), contextlib.redirect_stdout(output):
            result = handler.handler(event, SimpleNamespace(aws_request_id="offline-test"))
        return result, reader, client, [json.loads(line) for line in output.getvalue().splitlines()]

    def test_scheduled_all_six_new_controls_shared_reads(self):
        enabled = "3.2.3,3.2.4,5.3,5.4,5.16,RDS-EXTRA-01"
        def read(group, identifier):
            if group == "rds":
                return {"DBInstanceIdentifier": "lab-db", "PubliclyAccessible": False,
                        "MultiAZ": True, "DeletionProtection": True}
            if group == "monitoring":
                data = inventory()
                data["filters"] += inventory("5.4")["filters"]
                return data
            return {"region": REGION, "hub": {"HubArn": "arn:hub"}}
        result, reader, client, logs = self.invoke(
            {"mode": "scheduled"}, {**ENV, "ENABLED_CONTROLS": enabled}, read)
        self.assertEqual(result["total"], 6)
        self.assertEqual(reader.call_count, 3)
        self.assertEqual(client.publish.call_count, 1)
        summary = next(row for row in logs if row["action"] == "audit_summary")
        self.assertEqual(summary["counts"], {"MANUAL": 4, "PASS": 2})

    def test_legacy_defaults_do_not_read_new_services(self):
        def read(group, identifier):
            return ({"DBInstanceIdentifier": "lab-db", "StorageEncrypted": True,
                     "AutoMinorVersionUpgrade": True} if group == "rds"
                    else {"TrailARN": "arn:trail", "KmsKeyId": "key"})
        result, reader, _, _ = self.invoke({"mode": "scheduled"}, ENV, read)
        self.assertEqual(result["total"], 3)
        self.assertEqual([call.args[0] for call in reader.call_args_list], ["rds", "trail"])

    def test_access_denied_is_error_and_other_group_continues(self):
        def read(group, identifier):
            if group == "monitoring":
                raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "denied"}}, "DescribeAlarms")
            return {"region": REGION, "hub": {"HubArn": "arn:hub"}}
        _, _, _, logs = self.invoke({"mode": "scheduled"},
                                   {**ENV, "ENABLED_CONTROLS": "5.3,5.4,5.16"}, read)
        statuses = [row["status"] for row in logs if row["action"] == "control_result"]
        self.assertEqual(statuses, ["ERROR", "ERROR", "PASS"])

    def test_missing_target_is_error_not_crash(self):
        result, reader, _, logs = self.invoke(
            {"mode": "scheduled"}, {"AWS_REGION": REGION, "AUDIT_TOPIC_ARN": TOPIC,
                                    "ENABLED_CONTROLS": "3.2.3"}, Mock())
        self.assertEqual(result["total"], 1)
        reader.assert_not_called()
        self.assertEqual(next(row for row in logs if row["action"] == "control_result")["status"], "ERROR")

    def test_unrelated_event_ignored(self):
        result, reader, client, _ = self.invoke({}, ENV, Mock())
        self.assertEqual(result, {"status": "ignored"})
        reader.assert_not_called()
        client.publish.assert_not_called()

    def test_event_routing(self):
        for source, service, name, group in (
                ("aws.cloudwatch", "monitoring.amazonaws.com", "PutMetricAlarm", "monitoring"),
                ("aws.logs", "logs.amazonaws.com", "PutMetricFilter", "monitoring")):
            event = {"source": source, "detail-type": "AWS API Call via CloudTrail",
                     "detail": {"eventSource": service, "eventName": name}}
            self.assertEqual(handler.select_groups(event, "db", "trail")[1], [group])
            event["detail"]["errorCode"] = "AccessDenied"
            self.assertEqual(handler.select_groups(event, "db", "trail")[1], [])
        self.assertEqual(handler.select_groups({
            "source": "aws.rds", "detail-type": "RDS DB Instance Event",
            "detail": {"SourceIdentifier": "db"}}, "db", "trail")[1], ["rds"])
        self.assertEqual(handler.select_groups({
            "source": "aws.cloudtrail", "detail-type": "AWS API Call via CloudTrail",
            "detail": {"eventSource": "cloudtrail.amazonaws.com", "eventName": "UpdateTrail",
                       "requestParameters": {"name": "trail"}}}, "db", "trail")[1], ["trail"])

    def test_securityhub_sdk_error_classification(self):
        for code, expected in (("ResourceNotFoundException", None),
                               ("InvalidAccessException", ClientError),
                               ("AccessDeniedException", ClientError)):
            client = sdk_client("securityhub")
            with Stubber(client) as stub, patch.object(handler.boto3, "client", return_value=client):
                stub.add_client_error("describe_hub", service_error_code=code,
                                      service_message="test", expected_params={})
                if expected:
                    with self.assertRaises(expected):
                        handler.read_resource("securityhub", REGION)
                else:
                    self.assertIsNone(handler.read_resource("securityhub", REGION)["hub"])
                stub.assert_no_pending_responses()

    def test_ses_report_still_works(self):
        client = Mock()
        client.send_email.return_value = {"MessageId": "ses-local"}
        with patch.dict(os.environ, {**ENV, "SENDER": "sender@example.com", "RECIPIENT": "receiver@example.com"}):
            result = send_report(client, {"MANUAL": 1}, [("5.3", "MANUAL", REGION, "review")])
        self.assertEqual(result["ses_message_id"], "ses-local")
        self.assertIn(CONTROL_NAMES["5.3"], client.send_email.call_args.kwargs["Message"]["Body"]["Text"]["Data"])


class InventoryTests(unittest.TestCase):
    def test_sdk_pagination_and_pipeline_inventory(self):
        clients = {name: sdk_client(name) for name in ("cloudtrail", "logs", "cloudwatch", "sns")}
        trail_arn = f"arn:aws:cloudtrail:{REGION}:123456789012:trail/audit"
        data = inventory()
        with contextlib.ExitStack() as stack:
            stubs = {name: stack.enter_context(Stubber(client)) for name, client in clients.items()}
            stubs["cloudtrail"].add_response("describe_trails", {"trailList": [{
                "TrailARN": trail_arn, "IsMultiRegionTrail": True, "IncludeGlobalServiceEvents": True,
                "CloudWatchLogsLogGroupArn": f"arn:aws:logs:{REGION}:123456789012:log-group:trail-logs:*",
            }]}, {"includeShadowTrails": False})
            stubs["cloudtrail"].add_response("get_trail_status", {"IsLogging": True}, {"Name": trail_arn})
            metric_filter = copy.deepcopy(data["filters"][0])
            metric_filter.pop("logGroupName")
            stubs["logs"].add_response("describe_metric_filters",
                                      {"metricFilters": [], "nextToken": "page-2"},
                                      {"logGroupName": "trail-logs"})
            stubs["logs"].add_response("describe_metric_filters", {"metricFilters": [metric_filter]},
                                      {"logGroupName": "trail-logs", "nextToken": "page-2"})
            stubs["cloudwatch"].add_response("describe_alarms",
                                            {"MetricAlarms": [], "NextToken": "page-2"},
                                            {"AlarmTypes": ["MetricAlarm"]})
            stubs["cloudwatch"].add_response("describe_alarms", {"MetricAlarms": data["alarms"]},
                                            {"AlarmTypes": ["MetricAlarm"], "NextToken": "page-2"})
            stubs["sns"].add_response("list_subscriptions_by_topic",
                                      {"Subscriptions": [], "NextToken": "page-2"}, {"TopicArn": TOPIC})
            stubs["sns"].add_response("list_subscriptions_by_topic",
                                      {"Subscriptions": data["subscriptions"][TOPIC]},
                                      {"TopicArn": TOPIC, "NextToken": "page-2"})
            stack.enter_context(patch("monitoring_inventory.boto3.client",
                                      side_effect=lambda name, **kw: clients[name]))
            self.assertEqual(collect(REGION), data)
            for stub in stubs.values():
                stub.assert_no_pending_responses()

    def test_unrelated_alarm_does_not_require_sns_permissions(self):
        clients = {name: Mock() for name in ("cloudtrail", "logs", "cloudwatch", "sns")}
        clients["cloudtrail"].describe_trails.return_value = {"trailList": []}
        clients["cloudwatch"].get_paginator.return_value.paginate.return_value = [
            {"MetricAlarms": [{"AlarmName": "cpu", "AlarmActions": [TOPIC]}]}]
        with patch("monitoring_inventory.boto3.client", side_effect=lambda name, **kw: clients[name]):
            self.assertEqual(collect(REGION)["subscriptions"], {})
        clients["sns"].get_paginator.assert_not_called()

    def test_inactive_trail_has_no_filters(self):
        clients = {name: Mock() for name in ("cloudtrail", "logs", "cloudwatch", "sns")}
        clients["cloudtrail"].describe_trails.return_value = {"trailList": [{
            "TrailARN": "trail", "IsMultiRegionTrail": True, "IncludeGlobalServiceEvents": True,
            "CloudWatchLogsLogGroupArn": "arn:aws:logs:region:account:log-group:group:*"}]}
        clients["cloudtrail"].get_trail_status.return_value = {"IsLogging": False}
        clients["cloudwatch"].get_paginator.return_value.paginate.return_value = [{"MetricAlarms": []}]
        with patch("monitoring_inventory.boto3.client", side_effect=lambda name, **kw: clients[name]):
            self.assertEqual(collect(REGION)["filters"], [])
        clients["logs"].get_paginator.assert_not_called()


class RemediationTests(unittest.TestCase):
    def client(self, protected=False, owner="tri"):
        client = Mock()
        client.describe_db_instances.return_value = {"DBInstances": [{
            "DBInstanceIdentifier": "lab-db", "DBInstanceArn": "arn:db",
            "DeletionProtection": protected}]}
        client.list_tags_for_resource.return_value = {"TagList": [{"Key": "AuditOwner", "Value": owner}]}
        return client

    def test_dry_run_default(self):
        client = self.client()
        self.assertEqual(fix.apply(client, "lab-db", owner_tag_value="tri")["status"], "dry-run")
        client.modify_db_instance.assert_not_called()

    def test_tag_guard_and_idempotency(self):
        for protected, owner in ((False, "someone-else"), (True, "tri")):
            client = self.client(protected, owner)
            self.assertEqual(fix.apply(client, "lab-db", owner_tag_value="tri", dry_run=False)["status"], "skipped")
            client.modify_db_instance.assert_not_called()

    def test_apply_and_verify_without_apply_immediately(self):
        client = self.client()
        before = client.describe_db_instances.return_value
        after = copy.deepcopy(before)
        after["DBInstances"][0]["DeletionProtection"] = True
        client.describe_db_instances.side_effect = [before, after]
        self.assertEqual(fix.apply(client, "lab-db", owner_tag_value="tri", dry_run=False)["status"], "fixed")
        client.modify_db_instance.assert_called_once_with(DBInstanceIdentifier="lab-db", DeletionProtection=True)

    def test_empty_scope_rejected(self):
        with self.assertRaises(ValueError):
            fix.apply(Mock(), "", owner_tag_value="tri")


if __name__ == "__main__":
    unittest.main()
