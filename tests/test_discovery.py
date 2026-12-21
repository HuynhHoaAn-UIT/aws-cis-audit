import contextlib
import io
import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch, call

from botocore.exceptions import ClientError
from test_audit_regression import AuditFixture, TRAIL, RDS_EVENT
from test_assigned_network import OWNER, REGION, fixture
import handler
from registry import GROUPS

TOPIC = f"arn:aws:sns:{REGION}:{OWNER}:audit"
DB = dict(DBInstanceIdentifier="existing", StorageEncrypted=True, AutoMinorVersionUpgrade=True,
          PubliclyAccessible=False, MultiAZ=True, DeletionProtection=True)


class ScheduledDiscovery(AuditFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        for name in ("sts", "ec2", "cloudfront", "elbv2", "elb", "apigateway", "apigatewayv2",
                     "logs"):
            self.clients[name] = Mock()
        self.clients["sts"].get_caller_identity.return_value = {
            "Account": OWNER, "Arn": f"arn:aws:sts::{OWNER}:assumed-role/demo/session"}
        self.clients["s3"] = Mock()
        self.clients["s3"].list_buckets.return_value = {"Buckets": []}
        self.clients["ec2"].describe_instances.return_value = {"Reservations": []}
        ec2 = self.clients["ec2"]
        ec2.describe_regions.return_value = {"Regions": [
            {"RegionName": REGION, "OptInStatus": "opt-in-not-required"},
            {"RegionName": "ap-east-1", "OptInStatus": "not-opted-in"}]}
        ec2.describe_vpcs.return_value = {"Vpcs": []}
        ec2.describe_security_groups.return_value = {"SecurityGroups": []}
        ec2.describe_security_group_rules.return_value = {"SecurityGroupRules": []}
        ec2.describe_network_interfaces.return_value = {"NetworkInterfaces": []}
        self.clients["cloudfront"].list_distributions.return_value = {
            "DistributionList": {"IsTruncated": False, "Quantity": 0}}
        self.clients["elbv2"].describe_load_balancers.return_value = {"LoadBalancers": []}
        self.clients["elb"].describe_load_balancers.return_value = {"LoadBalancerDescriptions": []}
        self.clients["apigateway"].get_rest_apis.return_value = {"items": []}
        self.clients["apigatewayv2"].get_apis.return_value = {"Items": []}
        self.clients["kms"].list_keys.return_value = {"Keys": []}
        self.clients["cloudtrail"].describe_trails.return_value = {"trailList": []}
        self.clients["rds"].describe_db_instances.return_value = {"DBInstances": []}

    def invoke(self, **env):
        stdout = io.StringIO()
        settings = dict(AWS_REGION=REGION, AUDIT_TOPIC_ARN=TOPIC, **env)
        with patch.dict(os.environ, settings, clear=True), patch("boto3.client", side_effect=self.client), \
                contextlib.redirect_stdout(stdout):
            result = handler.handler({"mode": "scheduled"}, SimpleNamespace(aws_request_id="discovery-test"))
        self.logs = [json.loads(line) for line in stdout.getvalue().splitlines()]
        return result

    def message(self):
        publish = self.clients["sns"].publish
        publish.assert_called_once()
        self.assertEqual(publish.call_args.kwargs["TopicArn"], TOPIC)
        return publish.call_args.kwargs["Message"]

    def test_empty_inventory_silent(self):
        self.assertEqual(self.invoke(), {"total": 0, "status": "empty"})
        self.clients["sns"].publish.assert_not_called()
        self.clients["ses"].send_email.assert_not_called()
        self.clients["cloudtrail"].get_trail.assert_not_called()
        self.clients["ec2"].describe_security_groups.assert_called_once()
        self.clients["apigatewayv2"].get_apis.assert_called_once()

    def test_rds_only_paginates_deduplicates_and_ignores_old_targets(self):
        read = self.clients["rds"].describe_db_instances
        read.side_effect = [{"DBInstances": [DB], "Marker": "page2"},
                            {"DBInstances": [DB, dict(DB, DBInstanceIdentifier="new", StorageEncrypted=False)]}]
        result = self.invoke(AUDIT_DISCOVERY="true", DB_ID="old", TRAIL_ARN=TRAIL, ENABLED_CONTROLS="4.5")
        self.assertEqual(read.call_args_list, [call(), call(Marker="page2")])
        self.assertEqual(result["total"], 8)
        body = self.message()
        self.assertIn("[PASS] 3.2.1", body)
        self.assertIn("[FAIL] 3.2.1", body)
        self.assertIn("us-east-1/existing", body)
        self.assertIn("us-east-1/new", body)
        for absent in ("CloudTrail", "KMS", "security group", "4.10", "5.3"):
            self.assertNotIn(absent, body)

    def test_denied_service_only_in_logs(self):
        self.clients["cloudtrail"].describe_trails.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied"}}, "DescribeTrails")
        self.clients["rds"].describe_db_instances.return_value = {"DBInstances": [DB]}
        self.assertEqual(self.invoke()["total"], 4)
        self.assertTrue(any("AccessDenied" in row.get("reason", "") for row in self.logs))
        body = self.message()
        self.assertIn("Incomplete coverage", body)
        self.assertNotIn("CloudTrail", body)
        self.assertNotIn("AccessDenied", body)

    def test_wrong_account_never_scans_or_sends(self):
        self.assertEqual(self.invoke(AUDIT_EXPECTED_ACCOUNT="222222222222")["status"], "incomplete")
        self.clients["rds"].describe_db_instances.assert_not_called()
        self.clients["sns"].publish.assert_not_called()

    def test_errors_only_silent(self):
        self.clients["rds"].describe_db_instances.return_value = {"DBInstances": [{"DBInstanceIdentifier": "x"}]}
        self.assertEqual(self.invoke()["status"], "incomplete")
        self.clients["sns"].publish.assert_not_called()

    def test_events_still_target_one_database(self):
        self.clients["rds"].describe_db_instances.return_value = {"DBInstances": [dict(DB, DBInstanceIdentifier="test-db")]}
        self.run_audit(RDS_EVENT, AUDIT_DISCOVERY="true", AUDIT_TOPIC_ARN=TOPIC)
        self.clients["sts"].get_caller_identity.assert_not_called()
        self.clients["rds"].describe_db_instances.assert_called_once_with(DBInstanceIdentifier="test-db")

    def test_all_registered_controls_with_real_checks(self):
        self.clients["s3"].list_buckets.return_value = {"Buckets": [{"Name": "demo"}]}
        self.clients["s3"].get_bucket_policy.return_value = {"Policy": "{}"}
        self.clients["s3"].get_public_access_block.return_value = {"PublicAccessBlockConfiguration": {}}
        self.clients["ec2"].describe_instances.return_value = {"Reservations": [{"Instances": [
            {"InstanceId": "i-demo", "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled"}},
            {"InstanceId": "i-old", "State": {"Name": "terminated"}}]}]}
        self.clients["rds"].describe_db_instances.return_value = {"DBInstances": [DB]}
        trail = dict(TrailARN=TRAIL, HomeRegion=REGION, IsMultiRegionTrail=True,
                     IncludeGlobalServiceEvents=True, LogFileValidationEnabled=True, KmsKeyId="key",
                     CloudWatchLogsLogGroupArn=f"arn:aws:logs:{REGION}:{OWNER}:log-group:trail:*")
        ct = self.clients["cloudtrail"]
        ct.describe_trails.return_value = {"trailList": [trail]}
        ct.get_trail.return_value = {"Trail": trail}
        ct.get_trail_status.return_value = {"IsLogging": True}
        ct.get_event_selectors.return_value = {"EventSelectors": [
            {"IncludeManagementEvents": True, "ReadWriteType": "All"}]}
        self.clients["kms"].list_keys.return_value = {"Keys": [{"KeyId": "key"}]}
        self.clients["kms"].describe_key.return_value = {"KeyMetadata": {
            "KeyId": "key", "Arn": f"arn:aws:kms:{REGION}:{OWNER}:key/key",
            "KeyManager": "CUSTOMER", "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT"}}
        self.clients["kms"].get_key_rotation_status.return_value = {"KeyRotationEnabled": True}
        self.clients["logs"].describe_log_groups.return_value = {"logGroups": [
            {"logGroupName": "trail", "arn": trail["CloudWatchLogsLogGroupArn"]}]}
        self.clients["logs"].describe_metric_filters.return_value = {"metricFilters": []}
        network = fixture()
        frontend = {"scope": network["scope"], "gaps": [], "frontends": [
            {"resource": "example", "region": REGION, "service": "alb", "logging": False}]}
        with patch("security_group_inventory.collect", return_value=network), \
                patch("frontend_inventory.collect", return_value=frontend):
            result = self.invoke()
        expected = {m.CONTROL_ID for modules in GROUPS.values() for m in modules}
        self.assertEqual(result["total"], len(expected), self.logs)
        body = self.message()
        for cid in expected:
            self.assertIn(f"] {cid} ", body)
        self.assertIn("(alb)", body)
        ct.get_trail.assert_called_once_with(Name=TRAIL)

    def test_multi_region_uses_home_kms_and_one_shadow_copy(self):
        west = "us-west-2"
        self.clients["ec2"].describe_regions.return_value["Regions"].append({
            "RegionName": west, "OptInStatus": "opted-in"})
        arn = TRAIL.replace(REGION, west)
        trail = dict(TrailARN=arn, HomeRegion=west, KmsKeyId="key")
        ct = self.clients["cloudtrail"]
        ct.describe_trails.return_value = {"trailList": [trail]}
        ct.get_trail.return_value = {"Trail": trail}
        kms = self.clients["kms", west] = Mock()
        kms.describe_key.return_value = {"KeyMetadata": {"KeyManager": "CUSTOMER"}}
        self.assertEqual(self.invoke(AUDIT_DISCOVERY_CONTROLS="4.5")["total"], 1)
        self.assertIn(arn, self.message())
        ct.get_trail.assert_called_once_with(Name=arn)
        kms.describe_key.assert_called_once_with(KeyId="key")
        self.clients["kms"].describe_key.assert_not_called()

    def test_event_controls_override_filters_discovery_and_sns(self):
        self.clients["rds"].describe_db_instances.return_value = {"DBInstances": [DB]}
        stdout = io.StringIO()
        settings = dict(AWS_REGION=REGION, AUDIT_TOPIC_ARN=TOPIC)
        with patch.dict(os.environ, settings, clear=True), patch("boto3.client", side_effect=self.client), \
                contextlib.redirect_stdout(stdout):
            result = handler.handler(
                {"mode": "scheduled", "controls": "3.2.3"},
                SimpleNamespace(aws_request_id="controls-filter-test"),
            )
        self.assertEqual(result["total"], 1)
        body = self.message()
        self.assertIn("[PASS] 3.2.3", body)
        self.assertNotIn("3.2.4", body)
        self.assertNotIn("3.2.1", body)

    def test_large_result_stays_within_sns_limit(self):
        self.clients["rds"].describe_db_instances.return_value = {
            "DBInstances": [dict(DB, DBInstanceIdentifier=f"instance-{i}") for i in range(850)]}
        self.assertEqual(self.invoke()["total"], 3400)
        body = self.message()
        self.assertLess(len(body.encode()), 262144)
        self.assertIn("More results in CloudWatch", body)
