from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
from threading import Event
from types import SimpleNamespace
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from test_scoped_deployment import ROUTER, SCRIPT, TemplateView, aws_event, routing_env
from test_scoped_remediation import ACCOUNT, EGRESS_RULE, GROUP, GROUP_ARN, IPV6_RULE, ROOT, TOPIC, TRAIL
from test_scoped_remediation import ENV, ScopedFixture, aws_error, network, request, rule, trail


def writer_env(control="4.2", enabled="true"):
    return {**routing_env(control, mode="remediate", enabled="false"),
            "REMEDIATION_EVENT_WRITES_ENABLED": enabled}


class EventWriterTests(ScopedFixture):
    def test_default_and_observer_flag_alone_never_enable_event_writes(self):
        event = aws_event()
        event["EnableRemediationEvents"] = "true"
        self.assertEqual(self.invoke(event)["status"], "BLOCKED")
        self.assertEqual(self.invoke(event, **routing_env("4.2", "remediate"))["status"], "BLOCKED")
        self.assertEqual(self.invoke(event, **writer_env(enabled="false"))["status"], "BLOCKED")
        self.clients["sts"].get_caller_identity.assert_not_called()
        self.clients["cloudtrail"].update_trail.assert_not_called()

    def test_observer_and_dry_run_still_read_only_with_writer_flag_and_payload_override(self):
        for mode, expected in (("audit-only", "NOOP"), ("dry-run", "PLANNED")):
            with self.subTest(mode=mode):
                event = aws_event()
                event["mode"] = "remediate"
                event["detail"]["allowlist"] = ["*"]
                result = self.invoke(event, **routing_env("4.2", mode), REMEDIATION_EVENT_WRITES_ENABLED="true")
                self.assertEqual((result["status"], result["mode"]), (expected, mode))
                self.assertEqual(result["finding"]["status"], "FAIL")
        self.clients["cloudtrail"].update_trail.assert_not_called()

    def test_event_writer_reads_fresh_state_and_changes_only_approved_flag(self):
        event = aws_event()
        event["detail"]["requestParameters"]["enableLogFileValidation"] = True
        self.clients["cloudtrail"].get_trail.side_effect = [trail(), trail(), trail(True)]
        result = self.invoke(event, **writer_env())
        self.assertEqual((result["status"], result["reaudit"]["status"]), ("REMEDIATED", "PASS"))
        self.assertEqual(result["routed_event"]["cloudtrail_event_id"], event["detail"]["eventID"])
        self.assertEqual(result["resource_arn"], TRAIL)
        self.clients["cloudtrail"].update_trail.assert_called_once_with(Name=TRAIL, EnableLogFileValidation=True)

    def test_event_writer_rejects_wrong_scope_and_extra_allowlisted_resource(self):
        different = aws_event()
        different["detail"]["requestParameters"]["name"] = "unapproved-trail"
        wrong_account = aws_event()
        wrong_account["account"] = "222222222222"
        wrong_region = aws_event()
        wrong_region["region"] = "us-west-2"
        wrong_partition = aws_event()
        wrong_partition["detail"]["requestParameters"]["name"] = TRAIL.replace("arn:aws:", "arn:aws-cn:")
        for event in (different, wrong_account, wrong_region, wrong_partition):
            with self.subTest(event=event):
                self.assertEqual(self.invoke(event, **writer_env())["status"], "BLOCKED")
        result = self.invoke(aws_event(), **writer_env(), REMEDIATION_42_TRAIL_ARNS=TRAIL + "," + TRAIL + "-other")
        self.assertEqual(result["status"], "BLOCKED")
        self.clients["sts"].get_caller_identity.assert_not_called()

    def test_self_generated_update_and_network_revoke_never_write(self):
        event = aws_event()
        event["detail"]["userIdentity"] = {"type": "AssumedRole",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/observer/session",
            "sessionContext": {"sessionIssuer": {"arn": ROUTER}}}
        self.assertIn("produced by a scoped remediation role", self.invoke(event, **writer_env())["error"])
        revoke = aws_event("6.5", api="RevokeSecurityGroupEgress")
        self.assertEqual(self.invoke(revoke, **writer_env("6.5"))["status"], "BLOCKED")
        self.clients["sts"].get_caller_identity.assert_not_called()

    def test_notification_failure_then_warm_duplicate_and_cold_replay_keep_one_write(self):
        from event_adapter import _seen

        event = aws_event()
        client = self.clients["cloudtrail"]
        client.get_trail.side_effect = [trail(), trail(), trail(True), trail(True)]
        self.clients["sns"].publish.side_effect = aws_error("AccessDenied")
        options = {**writer_env(), "REMEDIATION_TOPIC_ARN": TOPIC}
        first = self.invoke(event, **options)
        self.assertEqual(first["status"], "REMEDIATED")
        self.assertEqual(first["notification"]["status"], "FAILED")
        self.assertEqual(self.invoke(event, **options)["error"], "Duplicate CloudTrail event")
        with patch.dict(_seen, clear=True):
            replay = self.invoke(event, **options)
        self.assertEqual(replay["status"], "NOOP")
        self.assertEqual(replay["notification"]["status"], "NOT_ATTEMPTED")
        client.update_trail.assert_called_once()
        self.clients["sns"].publish.assert_called_once()

    def test_concurrent_event_cannot_enter_while_first_writer_is_in_flight(self):
        from scoped_handler import handler

        client = self.clients["cloudtrail"]
        entered, release = Event(), Event()
        client.get_trail.side_effect = [trail(), trail(), trail(True)]

        def pause_write(**params):
            entered.set()
            if not release.wait(timeout=5):
                raise RuntimeError("test writer did not resume")
            return {"ResponseMetadata": {"RequestId": "fixture-update"}}

        client.update_trail.side_effect = pause_write
        context = SimpleNamespace(aws_request_id="fixture-writer")
        with patch.dict(os.environ, {**ENV, **writer_env()}, clear=True), \
                patch("boto3.client", side_effect=lambda service, **opts: self.clients[service]), \
                contextlib.redirect_stdout(io.StringIO()), ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(handler, aws_event(), context)
            try:
                self.assertTrue(entered.wait(timeout=2))
                for invocation in (aws_event(), request()):
                    second = pool.submit(handler, invocation, context).result(timeout=2)
                    self.assertEqual(second["status"], "BLOCKED")
                    self.assertIn("in progress", second["error"])
                    self.assertEqual(second["aws_requests"], [])
            finally:
                release.set()
            self.assertEqual(first.result(timeout=5)["status"], "REMEDIATED")
        client.update_trail.assert_called_once()
        self.clients["sts"].get_caller_identity.assert_called_once()

    def test_event_writer_reaudit_failure_is_not_success(self):
        client = self.clients["cloudtrail"]
        client.get_trail.side_effect = [trail(), trail(), aws_error("AccessDenied")]
        result = self.invoke(aws_event(), **writer_env())
        self.assertEqual((result["status"], result["reaudit"]["status"]), ("NOT_VERIFIED", "NOT_VERIFIED"))
        client.update_trail.assert_called_once()

    def test_event_writer_iam_denial_cannot_be_reported_as_success(self):
        client = self.clients["cloudtrail"]
        client.get_trail.side_effect = [trail(), trail(), trail()]
        client.update_trail.side_effect = aws_error("AccessDenied")
        result = self.invoke(aws_event(), **writer_env())
        self.assertEqual((result["status"], result["reaudit"]["status"]), ("FAILED", "FAIL"))
        self.assertEqual(result["executed_actions"][0]["error"], "AccessDenied")
        client.update_trail.assert_called_once()

    def test_event_writer_6_4_preserves_exact_ids_and_management_gate(self):
        ipv6 = rule(IPV6_RULE, "CidrIpv6", "::/0")
        egress = rule(EGRESS_RULE, "CidrIpv4", "0.0.0.0/0", egress=True)
        before = network([ipv6, egress])
        self.set_network(before, before, before, network([egress]))
        blocked = self.invoke(aws_event("6.4"), **writer_env("6.4"), REMEDIATION_64_ACCESS_REVIEW_ARNS="")
        self.assertEqual(blocked["status"], "BLOCKED")
        result = self.invoke(aws_event("6.4"), **writer_env("6.4"))
        self.assertEqual(result["status"], "REMEDIATED")
        ec2 = self.clients["ec2"]
        ec2.revoke_security_group_ingress.assert_called_once_with(GroupId=GROUP, SecurityGroupRuleIds=[IPV6_RULE])
        ec2.revoke_security_group_egress.assert_not_called()

    def test_event_writer_6_5_preserves_partial_state_when_eni_appears(self):
        ipv6 = rule(IPV6_RULE, "CidrIpv6", "::/0")
        egress = rule(EGRESS_RULE, "CidrIpv4", "0.0.0.0/0", egress=True)
        before = network([ipv6, egress], name="default")
        attached = network([egress], name="default", member=True)
        self.set_network(before, before, attached, attached)
        result = self.invoke(aws_event("6.5"), **writer_env("6.5"))
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(result["after"]["member_eni_ids"], ["eni-00000000000000001"])
        self.assertEqual(result["reaudit"]["remaining_rule_ids"], [EGRESS_RULE])
        self.clients["ec2"].revoke_security_group_ingress.assert_called_once()
        self.clients["ec2"].revoke_security_group_egress.assert_not_called()


class EventWriterTemplateTests(unittest.TestCase):
    def test_opt_in_requires_writer_mode_and_disallows_observer_flag(self):
        self.assertNotIn("EventPermission", TemplateView(ExecutionMode="remediate").resources())
        observer = TemplateView(EnableRemediationEvents="true")
        self.assertNotIn("EventRule", observer.resources())
        self.assertTrue(observer.rejected_rules())
        both = TemplateView(ExecutionMode="remediate", EnableAuditEvents="true", EnableRemediationEvents="true")
        self.assertTrue(both.rejected_rules())
        self.assertNotIn("EventRule", both.resources())

    def test_opted_in_writer_keeps_exact_iam_and_function_serialization(self):
        for control, arn, expected in [
            ("4.2", TRAIL, {"cloudtrail:UpdateTrail"}),
            ("6.4", GROUP_ARN, {"ec2:RevokeSecurityGroupIngress"}),
            ("6.5", GROUP_ARN, {"ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress"}),
        ]:
            with self.subTest(control=control):
                view = TemplateView(ControlId=control, ExecutionMode="remediate", EnableRemediationEvents="true",
                                    ManagementPorts="22,3389", ManagementPathReviewed="true")
                self.assertEqual(view.rejected_rules(), set())
                resources = view.resources()
                function = resources["Function"]["Properties"]
                self.assertEqual(function["ReservedConcurrentExecutions"], 1)
                self.assertEqual(function["Environment"]["Variables"]["REMEDIATION_EVENT_WRITES_ENABLED"], "true")
                self.assertEqual(function["Environment"]["Variables"]["REMEDIATION_EVENTS_ENABLED"], "false")
                self.assertEqual(resources["EventPermission"]["Properties"]["SourceArn"], "EventRule.Arn")
                self.assertEqual(resources["EventRule"]["Properties"]["Targets"][0]["Arn"], "Function.Arn")
                statements = resources["Role"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
                writes = {row["Action"]: row["Resource"] for row in statements
                          if row["Sid"] in {"UpdateTargetTrail", "RevokeTargetIngress", "RevokeTargetEgress"}}
                self.assertEqual(writes, dict.fromkeys(expected, arn))


@unittest.skipUnless(shutil.which("powershell") or shutil.which("pwsh"), "PowerShell required")
class EventWriterPackageTests(unittest.TestCase):
    def test_example_builds_writer_opt_in_package_and_rejects_read_only_mode(self):
        shell = shutil.which("powershell") or shutil.which("pwsh")
        flags = ["-NoProfile", "-ExecutionPolicy", "RemoteSigned"] if os.name == "nt" else ["-NoProfile"]
        example = ROOT / "examples/scoped-remediation-4-2-event-writer.json"
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            output = home / "writer"
            built = subprocess.run([shell, *flags, "-File", str(SCRIPT), "-Configuration", str(example),
                                    "-OutputDirectory", str(output)], text=True, capture_output=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stderr)
            manifest = json.loads((output / "deployment-manifest.json").read_text(encoding="utf-8-sig"))
            params = {row["ParameterKey"]: row["ParameterValue"] for row in
                      json.loads((output / "parameters.json").read_text(encoding="utf-8-sig"))}
            self.assertEqual(params["EnableRemediationEvents"], "true")
            self.assertEqual(params["EnableAuditEvents"], "false")
            self.assertTrue(manifest["eventbridge_remediation"])
            self.assertFalse(manifest["eventbridge_observation"])
            archive = output / "remediation.zip"
            with ZipFile(archive) as bundle:
                self.assertIn("event_adapter.py", bundle.namelist())
            import sys
            smoke = subprocess.run([sys.executable, "-B", "-c",
                                    "import sys; sys.path.insert(0, sys.argv[1]); "
                                    "import scoped_handler; print(','.join(scoped_handler.FIXES))", str(archive)],
                                   check=True, text=True, capture_output=True, cwd=temp, timeout=20)
            self.assertEqual(smoke.stdout.strip(), "4.2,6.4,6.5")
            config = json.loads(example.read_text(encoding="utf-8"))
            bad = home / "bad.json"
            bad.write_text(json.dumps({**config, "ExecutionMode": "dry-run"}), encoding="utf-8")
            no_output = home / "invalid"
            failed = subprocess.run([shell, *flags, "-File", str(SCRIPT), "-Configuration", str(bad),
                                     "-OutputDirectory", str(no_output)], text=True, capture_output=True, timeout=30)
            self.assertNotEqual(failed.returncode, 0)
            self.assertFalse(no_output.exists())
