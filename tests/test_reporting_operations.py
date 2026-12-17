from base64 import b64decode
from contextlib import redirect_stdout
from hashlib import sha256
import io
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import boto3
from botocore.exceptions import ClientError, ReadTimeoutError
from botocore.stub import ANY, Stubber

from test_cis_reporting import AFTER, SCOPE, audit_row, by_id, manual_case, run_input, validation_operation
from test_event_writer import writer_env
from test_scoped_deployment import aws_event
from test_scoped_remediation import ENV, REGION, TRAIL, TOPIC, ScopedFixture, trail


ROOT = Path(__file__).resolve().parents[1]
BUCKET = "nt542-fixture-reports"
ACCOUNT = SCOPE["account"]
OPTIONS = {"REPORT_UPLOAD_ENABLED": "true", "REPORT_BUCKET": BUCKET, "REPORT_PREFIX": "team/nt542"}
CONTEXT = SimpleNamespace(aws_request_id="reporting-test", invoked_function_arn=(
    f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fixture"), get_remaining_time_in_millis=lambda: 60_000)


class StorageTests(unittest.TestCase):
    def setUp(self):
        from reporting.storage import Storage
        self.s3 = Mock()
        self.storage = Storage(self.s3, BUCKET, "team/nt542", ACCOUNT)

    def publish(self):
        from reporting.render import report_artifacts
        from reporting.reports import build_reports
        report = build_reports(run_input(), ROOT)["audit"]
        return self.storage.publish("audit", "fixture-run", AFTER, report_artifacts("audit", report))

    def test_report_commit_is_last_and_checksums_cover_exact_bytes(self):
        result = self.publish()
        self.assertEqual(result["upload_status"], "UPLOADED")
        calls = [call.kwargs for call in self.s3.put_object.call_args_list]
        prefix = f"team/nt542/audit/{ACCOUNT}/2026-12-01/fixture-run/"
        for args, (name, content_type) in zip(calls, [
                ("audit-report.html", "text/html; charset=utf-8"),
                ("audit-report.json", "application/json"),
                ("manifest.json", "application/json")], strict=True):
            self.assertEqual(args["Key"], prefix + name)
            self.assertEqual(args["ContentType"], content_type)
            self.assertEqual(args["IfNoneMatch"], "*")
            self.assertEqual(args["ExpectedBucketOwner"], ACCOUNT)
            self.assertEqual(args["ServerSideEncryption"], "AES256")
            self.assertEqual(b64decode(args["ChecksumSHA256"]), sha256(args["Body"]).digest())
        manifest = json.loads(calls[-1]["Body"])
        self.assertEqual(manifest["artifacts"][0]["sha256"], sha256(calls[0]["Body"]).hexdigest())

    def test_collision_and_timeout_never_commit_a_partial_pair(self):
        html_uploaded = {}
        for error, label in (
                (ClientError({"Error": {"Code": "PreconditionFailed"}}, "PutObject"), "COLLISION"),
                (ClientError({"Error": {"Code": "AccessDenied"}}, "PutObject"), "ACCESS_DENIED"),
                (ReadTimeoutError(endpoint_url="https://s3.example.invalid"), "UNCONFIRMED")):
            with self.subTest(label=label):
                self.s3.reset_mock()
                self.s3.put_object.side_effect = [html_uploaded, error]
                result = self.publish()
                self.assertEqual(result["upload_status"], "PARTIAL")
                self.assertEqual(result["error"], label)
                self.assertNotIn("manifest_key", result)
                self.assertEqual(self.s3.put_object.call_count, 2)

    def test_path_validation_fails_before_client_calls(self):
        from reporting.storage import Storage
        for prefix in ("", "../reports", "reports/*", "/reports", "report//prefix"):
            with self.assertRaises(ValueError):
                Storage(self.s3, BUCKET, prefix, ACCOUNT)
        with self.assertRaises(ValueError):
            self.storage.publish("audit", "a/../../b", AFTER, {})
        self.s3.put_object.assert_not_called()

    def test_s3_contract_matches_botocore_model_and_duplicate_cannot_overwrite(self):
        from reporting.runtime import client_config
        from reporting.storage import Storage, OCTETS
        s3 = boto3.client("s3", region_name=REGION, aws_access_key_id="fixture", aws_secret_access_key="fixture",
                          config=client_config())
        storage = Storage(s3, BUCKET, "nt542", ACCOUNT)
        key = f"nt542/evidence/manual/{ACCOUNT}/raw/4.1/2026-12-01/run/proof.bin"
        with Stubber(s3) as stub:
            stub.add_client_error("put_object", "PreconditionFailed", http_status_code=412, expected_params={
                "Bucket": BUCKET, "Key": key, "Body": b"fixture", "ContentType": OCTETS, "ExpectedBucketOwner": ACCOUNT,
                "IfNoneMatch": "*", "ServerSideEncryption": "AES256", "ChecksumSHA256": ANY,
                "Metadata": {"run-id": "run", "report-type": "manual-evidence", "sha256": sha256(b"fixture").hexdigest()}})
            outcome = storage.publish("manual-evidence", "run", AFTER, {"proof.bin": (b"fixture", OCTETS)}, control="4.1")
            stub.assert_no_pending_responses()
        self.assertEqual(outcome["error"], "COLLISION")
        self.assertEqual(outcome["upload_status"], "FAILED")

    def test_publish_compliance_and_manual_evidence_with_distinct_paths(self):
        from tempfile import TemporaryDirectory
        from reporting.workflows import publish_input
        with TemporaryDirectory() as directory:
            root = Path(directory)
            document = run_input()
            document["audit"]["before"]["rows"] = [audit_row("4.1", "FAIL")]
            document["audit"]["after"] = {"observed_at": AFTER, "rows": [audit_row("4.1", "MANUAL")]}
            document["manual"] = [manual_case(root, "4.1")]
            for kind, relative in (
                    ("manual-evidence", f"evidence/manual/{ACCOUNT}/raw/4.1/"),
                    ("manual-review", f"evidence/manual/{ACCOUNT}/decisions/4.1/"),
                    ("compliance", f"compliance/{ACCOUNT}/")):
                result = publish_input(self.storage, kind, document, root, AFTER, control="4.1")
                self.assertEqual(result["upload_status"], "UPLOADED")
                self.assertIn(relative, result["manifest_key"])
                if kind == "manual-review":
                    record = json.loads(self.s3.put_object.call_args_list[-2].kwargs["Body"])
                    self.assertEqual(record["reviewer_identity"], "SELF_ASSERTED")
                    self.assertFalse(record["authenticated_approval"])
            document["manual"][0]["review"]["scope"]["resources"] = ["different"]
            with self.assertRaises(ValueError):
                publish_input(self.storage, "manual-review", document, root, AFTER, control="4.1")

    def test_local_verifier_detects_tampering_and_a_manifest_without_a_complete_pair(self):
        from reporting.workflows import verify_bundle
        self.publish()
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            for call in self.s3.put_object.call_args_list:
                args = call.kwargs
                (root / args["Key"].rsplit("/", 1)[-1]).write_bytes(args["Body"])
            manifest = root / "manifest.json"
            self.assertEqual(verify_bundle(manifest)["run_id"], "fixture-run")
            report = root / "audit-report.html"
            report.write_bytes(b"altered")
            with self.assertRaisesRegex(ValueError, "does not match"):
                verify_bundle(manifest)
            incomplete = json.loads(manifest.read_bytes())
            incomplete["artifacts"].pop(0)
            manifest.write_text(json.dumps(incomplete), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Both HTML and JSON"):
                verify_bundle(manifest)

    def test_verify_cli_in_standard_library_only_python(self):
        self.publish()
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for call in self.s3.put_object.call_args_list:
                args = call.kwargs
                (root / args["Key"].rsplit("/", 1)[-1]).write_bytes(args["Body"])
            command = [sys.executable, "-I", "-S", "-B", str(ROOT / "scripts/Publish-CisReports.py"),
                       "verify", "--manifest", str(root / "manifest.json")]
            result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Verified 2 artifacts", result.stdout)
            (root / "audit-report.json").write_bytes(b"tampered")
            result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=20)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match manifest", result.stderr)

    def test_local_and_s3_artifacts_match_for_all_six_synthetic_reports(self):
        from reporting.render import write_reports
        from reporting.reports import build_reports
        from reporting.workflows import publish_input
        fixtures = ROOT / "examples/reporting"
        data = json.loads((fixtures / "input.json").read_bytes())
        reports = build_reports(data, fixtures)
        with TemporaryDirectory() as directory:
            destination = Path(directory) / "first"
            second = Path(directory) / "second"
            write_reports(reports, destination)
            write_reports(build_reports(data, fixtures), second)
            for kind in reports:
                self.s3.reset_mock()
                result = publish_input(self.storage, kind, data, fixtures, AFTER)
                self.assertEqual(result["upload_status"], "UPLOADED")
                for call in self.s3.put_object.call_args_list[:-1]:
                    args = call.kwargs
                    name = args["Key"].rsplit("/", 1)[-1]
                    self.assertEqual(args["Body"], (destination / name).read_bytes())
                    self.assertEqual(args["Body"], (second / name).read_bytes())


@unittest.skipUnless(shutil.which("pwsh") or shutil.which("powershell"), "PowerShell required")
class AuditDeployRoleTests(unittest.TestCase):
    def run_preflight(self, scenario):
        shell = shutil.which("pwsh") or shutil.which("powershell")
        flags = ["-NoProfile", "-ExecutionPolicy", "RemoteSigned"] if os.name == "nt" else ["-NoProfile"]
        stub = """
param($Deploy, $Scenario, $Python)
$ErrorActionPreference = 'Stop'
$account = '841502303434'
$suiteRole = "arn:aws:iam::${account}:role/ReportWriter"
function aws {
    $global:LASTEXITCODE = 0
    switch ("$($args[0]) $($args[1])") {
        'sts get-caller-identity' { $account }
        'lambda list-functions' { 'nt542-cis-audit' }
        'lambda get-function-configuration' {
            $currentRole = if ($Scenario -eq 'wrong-role') { "$suiteRole-other" } else { $suiteRole }
            @{Role=$currentRole; Timeout=180; Variables=@{}} | ConvertTo-Json -Compress
        }
        'iam simulate-principal-policy' {
            $resources = @($args | Where-Object { $_ -like 'arn:aws:s3:::nt542-approved/audit-scope/*' })
            if ($resources.Count -ne 6 -or $suiteRole -cnotin $args) { throw 'Unexpected simulation scope' }
            if ($Scenario -eq 'unavailable') { $global:LASTEXITCODE = 254; return }
            @{EvaluationResults=@($resources | ForEach-Object {
                $decision = if ($Scenario -eq 'overbroad' -or ($_ -like '*/audit/*' -and $Scenario -ne 'denied')) {
                    'allowed'
                } else { 'implicitDeny' }
                @{EvalActionName='s3:PutObject'; EvalResourceName=$_; EvalDecision=$decision}
            })} | ConvertTo-Json -Depth 5 -Compress
        }
        'lambda update-function-code' { 'MOCK_MUTATION_OBSERVED' }
        'lambda update-function-configuration' {
            if ('--role' -in $args) { throw 'Unexpected role mutation' }
            'MOCK_CONFIG_OBSERVED'
        }
        'lambda wait' { }
        default { throw "Unexpected AWS call $($args[0]) $($args[1])" }
    }
}
& $Deploy -Sender audit@example.invalid -RoleArn $suiteRole -ReportUploadEnabled true -ReportBucket nt542-approved -ReportPrefix audit-scope -PythonExe $Python
    """.strip()
        with TemporaryDirectory() as directory:
            script = Path(directory) / "mock.ps1"
            script.write_text(stub, encoding="utf-8")
            return subprocess.run([shell, *flags, "-File", str(script), str(ROOT / "scripts/Deploy-Nt542Audit.ps1"),
                                   scenario, sys.executable], capture_output=True, text=True, timeout=30)

    def test_wrong_role_denied_or_unavailable_permission_stops_before_deploy(self):
        for scenario, message in (("wrong-role", "does not match approved"),
                                  ("denied", "missing s3:PutObject"),
                                  ("overbroad", "excessive s3:PutObject"),
                                  ("unavailable", "verify s3:PutObject")):
            with self.subTest(scenario=scenario):
                result = self.run_preflight(scenario)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                # PowerShell on CI wraps diagnostics and inserts ANSI color sequences.
                stderr = re.sub(r"\x1b\[[0-9;]*m", "", result.stderr)
                self.assertIn(message, " ".join(stderr.replace("|", " ").split()))
                self.assertNotIn("MOCK_MUTATION_OBSERVED", result.stdout)

    def test_approved_role_and_exact_permissions_continue_without_role_mutation(self):
        result = self.run_preflight("allowed")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Reporting role verified by IAM simulation", result.stdout)
        self.assertIn("MOCK_MUTATION_OBSERVED", result.stdout)


class RuntimeTests(unittest.TestCase):
    def test_disabled_performs_no_generation_or_client_creation(self):
        from reporting.runtime import publish_live
        client, generate = Mock(), Mock()
        self.assertIsNone(publish_live("audit", {}, object(), client, generate))
        client.assert_not_called()
        generate.assert_not_called()

    def test_scoped_report_exposes_provisional_notification_and_keeps_outcome(self):
        from reporting.runtime import remediation_document
        operation = validation_operation(status="PARTIAL", reaudit={"status": "FAIL"})
        report = remediation_document(operation, "invocation", AFTER, "aws", ACCOUNT, "us-east-1")
        self.assertEqual(by_id(report, "4.2")["remediation_status"], "PARTIAL")
        self.assertEqual(report["scoped_operation"]["status"], "PARTIAL")
        self.assertEqual(report["scoped_operation"]["notification"]["status"], "SEE_NOTIFICATION_RECEIPT")

    def test_failed_generation_and_time_budget_do_not_open_s3(self):
        from reporting.runtime import publish_live
        client = Mock()
        options = {"AWS_REGION": REGION, **OPTIONS}
        with redirect_stdout(io.StringIO()):
            bad, _ = publish_live("audit", options, CONTEXT, client, Mock(side_effect=ValueError("fixture")))
            self.assertEqual(bad["generation_status"], "FAILED")
            self.assertEqual(bad["upload_status"], "NOT_ATTEMPTED")
            context = SimpleNamespace(**{**vars(CONTEXT), "get_remaining_time_in_millis": lambda: 6_000})
            from reporting.runtime import audit_document
            low, _ = publish_live("audit", options, context, client, lambda *identity: audit_document([], *identity))
            self.assertEqual(low["generation_status"], "NOT_ATTEMPTED")
            self.assertEqual(low["error"], "TIME_BUDGET")
        client.assert_not_called()

    def test_scheduled_audit_keeps_finding_and_existing_response_with_private_links(self):
        import handler
        s3, sns = Mock(), Mock()
        sns.publish.return_value = {"MessageId": "fixture-notification"}
        observation = {"scope": SCOPE, "gaps": [], "trails": {TRAIL: {"trail": trail()["Trail"]}}}
        settings = {**OPTIONS, "AWS_REGION": REGION, "ENABLED_CONTROLS": "4.2", "AUDIT_TOPIC_ARN": TOPIC}
        with patch.dict(os.environ, settings, clear=True), \
                patch("boto3.client", side_effect=lambda service, **kwargs: {"s3": s3, "sns": sns}[service]), \
                patch.object(handler, "AuditInventory"), patch.object(handler.trail_inventory, "collect", return_value=observation), \
                redirect_stdout(io.StringIO()):
            result = handler.handler({"mode": "scheduled", "REPORT_BUCKET": "unapproved-bucket"}, CONTEXT)
        self.assertEqual(result, {"sns_message_id": "fixture-notification", "total": 1})
        put = [call.kwargs for call in s3.put_object.call_args_list]
        self.assertEqual(len(put), 4)
        self.assertTrue(all(item["Bucket"] == BUCKET for item in put))
        self.assertEqual(by_id(json.loads(put[1]["Body"]), "4.2")["before"]["status"], "FAIL")
        self.assertIn("manifest.json", sns.publish.call_args.kwargs["Message"])
        self.assertEqual(json.loads(put[3]["Body"])["notification"]["status"], "ACCEPTED")


class ScopedReportingTests(ScopedFixture):
    def run_scoped(self, event, **settings):
        import scoped_handler
        stdout = io.StringIO()
        with patch.dict(os.environ, {**ENV, **OPTIONS, **settings}, clear=True), \
                patch("boto3.client", side_effect=lambda service, **opts: self.clients[service]), redirect_stdout(stdout):
            result = scoped_handler.handler(event, CONTEXT)
        return result, list(map(json.loads, stdout.getvalue().splitlines()))

    def test_event_writer_survives_upload_and_notification_failure_and_replay_preserves_one_write(self):
        event = aws_event()
        s3 = self.clients["s3"] = Mock()
        denied = ClientError({"Error": {"Code": "AccessDenied"}}, "PutObject")
        s3.put_object.side_effect = denied
        self.clients["sns"].publish.side_effect = denied
        self.clients["cloudtrail"].get_trail.side_effect = [trail(), trail(), trail(True)]
        result, logs = self.run_scoped(event, **writer_env(), REMEDIATION_TOPIC_ARN=TOPIC)
        self.assertEqual(result["status"], "REMEDIATED")
        self.assertEqual(result["notification"]["status"], "FAILED")
        self.assertEqual(next(log for log in logs if log["action"] == "report_publication")["error"], "ACCESS_DENIED")
        result, _ = self.run_scoped(event, **writer_env())
        self.assertEqual(result["status"], "BLOCKED")
        self.clients["cloudtrail"].update_trail.assert_called_once()

    def test_remediation_bundle_stays_committed_when_sns_fails(self):
        from test_scoped_remediation import request
        s3 = self.clients["s3"] = Mock()
        self.clients["sns"].publish.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "Publish")
        result, _ = self.run_scoped(request(), REMEDIATION_MODE="dry-run", REMEDIATION_TOPIC_ARN=TOPIC)
        puts = [call.kwargs for call in s3.put_object.call_args_list]
        self.assertEqual(result["status"], "PLANNED")
        self.assertEqual(by_id(json.loads(puts[1]["Body"]), "4.2")["remediation_status"], "PLANNED")
        self.assertTrue(puts[2]["Key"].endswith("/manifest.json"))
        self.assertEqual(json.loads(puts[3]["Body"])["notification"]["status"], "FAILED")
        self.assertIn("manifest.json", self.clients["sns"].publish.call_args.kwargs["Message"])
        self.clients["cloudtrail"].update_trail.assert_not_called()


class TemplateTests(unittest.TestCase):
    def template(self, name):
        return json.loads((ROOT / "lambda" / name).read_text(encoding="utf-8"))

    def test_bucket_private_defaults_encryption_tls_and_lifecycle(self):
        template = self.template("nt542-report-bucket.json")
        self.assertEqual(template["Parameters"]["RetentionDays"]["Default"], 90)
        resources = template["Resources"]
        bucket = resources["ReportBucket"]
        self.assertEqual(bucket["DeletionPolicy"], "Retain")
        props = bucket["Properties"]
        self.assertEqual(len(props["PublicAccessBlockConfiguration"]), 4)
        self.assertTrue(all(props["PublicAccessBlockConfiguration"].values()))
        self.assertEqual(props["OwnershipControls"]["Rules"][0]["ObjectOwnership"], "BucketOwnerEnforced")
        self.assertEqual(props["BucketEncryption"]["ServerSideEncryptionConfiguration"][0][
            "ServerSideEncryptionByDefault"]["SSEAlgorithm"], "AES256")
        self.assertEqual(len(props["LifecycleConfiguration"]["Rules"]), 4)
        statements = resources["ReportBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]
        self.assertEqual(statements[0]["Effect"], "Deny")
        self.assertEqual(statements[0]["Condition"]["Bool"], {"aws:SecureTransport": "false"})
        self.assertEqual(statements[1]["Condition"]["StringNotEquals"], {"s3:if-none-match": "*"})

    def test_iam_runtime_and_manual_policy_split(self):
        runtime = self.template("nt542-scoped-remediation.json")
        self.assertEqual(runtime["Parameters"]["ReportUploadEnabled"]["Default"], "false")
        rules = runtime["Resources"]["Role"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        selected = next(rule["Fn::If"][1] for rule in rules if rule.get("Fn::If", [None])[0] == "UploadReports")
        self.assertEqual(selected["Action"], "s3:PutObject")
        self.assertTrue(selected["Resource"]["Fn::Sub"].endswith("/remediation/${AWS::AccountId}/*"))
        yaml = (ROOT / "lambda/nt542-audit-role.yaml").read_text(encoding="utf-8")
        self.assertIn("}/audit/${AWS::AccountId}/*", yaml)
        self.assertEqual(yaml.count("Action: s3:PutObject"), 1)
        policies = self.template("nt542-report-operator-iam.json")["Resources"]
        for name, prefix in (("ReportingOperatorPolicy", "/compliance/"), ("ManualReviewerPolicy", "/decisions/"),
                             ("ManualEvidenceUploaderPolicy", "/raw/")):
            statements = policies[name]["Properties"]["PolicyDocument"]["Statement"]
            put = next(rule for rule in statements if rule["Action"] == "s3:PutObject")
            self.assertIn(prefix, put["Resource"]["Fn::Sub"])
            for rule in statements:
                self.assertIn(rule["Action"], ("s3:GetObject", "s3:ListBucket", "s3:PutObject"))
                if rule["Action"] == "s3:ListBucket":
                    self.assertTrue(rule["Condition"]["StringLike"]["s3:prefix"])
