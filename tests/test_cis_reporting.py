from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CONTROLS = ("4.1", "4.2", "4.10", "5.5", "6.4", "6.5")
MANUAL_CHECKS = {
    "4.1": ["region_coverage", "trail_configuration", "management_events", "s3_delivery"],
    "4.10": ["frontend_inventory", "access_logging", "destination_protection", "request_correlation"],
    "5.5": ["trail_delivery", "metric_filter", "alarm", "notification_destination", "notification_delivery"],
}
SCOPE = {"account": "111111111111", "partition": "aws", "regions": ["us-east-1", "us-west-2"]}
BEFORE = "2026-12-01T10:00:00Z"
ACTION = "2026-12-01T10:15:00Z"
AFTER = "2026-12-01T10:30:00Z"
REVIEW = "2026-12-01T11:00:00Z"


def audit_row(control, status, scope=None, **values):
    row = {"control_id": control, "scope": deepcopy(scope or SCOPE), "status": status,
           "actual": {"configured": status == "PASS"}, "expected": {"configured": True},
           "findings": [{"reason": "fixture violation", "resource": "fixture"}] if status == "FAIL" else [],
           "coverage_gaps": []}
    row.update(values)
    return row


def run_input():
    return {"schema_version": 1, "run_id": "fixture-offline", "synthetic": True,
            "scope": deepcopy(SCOPE), "audit": {"before": {"observed_at": BEFORE, "rows": []}},
            "manual": [], "automated": []}


def manual_case(root, control, decision="PASS"):
    scope = deepcopy(SCOPE)
    proofs, refs = [], []
    for phase, time, checks in (("before", BEFORE, []), ("after", AFTER, MANUAL_CHECKS[control])):
        name = f"fixture-{control}-{phase}.txt"
        body = f"SYNTHETIC fixture {control} {phase}".encode()
        (root / name).write_bytes(body)
        digest = sha256(body).hexdigest()
        proofs.append({"id": phase, "path": name, "sha256": digest, "control_id": control,
                       "scope": scope, "phase": phase, "observed_at": time, "checks": checks})
        refs.append({"id": phase, "sha256": digest})
    return {"control_id": control, "scope": scope, "actions": [
                {"operator": "fixture-operator", "performed_at": ACTION, "description": "Applied reviewed change"}],
            "evidence": proofs,
            "verification": {"status": decision, "observed_at": AFTER, "evidence": [refs[1]],
                             "remaining_findings": [{"reason": "delivery still missing"}] if decision == "FAIL" else []},
            "review": {"control_id": control, "scope": deepcopy(scope), "reviewer": "fixture-reviewer",
                       "reviewed_at": REVIEW, "decision": decision, "reason": "Reviewed matching fixture evidence",
                       "checklist": MANUAL_CHECKS[control].copy(), "evidence": refs}}


def by_id(report, control):
    return next(row for row in report["controls"] if row["control_id"] == control)


def validation_operation(**overrides):
    record = {
        "control_id": "4.2", "account": SCOPE["account"], "partition": "aws", "region": "us-east-1",
        "resource_arn": "arn:aws:cloudtrail:us-east-1:111111111111:trail/fixture",
        "request_id": "write-once", "observed_at": ACTION, "status": "REMEDIATED", "mode": "remediate",
        "before": {"LogFileValidationEnabled": False}, "after": {"LogFileValidationEnabled": True},
        "finding": {"status": "FAIL", "reason": "disabled"},
        "executed_actions": [{"operation": "UpdateTrail", "outcome": "API_ACCEPTED"}],
        "reaudit": {"status": "PASS"}, "notification": {"status": "FAILED"},
        "routed_event": {"cloudtrail_event_id": "fixture-event"},
    }
    return {**record, **overrides}


class ReportingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = run_input()

    def build(self):
        from reporting.reports import build_reports
        return build_reports(self.source, self.root)

    def test_all_three_manual_workflows_verify_only_with_bound_evidence(self):
        for control in MANUAL_CHECKS:
            self.source["audit"]["before"]["rows"].append(audit_row(control, "FAIL"))
            self.source["manual"].append(manual_case(self.root, control))
        result = self.build()
        for control in MANUAL_CHECKS:
            report = by_id(result["remediation"], control)
            self.assertEqual(report["remediation_type"], "MANUAL")
            self.assertEqual(report["remediation_status"], "VERIFIED")
            self.assertEqual(report["compliance_status"], "PASS")
            self.assertEqual(report["actions"][0]["operator"], "fixture-operator")
            self.assertEqual(report["before"]["findings"][0]["reason"], "fixture violation")
            self.assertGreaterEqual(len(report["guidance"]["console_steps"]), 3)
            self.assertEqual(by_id(result["compliance"], control)["comparison"], "RESOLVED")

    def test_pending_review_is_never_pass_even_with_configured_audit_pass(self):
        case = manual_case(self.root, "4.1")
        del case["review"]
        self.source["manual"] = [case]
        self.source["audit"]["after"] = {"observed_at": AFTER, "rows": [audit_row("4.1", "PASS")]}
        result = self.build()
        self.assertEqual(by_id(result["remediation"], "4.1")["remediation_status"], "PENDING_REVIEW")
        self.assertNotEqual(by_id(result["compliance"], "4.1")["compliance_status"], "PASS")

    def test_pass_requires_all_control_specific_checks_in_after_evidence(self):
        case = manual_case(self.root, "4.10")
        case["evidence"][1]["checks"].remove("request_correlation")
        self.source["manual"] = [case]
        result = by_id(self.build()["remediation"], "4.10")
        self.assertEqual(result["remediation_status"], "NOT_VERIFIED")
        self.assertNotEqual(result["compliance_status"], "PASS")
        self.assertIn("request_correlation", json.dumps(result["limitations"]))

    def test_scope_and_digest_mismatch_fail_closed(self):
        for test in ("scope", "file_hash", "review_hash"):
            with self.subTest(test=test):
                case = manual_case(self.root, "5.5")
                self.source["manual"] = [case]
                if test == "scope":
                    case["review"]["scope"]["resources"] = ["different-trail"]
                elif test == "file_hash":
                    (self.root / case["evidence"][1]["path"]).write_text("changed bytes", encoding="utf-8")
                else:
                    case["review"]["evidence"][1]["sha256"] = "0" * 64
                row = by_id(self.build()["remediation"], "5.5")
                self.assertEqual(row["remediation_status"], "NOT_VERIFIED")
                self.assertNotEqual(row["compliance_status"], "PASS")
                self.assertTrue(row["limitations"])

    def test_manual_reaudit_failure_retains_open_finding(self):
        self.source["audit"]["before"]["rows"] = [audit_row("4.1", "FAIL")]
        self.source["manual"] = [manual_case(self.root, "4.1", "FAIL")]
        report = self.build()
        row = by_id(report["remediation"], "4.1")
        self.assertEqual(row["remediation_status"], "FAILED")
        self.assertEqual(row["compliance_status"], "FAIL")
        self.assertEqual(row["remaining_findings"], [{"reason": "delivery still missing"}])
        self.assertEqual(by_id(report["compliance"], "4.1")["comparison"], "STILL_OPEN")

    def test_mixed_full_scope_and_partial_comparisons_preserve_baseline_failure(self):
        self.source["manual"] = [manual_case(self.root, "4.10")]
        self.source["audit"]["before"]["rows"] = [audit_row(control, "FAIL") for control in CONTROLS]
        narrow = {**SCOPE, "regions": ["us-east-1"]}
        self.source["audit"]["after"] = {"observed_at": AFTER, "rows": [
            audit_row("4.2", "PASS"), audit_row("6.4", "PASS", narrow), audit_row("6.5", "PASS",
                       coverage_gaps=["us-west-2 unavailable"])]}
        op = {"control_id": "6.4", "account": SCOPE["account"], "partition": "aws", "region": "us-east-1",
              "resource_arn": "arn:aws:ec2:us-east-1:111111111111:security-group/sg-0123456789abcdef0",
              "request_id": "dry-run-one", "observed_at": AFTER, "status": "PLANNED", "mode": "dry-run",
              "before": {"rules": ["public-rule"]}, "expected": {"rules": []},
              "planned_actions": [{"rule_ids": ["public-rule"]}], "executed_actions": [],
              "reaudit": {"status": "NOT_RUN"}, "notification": {"status": "FAILED"}}
        self.source["automated"] = [op, deepcopy(op)]
        result = self.build()
        for value in result.values():
            self.assertEqual(tuple(row["control_id"] for row in value["controls"]), CONTROLS)
        compliance = result["compliance"]
        self.assertEqual(by_id(compliance, "4.2")["comparison"], "RESOLVED")
        for control in ("6.4", "6.5"):
            self.assertEqual(by_id(compliance, control)["comparison"], "NOT_COMPARABLE")
            self.assertEqual(by_id(compliance, control)["compliance_status"], "FAIL")
        planned = by_id(result["remediation"], "6.4")
        self.assertEqual(planned["remediation_status"], "PLANNED")
        self.assertEqual(len(planned["operations"]), 1)
        self.assertEqual(planned["operations"][0]["notification"]["status"], "FAILED")

    def test_missing_evidence_and_actions_do_not_fabricate_a_review(self):
        self.source["manual"] = [manual_case(self.root, "5.5")]
        self.source["manual"][0]["evidence"].clear()
        self.source["manual"][0]["actions"].clear()
        row = by_id(self.build()["remediation"], "5.5")
        self.assertEqual(row["remediation_status"], "NOT_VERIFIED")
        self.assertIsNone(row["reviewer_decision"])
        self.assertEqual(row["actions"], [])

    def test_cli_builds_all_six_files_and_escapes_report_content(self):
        self.source["manual"] = [manual_case(self.root, "4.1")]
        self.source["manual"][0]["actions"][0]["description"] = "<script>alert(1)</script>"
        self.source["audit"]["before"]["rows"] = [audit_row("4.1", "FAIL", actual={"password": "private!"})]
        document = self.root / "input.json"
        document.write_text(json.dumps(self.source), encoding="utf-8")
        output = self.root / "reports"
        cli = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/Generate-CisReports.py"),
                              "--input", str(document), "--output-dir", str(output)],
                             capture_output=True, text=True, timeout=20)
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertEqual({path.name for path in output.iterdir()}, {
            f"{kind}-report.{ext}" for kind in ("audit", "remediation", "compliance") for ext in ("json", "html")})
        html = (output / "remediation-report.html").read_text(encoding="utf-8")
        self.assertIn("Manual Remediation", html)
        self.assertIn("Automated Remediation", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>", html)
        self.assertNotIn("private!", (output / "audit-report.json").read_text(encoding="utf-8"))

    def test_restores_group_log_chunks_and_reports_missing_chunk(self):
        note = json.dumps({"scope": SCOPE, "actual": {"enabled": True}, "expected": "enabled",
                           "findings": [], "coverage_gaps": []})
        log = self.root / "audit.jsonl"
        events = [{"action": "control_result", "request_id": "scoped-1", "control": "4.2", "status": "PASS",
                   "resource": "account/fixture", "evidence_chunks": 2},
                  {"action": "control_evidence_chunk", "request_id": "scoped-1", "control": "4.2", "part": 2,
                   "evidence": note[30:]},
                  {"action": "control_evidence_chunk", "request_id": "scoped-1", "control": "4.2", "part": 1,
                   "evidence": note[:30]}]
        self.source["audit"]["after"] = {"observed_at": AFTER, "log_file": log.name, "request_id": "scoped-1"}
        for missing in (False, True):
            log.write_text("\n".join(map(json.dumps, events[:-1] if missing else events)), encoding="utf-8")
            result = by_id(self.build()["audit"], "4.2")["after"]
            self.assertEqual(result["status"], "ERROR" if missing else "PASS")
            if missing:
                self.assertTrue(result["coverage_gaps"])

    def test_restores_remediation_log_chunks_and_joins_notification_by_request(self):
        op = validation_operation()
        result = json.dumps(op)
        lines = [{"action": "remediation_result", "control_id": "4.2", "request_id": "write-once",
                  "evidence_chunks": 2},
                 {"action": "remediation_evidence_chunk", "request_id": "write-once",
                  "part": 2, "evidence": result[25:]},
                 {"action": "remediation_evidence_chunk", "request_id": "write-once",
                  "part": 1, "evidence": result[:25]},
                 {"action": "remediation_notification", "request_id": "different", "status": "ACCEPTED"},
                 {"action": "remediation_notification", "request_id": "write-once", "status": "FAILED"}]
        log = self.root / "remediation.json"
        self.source["automated"] = [{"log_file": log.name, "request_id": "write-once", "observed_at": ACTION}]
        for complete in (True, False):
            exported = lines if complete else lines[:2] + lines[3:]
            log.write_text(json.dumps({"events": [{"message": json.dumps(line)} for line in exported]}),
                           encoding="utf-8")
            result = by_id(self.build()["remediation"], "4.2")
            if complete:
                self.assertEqual(result["remediation_status"], "REMEDIATED")
                self.assertEqual(result["operations"][0]["notification"]["status"], "FAILED")
                self.assertEqual(result["compliance_status"], "NOT_VERIFIED")
            else:
                self.assertEqual(result["remediation_status"], "NOT_VERIFIED")
                self.assertIn("Incomplete", " ".join(result["limitations"]))

    def test_event_replay_does_not_replace_the_original_operation(self):
        original = validation_operation()
        replay = validation_operation(request_id="replayed", observed_at=AFTER, status="NOOP",
                                      executed_actions=[], finding={"status": "PASS"})
        duplicate = validation_operation(request_id="blocked-duplicate", status="BLOCKED", resource_arn=None,
                                         executed_actions=[], error="Duplicate CloudTrail event")
        self.source["automated"] = [duplicate, replay, original]
        result = by_id(self.build()["remediation"], "4.2")
        self.assertEqual(result["remediation_status"], "REMEDIATED")
        self.assertEqual(len(result["operations"]), 1)
        self.assertEqual(set(result["operations"][0]["replay_requests"]), {"replayed", "blocked-duplicate"})

    def test_unverified_write_after_audit_invalidates_stale_pass(self):
        self.source["audit"]["after"] = {"observed_at": ACTION, "rows": [audit_row("4.2", "PASS")]}
        self.source["automated"] = [validation_operation(observed_at=AFTER, reaudit={"status": "NOT_VERIFIED"})]
        report = self.build()
        self.assertEqual(by_id(report["remediation"], "4.2")["remediation_status"], "NOT_VERIFIED")
        self.assertEqual(by_id(report["compliance"], "4.2")["compliance_status"], "NOT_VERIFIED")

    def test_narrow_audit_failure_overrides_pass_but_other_account_is_ignored(self):
        self.source["audit"]["before"]["rows"] = [audit_row("4.2", "PASS")]
        narrow = {**SCOPE, "regions": ["us-east-1"]}
        self.source["audit"]["after"] = {"observed_at": AFTER, "rows": [audit_row("4.2", "FAIL", narrow)]}
        self.assertEqual(by_id(self.build()["compliance"], "4.2")["compliance_status"], "FAIL")
        self.source["audit"]["after"]["rows"][0]["scope"]["account"] = "222222222222"
        self.assertEqual(by_id(self.build()["compliance"], "4.2")["compliance_status"], "NOT_VERIFIED")

    def test_manual_reviewer_cannot_clear_newer_finding_or_use_stale_after_evidence(self):
        self.source["audit"]["before"]["rows"] = [audit_row("4.1", "FAIL")]
        case = manual_case(self.root, "4.1")
        self.source["manual"] = [case]
        self.source["audit"]["after"] = {"observed_at": REVIEW, "rows": [audit_row("4.1", "FAIL")]}
        self.assertEqual(by_id(self.build()["remediation"], "4.1")["remediation_status"], "NOT_VERIFIED")
        del self.source["audit"]["after"]
        case["evidence"][1]["observed_at"] = BEFORE
        self.assertEqual(by_id(self.build()["remediation"], "4.1")["remediation_status"], "NOT_VERIFIED")

    def test_manual_statuses_before_verification_and_absent_automated_operations(self):
        self.source["audit"]["before"]["rows"] = [audit_row("4.10", "FAIL"), audit_row("6.5", "PASS")]
        case = manual_case(self.root, "4.1")
        case.pop("review")
        case.pop("verification")
        self.source["manual"] = [case]
        report = self.build()["remediation"]
        self.assertEqual(by_id(report, "4.1")["remediation_status"], "IN_PROGRESS")
        self.assertEqual(by_id(report, "4.10")["remediation_status"], "ACTION_REQUIRED")
        self.assertEqual(by_id(report, "5.5")["remediation_status"], "NOT_STARTED")
        self.assertEqual(by_id(report, "6.5")["remediation_status"], "NOT_STARTED")
        self.assertFalse(by_id(report, "6.5")["remediation_needed"])

    def test_named_resource_scope_checks_manual_evidence_and_reviewer(self):
        target = "arn:aws:cloudtrail:us-east-1:111111111111:trail/fixture"
        named = {**SCOPE, "resources": [target]}
        self.source["resource_targets"] = {"4.1": [target]}
        case = manual_case(self.root, "4.1")
        for record in [case, *case["evidence"], case["review"]]:
            record["scope"] = deepcopy(named)
        self.source["manual"] = [case]
        self.assertEqual(by_id(self.build()["compliance"], "4.1")["compliance_status"], "PASS")
        case["evidence"][0]["scope"]["resources"].clear()
        self.assertEqual(by_id(self.build()["compliance"], "4.1")["compliance_status"], "NOT_VERIFIED")
        self.source["resource_targets"]["4.1"] = [target.replace("111111111111", "222222222222")]
        with self.assertRaisesRegex(ValueError, "Resource ARN"):
            self.build()
