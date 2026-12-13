"""Connect Lambda invocation results to optional, isolated report publication."""
from datetime import datetime, timezone
import json
from pathlib import Path
import re

from botocore.config import Config

from .catalog import CONTROLS
from .inputs import contained_scope, scope
from .reports import build_reports
from .render import report_artifacts
from .storage import Storage, ReportBudgetExhausted


def client_config():
    return Config(connect_timeout=1, read_timeout=2, retries={"total_max_attempts": 1},
                  request_checksum_calculation="when_required",
                  response_checksum_validation="when_required")


def audit_document(rows, request_id, observed_at, partition, account, region):
    configured = scope({"partition": partition, "account": account, "regions": [region]})
    observed, regions = [], set()
    for control, status, resource_id, note in rows:
        if control not in CONTROLS:
            continue
        try:
            record = json.loads(note)
            if not isinstance(record, dict):
                raise ValueError("Audit evidence must be an object")
        except ValueError:
            record = {"coverage_gaps": ["Structured audit evidence is missing"], "error": note}
        reported_scope = record.get("scope")
        if isinstance(reported_scope, dict) and (reported_scope.get("account"), reported_scope.get("partition")) == (account, partition):
            try:
                regions.update(scope(reported_scope)["regions"])
            except ValueError:
                pass
        observed.append({**record, "control_id": control, "status": status,
                         "resource_id": resource_id, "request_id": request_id})
    if regions:
        configured["regions"] = sorted(regions)
    document = {"schema_version": 1, "run_id": request_id, "scope": configured,
                "audit": {"before": {"observed_at": observed_at, "rows": observed}}}
    report = build_reports(document, Path.cwd())["audit"]
    report["invocation"] = {"request_id": request_id, "observed_at": observed_at,
                            "control_ids": sorted({row["control_id"] for row in observed}),
                            "lambda_region": region}
    if not regions:
        report["limitations"].append("Audit inventory scope was not verified. Region shown is the Lambda Region.")
    return report


def remediation_document(result, request_id, observed_at, partition, account, region):
    configured = scope({"partition": partition, "account": account, "regions": [region]})
    op = {**result, "observed_at": observed_at, "request_id": request_id,
          "notification": {"status": "SEE_NOTIFICATION_RECEIPT", "artifact": "notification.json"}}
    control = result.get("control_id")
    document = {"schema_version": 1, "run_id": request_id, "scope": configured,
                "automated": [op] if control in CONTROLS else []}
    report = build_reports(document, Path.cwd())["remediation"]
    report["scoped_operation"] = op
    report["invocation"] = {"request_id": request_id, "observed_at": observed_at, "lambda_region": region,
                            "control_ids": [control] if control in CONTROLS else []}
    if not contained_scope({"partition": result.get("partition"), "account": result.get("account"),
                            "regions": [result.get("region")]}, configured):
        report["limitations"].append("Operation has no verified target in the Lambda deployment scope.")
    return report


def publish_live(kind, options, context, client_factory, generate):
    if options.get("REPORT_UPLOAD_ENABLED") != "true":
        return None
    request_id = getattr(context, "aws_request_id", None)
    result = {"run_id": request_id, "report_type": kind, "generation_status": "NOT_ATTEMPTED",
              "upload_status": "NOT_ATTEMPTED"}
    storage = None

    def check_budget():
        remaining = getattr(context, "get_remaining_time_in_millis", None)
        if remaining and remaining() < 11_000:
            raise ReportBudgetExhausted()

    try:
        check_budget()
        result["generation_status"] = "FAILED"
        invoked = getattr(context, "invoked_function_arn", "")
        identity = re.fullmatch(r"arn:(aws(?:-[a-z0-9-]+)?):lambda:([a-z0-9-]+):([0-9]{12}):function:[A-Za-z0-9_:-]+",
                                invoked if isinstance(invoked, str) else "")
        if not identity or identity[2] != options.get("AWS_REGION"):
            raise ValueError("Unverified Lambda invocation identity")
        partition, region, account = identity.groups()
        observed_at = datetime.now(timezone.utc).isoformat()
        report = generate(request_id, observed_at, partition, account, region)
        artifacts = report_artifacts(kind, report)
        result.update(generation_status="GENERATED", account=account,
                      regions=report["scope"]["regions"], control_ids=report["invocation"]["control_ids"])

        check_budget()
        client = client_factory("s3", region_name=region, config=client_config())
        storage = Storage(client, options.get("REPORT_BUCKET"), options.get("REPORT_PREFIX", "nt542"), account,
                          before_put=check_budget)
        result.update(storage.publish(kind, request_id, observed_at, artifacts))
    except ReportBudgetExhausted:
        result["error"] = "TIME_BUDGET"
    except Exception as error:
        # An optional report must never fail an invocation after audit or a config write.
        result["error"] = type(error).__name__
    print(json.dumps({"action": "report_publication", "request_id": request_id, **result}))
    return result, storage


def notification_text(publication):
    if publication is None:
        return ""
    summary, _ = publication
    lines = [f"Report run: {summary['run_id']} ({summary['report_type']})",
             f"Generation: {summary['generation_status']} | Upload: {summary['upload_status']}"]
    if summary.get("account"):
        lines.append(f"Account: {summary['account']} | Regions: {', '.join(summary['regions'])}")
        lines.append(f"CIS: {', '.join(summary['control_ids']) or 'none in report scope'}")
    if "manifest_key" in summary:
        lines.extend([f"Manifest: s3://{summary['bucket']}/{summary['manifest_key']}",
                      *(f"Artifact: s3://{summary['bucket']}/{key}" for key in summary["object_keys"]),
                      "Use your approved IAM role to retrieve and verify the artifacts."])
    return "\n\n" + "\n".join(lines)


def save_notification(publication, notification):
    if publication is None:
        return
    report, storage = publication
    if report["upload_status"] == "UPLOADED":
        try:
            receipt = storage.notification_receipt(report, notification)
        except Exception as error:
            receipt = {"status": "FAILED", "error": type(error).__name__}
        print(json.dumps({"action": "report_notification_receipt", "request_id": report["run_id"], **receipt}))
