"""Compose the six-control Audit, Remediation, and Final Compliance reports."""
from collections import Counter
from pathlib import Path
import re

from .catalog import BENCHMARK, CONTROLS
from .inputs import audit_phase, distinct, remediation_logs, scope, text, timestamp
from .manual import evaluate_manual


AUTOMATED_STATUSES = {"NOOP", "PLANNED", "BLOCKED", "REMEDIATED", "PARTIAL", "FAILED", "NOT_VERIFIED"}
TARGET = {
    "4.2": r"cloudtrail:([^:]+):([0-9]{12}):trail/([A-Za-z0-9_.-]+)",
    "6.4": r"ec2:([^:]+):([0-9]{12}):security-group/(sg-(?:[a-f0-9]{8}|[a-f0-9]{17}))",
    "6.5": r"ec2:([^:]+):([0-9]{12}):security-group/(sg-(?:[a-f0-9]{8}|[a-f0-9]{17}))",
}


def object_list(value, label):
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError(f"{label} must be an array of objects")
    return value


def operations_for(records, control, expected):
    operations, limitations = [], []
    requests = Counter(item.get("request_id") for item in distinct(records) if text(item.get("request_id")))
    duplicates = []
    for record in distinct(records):
        attempt = record.get("request_id")
        if not text(attempt):
            limitations.append("Remediation result has no request ID")
            continue
        if requests[attempt] > 1:
            limitations.append(f"Conflicting remediation records for request {attempt}")
            continue
        if record.get("error") == "Duplicate CloudTrail event" and record.get("resource_arn") is None:
            event_id = cloudtrail_id(record)
            if event_id:
                duplicates.append((event_id, attempt))
                continue
        region, arn = record.get("region"), record.get("resource_arn")
        target = re.fullmatch(r"arn:([^:]+):" + TARGET[control], arn) if text(arn) else None
        if (not target or target.groups()[:3] != (expected["partition"], region, expected["account"])
                or record.get("account") != expected["account"] or record.get("partition") != expected["partition"]
                or region not in expected["regions"] or (expected["resources"] and arn not in expected["resources"]
                                                        and target[4] not in expected["resources"])):
            message = ("Incomplete or invalid remediation log evidence" if record.get("error") ==
                       "Incomplete or invalid remediation log evidence" else "Remediation resource is outside scope or missing")
            limitations.append(f"{message} for request {attempt}")
            continue
        try:
            observed_at = timestamp(record.get("observed_at")).isoformat()
        except ValueError:
            limitations.append(f"Invalid remediation timestamp for request {attempt}")
            continue
        mode, status, reaudit = (record.get(key) for key in ("mode", "status", "reaudit"))
        executed = record.get("executed_actions")
        if (not isinstance(status, str) or status not in AUTOMATED_STATUSES
                or mode not in ("audit-only", "dry-run", "remediate")
                or (mode != "remediate" and (executed or status in ("REMEDIATED", "PARTIAL")))
                or (status == "REMEDIATED" and (not isinstance(executed, list) or not executed
                    or record.get("after") is None or not isinstance(reaudit, dict) or reaudit.get("status") != "PASS"))):
            limitations.append(f"Mode, status or re-audit cannot substantiate request {attempt}")
            status = "NOT_VERIFIED"
        notice = record.get("notification")
        if not isinstance(notice, dict) or not text(notice.get("status")):
            notice = {"status": "NOT_VERIFIED", "reason": "Notification evidence missing"}
        operations.append({**record, "observed_at": observed_at, "status": status, "notification": notice})

    outcomes, recorded_events, replays = {}, {}, set()
    for record in sorted(operations, key=lambda item: (item["observed_at"], item["request_id"])):
        if event_id := cloudtrail_id(record):
            key = record["resource_arn"], event_id
            prior = outcomes.get(key)
            if prior and record["status"] == "NOOP" and not record.get("executed_actions") and (
                    prior["status"] == "REMEDIATED" or
                    (prior["status"] == "NOOP" and prior.get("finding") == record.get("finding")
                     and prior.get("mode") == record.get("mode"))):
                prior.setdefault("replay_requests", []).append(record["request_id"])
                replays.add(record["request_id"])
                continue
            outcomes[key] = record
            recorded_events.setdefault(event_id, {})[record["resource_arn"]] = record
    for event_id, request in duplicates:
        matching = recorded_events.get(event_id, {})
        if len(matching) == 1:
            next(iter(matching.values())).setdefault("replay_requests", []).append(request)
        else:
            limitations.append(f"Duplicate event for request {request} has no unique scoped original")
    return [record for record in operations if record["request_id"] not in replays], sorted(set(limitations))


def cloudtrail_id(record):
    event = record.get("routed_event")
    event_id = event.get("cloudtrail_event_id") if isinstance(event, dict) else None
    return event_id if text(event_id) else None


def auto_report(control, records, expected):
    operations, limitations = operations_for(records, control, expected)
    operations.sort(key=lambda item: (item["observed_at"], item["request_id"]))
    latest = {item["resource_arn"]: item for item in operations}
    statuses = {item["status"] for item in latest.values()}
    status = "NOT_VERIFIED" if limitations else "NOT_STARTED"
    if len(statuses) > 1:
        status = "PARTIAL"
    elif statuses and not limitations:
        status = next(iter(statuses))
    return {"remediation_status": status, "operations": operations, "limitations": limitations}


def operation_finding(item):
    reaudit, finding = item.get("reaudit"), item.get("finding")
    if isinstance(reaudit, dict) and reaudit.get("status") == "FAIL":
        return True
    return (isinstance(finding, dict) and finding.get("status") == "FAIL" and not item.get("executed_actions")
            and item["status"] in ("NOOP", "PLANNED", "BLOCKED", "FAILED", "PARTIAL"))


def compliance_result(before, after, manual, remediation):
    gaps = [f"{phase}: {gap}" for phase, row in (("before", before), ("after", after))
            if row for gap in row["coverage_gaps"]]
    review = remediation.get("reviewer_decision")
    same_after = bool(after and after["scope_matches"] and
                      (not before or timestamp(after["observed_at"]) > timestamp(before["observed_at"])))
    chronological_after = after and (not before or timestamp(after["observed_at"]) > timestamp(before["observed_at"]))
    after_status = after["status"] if same_after or chronological_after and after["status"] == "FAIL" else None
    before_status = before["status"] if before else None
    reviewed_status = review["decision"] if review else None
    comparison, remaining = "NOT_COMPARABLE", []
    if reviewed_status in ("PASS", "FAIL"):
        status = reviewed_status
        remaining = remediation["verification"]["remaining_findings"]
    elif after_status == "FAIL" or before_status == "FAIL" and (manual or after_status != "PASS"):
        status = "FAIL"
        remaining = after["findings"] if after_status == "FAIL" else before["findings"]
    elif not manual and after_status == "PASS":
        status = "PASS"
    elif not manual and after is None and before_status == "PASS" and not remediation["operations"] and not remediation["limitations"]:
        status = "PASS"
    else:
        status = "NOT_VERIFIED"
    snapshot = after if after_status in ("PASS", "FAIL") else before
    latest = {item["resource_arn"]: item for item in remediation.get("operations", [])}
    new_findings = [item for item in latest.values() if operation_finding(item) and (
        not snapshot or timestamp(item["observed_at"]) >= timestamp(snapshot["observed_at"]))]
    as_of = remediation["verification"]["observed_at"] if review else snapshot["observed_at"] if snapshot else None
    if new_findings:
        status = "FAIL"
        as_of = max(item["observed_at"] for item in new_findings)
        remaining = [*remaining, *({"resource": item["resource_arn"], "finding": item.get("finding"),
                                    "reaudit": item.get("reaudit")} for item in new_findings)]
    if status == "PASS" and any(item["status"] == "NOT_VERIFIED" and item.get("executed_actions")
                                and timestamp(item["observed_at"]) >= timestamp(snapshot["observed_at"])
                                for item in latest.values()):
        status = "NOT_VERIFIED"
        gaps.append("A scoped write at or after the audit has no verified outcome")
    observed = reviewed_status in ("PASS", "FAIL") or after_status in ("PASS", "FAIL")
    if before_status == "FAIL" and status == "PASS" and observed:
        comparison = "RESOLVED"
    elif before_status == "FAIL" and status == "FAIL" and observed:
        comparison = "STILL_OPEN"
    elif before_status == "PASS" and status in ("PASS", "FAIL") and (observed or new_findings):
        comparison = "NEW_FINDING" if status == "FAIL" else "UNCHANGED"
    elif before_status is None:
        comparison = "NO_BASELINE"
    if not same_after and not review:
        gaps.append("No comparable follow-up audit or manual verification for the configured scope")
    if manual and not review:
        gaps.append("Manual control requires an evidence-bound reviewer decision")
    return {"compliance_status": status, "comparison": comparison, "as_of": as_of,
            "before_status": before_status, "after_status": reviewed_status or after_status,
            "remaining_findings": remaining, "coverage_gaps": gaps}


def audit_snapshot(row):
    fields = ("status", "scope", "scope_matches", "observed_at", "resource_id", "request_id", "coverage_gaps")
    return {key: row[key] for key in fields if key in row} if row else None


def build_reports(document, root):
    if (not isinstance(document, dict) or type(document.get("schema_version")) is not int
            or document["schema_version"] != 1 or not text(document.get("run_id"))
            or type(document.get("synthetic", False)) is not bool):
        raise ValueError("Report input requires schema_version 1, run_id and a boolean synthetic flag")
    root = Path(root)
    global_scope = scope(document.get("scope"))
    targets = document.get("resource_targets", {})
    if not isinstance(targets, dict) or not targets.keys() <= CONTROLS.keys():
        raise ValueError("resource_targets must be keyed by the six assigned CIS IDs")
    scopes = {control: scope({**global_scope, "resources": targets.get(control, global_scope["resources"])})
              for control in CONTROLS}
    audit = document.get("audit", {})
    if not isinstance(audit, dict):
        raise ValueError("Audit input must be an object")
    before = audit_phase(root, audit.get("before"), scopes)
    after = audit_phase(root, audit.get("after"), scopes)
    manual = object_list(document.get("manual", []), "Manual records")
    if any(item.get("control_id") not in ("4.1", "4.10", "5.5") for item in manual):
        raise ValueError("Manual record must reference one of CIS 4.1, 4.10, 5.5")
    operations, import_errors = [], []
    for item in object_list(document.get("automated", []), "Automated records"):
        try:
            operations.append(remediation_logs(root, item) if "log_file" in item else item)
        except (ValueError, OSError):
            import_errors.append("Could not import remediation log result for the selected request")
    for item in operations:
        if item.get("control_id") not in ("4.2", "6.4", "6.5"):
            import_errors.append("Remediation log result has no assigned automated control ID")

    reports = {kind: {"schema_version": 1, "run_id": document["run_id"], "benchmark": BENCHMARK,
                      "synthetic": document.get("synthetic", False), "scope": global_scope,
                      "limitations": import_errors if kind != "audit" else [], "controls": []}
               for kind in ("audit", "remediation", "compliance")}
    for control, (title, remediation_type, level) in CONTROLS.items():
        meta = {"control_id": control, "title": title, "level": level,
                "remediation_type": remediation_type, "scope": scopes[control]}
        initial, follow_up = before.get(control), after.get(control)
        is_manual = remediation_type == "MANUAL"
        if is_manual:
            detail = evaluate_manual(control, distinct([item for item in manual if item["control_id"] == control]),
                                     scopes[control], initial, follow_up, root)
        else:
            detail = auto_report(control, [item for item in operations if item.get("control_id") == control],
                                 scopes[control])
        result = compliance_result(initial, follow_up, is_manual, detail)
        latest_operations = {item["resource_arn"]: item for item in detail.get("operations", [])}
        operation_findings = [
            {"resource": item["resource_arn"], "finding": item.get("finding"), "reaudit": item.get("reaudit")}
            for item in latest_operations.values()
            if operation_finding(item) or item["status"] in ("BLOCKED", "FAILED", "PARTIAL", "NOT_VERIFIED")
        ]
        reports["audit"]["controls"].append({**meta, "before": initial, "after": follow_up,
                                             "coverage_gaps": result["coverage_gaps"],
                                             "audit_status": (follow_up or (initial if audit.get("after") is None else None)
                                                              or {}).get("status", "NOT_VERIFIED")})
        reports["remediation"]["controls"].append({
            **meta, **detail, "before": initial, "after": follow_up, "compliance_status": result["compliance_status"],
            "remaining_findings": result["remaining_findings"], "operation_findings": operation_findings,
            "coverage_gaps": result["coverage_gaps"],
            "remediation_needed": False if result["compliance_status"] == "PASS" else
                                  True if result["compliance_status"] == "FAIL" else None,
        })
        reports["compliance"]["controls"].append({**meta, **result, "remediation_status": detail["remediation_status"],
                                                  "limitations": detail["limitations"],
                                                  "before": audit_snapshot(initial), "after": audit_snapshot(follow_up),
                                                  "verification": detail.get("verification"),
                                                  "reviewer_decision": detail.get("reviewer_decision")})
    for kind, report in reports.items():
        field = {"audit": "audit_status", "remediation": "remediation_status", "compliance": "compliance_status"}[kind]
        report["summary"] = dict(Counter(row[field] for row in report["controls"]))
    reports["compliance"]["comparison_summary"] = dict(Counter(row["comparison"] for row in reports["compliance"]["controls"]))
    return reports
