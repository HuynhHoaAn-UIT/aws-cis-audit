"""Validate run scope and read the group's audit and remediation log shapes."""
from datetime import datetime, timezone
import json
from pathlib import Path
import re

from .catalog import CONTROLS


AUDIT_STATUSES = {"PASS", "FAIL", "ERROR", "MANUAL", "NOT_VERIFIED"}
REGION = re.compile(r"[a-z]{2}(?:-[a-z0-9]+)+-\d+")
ARTIFACT_FILENAME = r"[a-z0-9][a-z0-9.-]{0,96}"


def matches(pattern, candidate):
    return isinstance(candidate, str) and re.fullmatch(pattern, candidate) is not None


def text(value):
    return isinstance(value, str) and bool(value.strip())


def strings(value):
    return isinstance(value, list) and all(text(item) for item in value) and len(value) == len(set(value))


def timestamp(value):
    if not text(value):
        raise ValueError("Timestamp with timezone required")
    try:
        date = datetime.fromisoformat(value)
    except ValueError:
        raise ValueError("Invalid timestamp") from None
    if date.tzinfo is None:
        raise ValueError("Timestamp with timezone required")
    return date.astimezone(timezone.utc)


def scope(value):
    if not isinstance(value, dict):
        raise ValueError("Scope object required")
    account, partition, regions = (value.get(key) for key in ("account", "partition", "regions"))
    resources = value.get("resources", [])
    if (not text(account) or not re.fullmatch(r"\d{12}", account)
            or not text(partition) or not re.fullmatch(r"aws(?:-[a-z0-9-]+)?", partition)
            or not strings(regions) or not regions or not all(REGION.fullmatch(region) for region in regions)
            or not strings(resources) or any("*" in item or item.casefold() == "all" for item in resources)):
        raise ValueError("Invalid account, partition, Regions or resource scope")
    for resource in resources:
        if resource.startswith("arn:"):
            parts = resource.split(":", 5)
            if (len(parts) != 6 or parts[1] != partition or not parts[2] or not parts[5]
                    or (parts[3] and parts[3] not in regions) or (parts[4] and parts[4] != account)):
                raise ValueError("Resource ARN does not match account, partition and Region scope")
    return {"account": account, "partition": partition, "regions": sorted(regions), "resources": sorted(resources)}


def same_scope(candidate, expected):
    try:
        return scope(candidate) == expected
    except ValueError:
        return False


def contained_scope(candidate, expected):
    try:
        observed = scope(candidate)
    except ValueError:
        return False
    return (observed["account"] == expected["account"] and observed["partition"] == expected["partition"]
            and set(observed["regions"]) <= set(expected["regions"])
            and (not expected["resources"] or
                 bool(observed["resources"]) and set(observed["resources"]) <= set(expected["resources"])))


def case_file(root, value):
    if not text(value):
        raise ValueError("Relative artifact path required")
    path = Path(value)
    root = root.resolve()
    resolved = (root / path).resolve()
    if path.anchor or ".." in path.parts or not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError("Artifact must be a file inside the input directory")
    return resolved


def stable(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)


def distinct(rows):
    return list({stable(row): row for row in rows}.values())


def read_logs(root, filename):
    raw = case_file(root, filename).read_text(encoding="utf-8-sig")
    try:
        document = json.loads(raw)
    except json.JSONDecodeError:
        document = [json.loads(line) for line in raw.splitlines() if line.lstrip().startswith("{")]
    if isinstance(document, dict):
        document = document.get("events", [document])
    if not isinstance(document, list):
        raise ValueError("Log artifact must contain objects")
    rows = []
    for item in document:
        if not isinstance(item, dict):
            raise ValueError("Invalid log entry")
        if isinstance(message := item.get("message"), str):
            if not message.lstrip().startswith("{"):
                continue
            item = json.loads(message)
        if not isinstance(item, dict):
            raise ValueError("Invalid CloudWatch message")
        rows.append(item)
    return distinct(rows)


def read_chunks(chunks, total):
    if type(total) is not int or total < 1:
        raise ValueError("Invalid log chunk count")
    pieces = {}
    for row in chunks:
        part, data = row.get("part"), row.get("evidence")
        if type(part) is not int or not 1 <= part <= total or not isinstance(data, str) or part in pieces:
            raise ValueError("Invalid or conflicting log chunk")
        pieces[part] = data
    if len(pieces) != total:
        raise ValueError("Incomplete log chunks")
    result = json.loads("".join(pieces[number] for number in sorted(pieces)))
    if not isinstance(result, dict):
        raise ValueError("Log evidence must be an object")
    return result


def audit_log_rows(root, phase):
    request_id = phase.get("request_id")
    if not text(request_id):
        raise ValueError("request_id is required for audit log input")
    logs = [row for row in read_logs(root, phase["log_file"]) if row.get("request_id") == request_id]
    rows = []
    for head in logs:
        if (head.get("action") != "control_result" or not text(head.get("control"))
                or head["control"] not in CONTROLS):
            continue
        control = head["control"]
        try:
            if "evidence_chunks" in head:
                evidence = read_chunks([row for row in logs if row.get("action") == "control_evidence_chunk"
                                        and row.get("control") == control
                                        and row.get("resource", head.get("resource")) == head.get("resource")],
                                       head["evidence_chunks"])
            else:
                evidence = json.loads(head.get("evidence", ""))
            if not isinstance(evidence, dict):
                raise ValueError("Audit evidence must be an object")
            row = {"control_id": control, "status": head.get("status"), "request_id": request_id,
                   "resource_id": head.get("resource"), **{key: evidence.get(key) for key in
                   ("scope", "actual", "expected", "findings", "coverage_gaps", "remediation")}}
        except (ValueError, TypeError):
            row = {"control_id": control, "status": "ERROR", "request_id": request_id,
                   "coverage_gaps": ["Incomplete or invalid audit log evidence"]}
        rows.append(row)
    return rows


def audit_phase(root, phase, scopes):
    if phase is None:
        return {}
    if not isinstance(phase, dict) or ("rows" in phase and "log_file" in phase):
        raise ValueError("Audit phase must specify rows or one log_file")
    time = timestamp(phase.get("observed_at")).isoformat()
    if "log_file" in phase:
        try:
            rows = audit_log_rows(root, phase)
            problem = "No results for the selected audit request"
        except (OSError, ValueError):
            rows = []
            problem = "Audit log artifact or request could not be read"
        if not rows:
            rows = [{"control_id": control, "status": "ERROR", "coverage_gaps": [problem]} for control in scopes]
    else:
        rows = phase.get("rows", [])
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError("Audit rows must be objects")
    results = {}
    for control, expected in scopes.items():
        matches = distinct([row for row in rows if row.get("control_id") == control])
        if not matches:
            continue
        row = matches[0] if len(matches) == 1 else {"status": "ERROR", "coverage_gaps": ["Conflicting audit rows"]}
        gaps = row.get("coverage_gaps", [])
        malformed_gaps = not isinstance(gaps, list) or any(not text(gap) for gap in gaps)
        gaps = ["Invalid coverage data"] if malformed_gaps else list(gaps)
        matches_scope = same_scope(row.get("scope"), expected)
        if not matches_scope:
            gaps.append("Audit scope differs from report scope or is missing")
        status = row.get("status")
        if not isinstance(status, str) or status not in AUDIT_STATUSES:
            gaps.append("Invalid audit status")
            status = "ERROR"
        findings = row.get("findings")
        if status == "PASS" and (gaps or "coverage_gaps" not in row or findings != []
                                 or row.get("actual") is None or row.get("expected") is None):
            gaps.append("PASS lacks complete evidence, coverage or a clean findings list")
            status = "ERROR"
        if not matches_scope and not (status == "FAIL" and contained_scope(row.get("scope"), expected)):
            status = "ERROR"
        if status == "PASS" and CONTROLS[control][1] == "MANUAL":
            status = "MANUAL"
        results[control] = {**row, "control_id": control, "status": status, "observed_at": time,
                            "scope_matches": matches_scope, "coverage_gaps": gaps,
                            "findings": findings if isinstance(findings, list) else []}
    return results


def remediation_logs(root, entry):
    observed_at = timestamp(entry.get("observed_at")).isoformat()
    request_id = entry.get("request_id")
    if not text(request_id):
        raise ValueError("request_id is required for remediation log input")
    logs = [row for row in read_logs(root, entry["log_file"]) if row.get("request_id") == request_id]
    heads = [row for row in logs if row.get("action") == "remediation_result"]
    if len(heads) != 1:
        raise ValueError("One remediation log result is required per request ID")
    head = heads[0]
    if "evidence_chunks" in head:
        try:
            result = read_chunks([row for row in logs if row.get("action") == "remediation_evidence_chunk"],
                                 head["evidence_chunks"])
        except ValueError:
            return {"control_id": head.get("control_id"), "request_id": request_id, "observed_at": observed_at,
                    "status": "NOT_VERIFIED", "error": "Incomplete or invalid remediation log evidence"}
    else:
        result = head.get("result")
    if not isinstance(result, dict) or result.get("request_id") != request_id:
        raise ValueError("Remediation payload does not match request ID")
    notices = [row for row in logs if row.get("action") == "remediation_notification"]
    notification = {key: value for key, value in notices[0].items() if key not in {"action", "request_id"}} if len(notices) == 1 \
        else {"status": "NOT_VERIFIED", "reason": "Notification log missing or inconsistent"}
    return {**result, "request_id": request_id, "observed_at": observed_at, "notification": notification}
