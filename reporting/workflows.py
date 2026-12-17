"""Publish approved offline inputs and verify downloaded S3 bundles."""
from hashlib import file_digest, sha256
import json

from .catalog import MANUAL
from .inputs import ARTIFACT_FILENAME, case_file, matches, scope
from .manual import evidence_manifest
from .reports import build_reports
from .render import JSON, TITLES, json_bytes, redact, report_artifacts


def control_record(report, control):
    return next(row for row in report["controls"] if row["control_id"] == control)


def verify_compliance(reports):
    compared = set()
    for row in reports["audit"]["controls"]:
        before, after = row["before"], row["after"]
        if (before and after and before["scope_matches"] and after["scope_matches"]
                and after["observed_at"] > before["observed_at"]):
            compared.add(row["control_id"])
    for row in reports["remediation"]["controls"]:
        control = row["control_id"]
        activity = [operation["observed_at"] for operation in row.get("operations", [])]
        if row.get("verification"):
            activity.append(row["verification"]["observed_at"])
        if control in compared:
            before, after = (control_record(reports["audit"], control)[phase]["observed_at"]
                             for phase in ("before", "after"))
            if any(before <= observed <= after for observed in activity):
                return
    raise ValueError("Compliance publication requires corresponding before/after audits and remediation evidence")


def raw_artifacts(root, entries, row, synthetic):
    from .storage import MAX_BYTES, OCTETS

    control = row["control_id"]
    manifest = evidence_manifest(entries, root, control, row["scope"], set(MANUAL[control]["checklist"]), None, None)
    if not manifest:
        raise ValueError("At least one manual evidence file is required")
    artifacts = {}
    total = 0
    for record in entries:
        path = case_file(root, record["path"])
        with path.open("rb") as stream:
            body = stream.read(MAX_BYTES + 1)
        proof = manifest[record["id"]]
        if len(body) > MAX_BYTES or sha256(body).hexdigest() != proof["sha256"]:
            raise ValueError("Evidence exceeds the size limit or changed after validation")
        filename = f"proof-{proof['sha256']}"
        if filename not in artifacts:
            total += len(body)
            if total > MAX_BYTES:
                raise ValueError("Evidence bundle exceeds the size limit")
        artifacts[filename] = (body, OCTETS)
        proof["artifact"] = filename
    index = {"schema_version": 1, "control_id": control, "scope": row["scope"],
             "evidence": list(manifest.values()), "authenticity": "NOT_VERIFIED", "synthetic": synthetic}
    return {"index.json": (json_bytes(redact(index)), JSON), **artifacts}


def publish_input(storage, kind, document, root, observed_at, *, control=None):
    if scope(document.get("scope"))["account"] != storage.account:
        raise ValueError("Input account differs from approved storage account")
    reports = build_reports(document, root)
    if kind in TITLES:
        if kind == "compliance":
            verify_compliance(reports)
        return storage.publish(kind, document["run_id"], observed_at, report_artifacts(kind, reports[kind]))
    if control not in MANUAL or kind not in ("manual-evidence", "manual-review"):
        raise ValueError("Select manual evidence or review and one assigned manual control")
    row = control_record(reports["remediation"], control)
    if kind == "manual-review":
        if not row["reviewer_decision"]:
            raise ValueError("No valid scope- and evidence-bound reviewer decision")
        decision = {"schema_version": 1, **row["reviewer_decision"], "synthetic": document.get("synthetic", False)}
        artifacts = {"decision.json": (json_bytes(redact(decision)), JSON)}
    else:
        cases = [item for item in document["manual"] if item["control_id"] == control]
        if len(cases) != 1 or scope(cases[0].get("scope")) != row["scope"]:
            raise ValueError("Expected one manual record in the approved scope")
        artifacts = raw_artifacts(root, cases[0].get("evidence", []), row, document.get("synthetic", False))
    return storage.publish(kind, document["run_id"], observed_at, artifacts, control=control)


def verify_bundle(path):
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("Invalid bundle manifest")
    records = manifest.get("artifacts")
    if not isinstance(records, list) or not records:
        raise ValueError("Manifest has no artifacts")
    seen = set()
    for artifact in records:
        if not isinstance(artifact, dict):
            raise ValueError("Invalid artifact descriptor")
        name = artifact.get("name")
        if (not matches(ARTIFACT_FILENAME, name) or ".." in name or name in seen or name in ("manifest.json", "notification.json")
                or not matches(r"[0-9a-f]{64}", artifact.get("sha256"))
                or type(artifact.get("size")) is not int or artifact["size"] < 0):
            raise ValueError("Invalid artifact name or checksum in manifest")
        seen.add(name)
        local = case_file(path.parent, name)
        with local.open("rb") as stream:
            digest = file_digest(stream, "sha256").hexdigest()
        if digest != artifact["sha256"] or local.stat().st_size != artifact["size"]:
            raise ValueError(f"Downloaded artifact does not match manifest ({name})")
    kind = manifest.get("type")
    if kind in TITLES:
        if seen != {f"{kind}-report.html", f"{kind}-report.json"}:
            raise ValueError("Both HTML and JSON are required")
    elif kind == "manual-review":
        if seen != {"decision.json"}:
            raise ValueError("Reviewer decision missing")
    elif kind == "manual-evidence":
        if "index.json" not in seen or not any(name.startswith("proof-") for name in seen):
            raise ValueError("Evidence bundle is incomplete")
    else:
        raise ValueError("Unknown bundle type")
    return manifest
