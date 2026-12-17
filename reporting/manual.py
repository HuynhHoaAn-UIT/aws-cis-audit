"""Record offline manual remediation and bind reviewer decisions to local evidence."""
from hashlib import file_digest
import re

from .catalog import MANUAL
from .inputs import case_file, same_scope, strings, text, timestamp


def action_records(records, baseline):
    if not isinstance(records, list):
        raise ValueError("Actions must be an array")
    actions = []
    for record in records:
        if not isinstance(record, dict) or not all(text(record.get(key)) for key in ("operator", "description")):
            raise ValueError("Each action requires operator and description")
        performed_at = timestamp(record.get("performed_at"))
        if baseline and performed_at < baseline:
            raise ValueError("Action predates the baseline audit")
        actions.append({"operator": record["operator"], "description": record["description"],
                        "performed_at": performed_at.isoformat()})
    return sorted(actions, key=lambda action: action["performed_at"])


def evidence_manifest(records, root, control, scope, checks, first_action, last_action):
    if not isinstance(records, list):
        raise ValueError("Evidence must be an array")
    manifest = {}
    for record in records:
        if not isinstance(record, dict) or record.get("control_id") != control or not same_scope(record.get("scope"), scope):
            raise ValueError("Evidence must match control and scope")
        evidence_id, digest, phase = (record.get(key) for key in ("id", "sha256", "phase"))
        if not text(evidence_id) or evidence_id in manifest:
            raise ValueError("Evidence IDs must be present and unique")
        if not text(digest) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("Each evidence file requires its SHA-256")
        with case_file(root, record.get("path")).open("rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError("Evidence SHA-256 does not match file bytes")
        completed = record.get("checks", [])
        if not strings(completed) or not set(completed) <= checks:
            raise ValueError("Invalid evidence checklist keys")
        observed = timestamp(record.get("observed_at"))
        if (phase not in ("before", "after")
                or (phase == "before" and first_action and observed > first_action)
                or (phase == "after" and last_action and observed < last_action)):
            raise ValueError("Evidence phase or timestamp conflicts with action history")
        manifest[evidence_id] = {"id": evidence_id, "sha256": digest, "phase": phase,
                                 "observed_at": observed.isoformat(), "checks": completed}
    if {proof["sha256"] for proof in manifest.values() if proof["phase"] == "before"} & {
            proof["sha256"] for proof in manifest.values() if proof["phase"] == "after"}:
        raise ValueError("Before and after evidence must be separately identifiable")
    return manifest


def evidence_ids(references, manifest):
    if not isinstance(references, list) or not references:
        raise ValueError("Evidence references are required")
    resolved = set()
    for ref in references:
        if not isinstance(ref, dict) or not text(ref.get("sha256")):
            raise ValueError("Evidence references require SHA-256")
        matches = [key for key, proof in manifest.items() if proof["sha256"] == ref["sha256"]
                   and ("id" not in ref or ref["id"] == key)]
        if len(matches) != 1 or matches[0] in resolved:
            raise ValueError("Evidence reference does not uniquely match the verified manifest")
        resolved.add(matches[0])
    return resolved


def verification_record(record, manifest, baseline):
    if not isinstance(record, dict) or record.get("status") not in ("PASS", "FAIL", "NOT_VERIFIED"):
        raise ValueError("Verification status is missing or invalid")
    observed = timestamp(record.get("observed_at"))
    findings = record.get("remaining_findings")
    if (not isinstance(findings, list) or (record["status"] == "PASS" and findings)
            or (record["status"] == "FAIL" and not findings)):
        raise ValueError("Remaining findings must agree with the verification status")
    refs = evidence_ids(record.get("evidence"), manifest)
    if (baseline and observed < baseline) or any(
            manifest[key]["phase"] != "after" or timestamp(manifest[key]["observed_at"]) > observed
            or (baseline and timestamp(manifest[key]["observed_at"]) < baseline)
            for key in refs):
        raise ValueError("Verification must reference after evidence observed between baseline and verification")
    return {"status": record["status"], "observed_at": observed.isoformat(), "remaining_findings": findings,
            "evidence": [manifest[key] for key in sorted(refs)]}, refs


def reviewer_record(record, control, scope, manifest, verification, verified_refs, checks, after):
    if not isinstance(record, dict) or record.get("control_id") != control or not same_scope(record.get("scope"), scope):
        raise ValueError("Reviewer decision must match control and scope")
    reviewed = timestamp(record.get("reviewed_at"))
    decision = record.get("decision")
    if (not text(record.get("reviewer")) or not text(record.get("reason"))
            or decision not in ("PASS", "FAIL", "NOT_VERIFIED") or decision != verification["status"]
            or reviewed < timestamp(verification["observed_at"])):
        raise ValueError("Reviewer identity, reason, decision or review time is inconsistent with verification")
    refs = evidence_ids(record.get("evidence"), manifest)
    if (not verified_refs <= refs or not any(manifest[key]["phase"] == "before" for key in refs)
            or any(timestamp(manifest[key]["observed_at"]) > reviewed for key in refs)):
        raise ValueError("Reviewer must link before evidence and all after evidence used for verification")
    checked = record.get("checklist")
    if not strings(checked) or not set(checked) <= checks:
        raise ValueError("Reviewer checklist is invalid")
    if decision == "PASS":
        supported = {check for key in verified_refs for check in manifest[key]["checks"]}
        missing = sorted(checks - (supported & set(checked)))
        if missing:
            raise ValueError("Required reviewed after evidence is missing for " + ", ".join(missing))
        if (after and after["status"] == "FAIL"
                and timestamp(after["observed_at"]) >= timestamp(verification["observed_at"])):
            raise ValueError("An audit within scope still reports a finding at or after verification")
    return {"reviewer": record["reviewer"], "reviewed_at": reviewed.isoformat(), "control_id": control,
            "scope": scope, "decision": decision, "reason": record["reason"], "checklist": checked,
            "evidence": [manifest[key] for key in sorted(refs)],
            "reviewer_identity": "SELF_ASSERTED", "authenticated_approval": False,
            "evidence_authenticity": "NOT_VERIFIED"}


def evaluate_manual(control, cases, scope, before, after, root):
    has_finding = any(audit and audit["status"] == "FAIL" for audit in (before, after))
    status = "ACTION_REQUIRED" if has_finding else "NOT_STARTED"
    result = {"remediation_status": status, "guidance": MANUAL[control],
              "actions": [], "evidence": [], "verification": None, "reviewer_decision": None,
              "limitations": []}
    if not cases:
        return result
    try:
        if len(cases) != 1 or not same_scope(cases[0].get("scope"), scope):
            raise ValueError("Expected one manual record matching the report scope")
        case = cases[0]
        baseline = timestamp(before["observed_at"]) if before else None
        actions = action_records(case.get("actions", []), baseline)
        result["actions"] = actions
        if actions:
            result["remediation_status"] = "IN_PROGRESS"
        first_action = timestamp(actions[0]["performed_at"]) if actions else None
        last_action = timestamp(actions[-1]["performed_at"]) if actions else None
        checks = set(MANUAL[control]["checklist"])
        manifest = evidence_manifest(case.get("evidence", []), root, control, scope, checks, first_action, last_action)
        result["evidence"] = list(manifest.values())
        if "verification" not in case and "review" not in case:
            return result
        verification, refs = verification_record(case.get("verification"), manifest, baseline)
        result["verification"] = verification
        if "review" not in case:
            result["remediation_status"] = "PENDING_REVIEW"
            return result
        review = reviewer_record(case["review"], control, scope, manifest, verification, refs, checks, after)
        if review["decision"] == "PASS" and has_finding and not actions:
            raise ValueError("A prior finding requires a recorded action to attribute remediation")
        result["reviewer_decision"] = review
        result["remediation_status"] = {"PASS": "VERIFIED" if actions else "NOT_STARTED", "FAIL": "FAILED",
                                        "NOT_VERIFIED": "NOT_VERIFIED"}[review["decision"]]
    except ValueError as exc:
        result["remediation_status"] = "NOT_VERIFIED"
        result["limitations"].append(str(exc))
    except OSError:
        result["remediation_status"] = "NOT_VERIFIED"
        result["limitations"].append("Evidence artifact could not be read")
    return result
