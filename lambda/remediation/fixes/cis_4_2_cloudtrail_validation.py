"""Enable the validation flag on one owned CloudTrail trail."""
from safety import UnsafeState, attempt, blocked, prepare


def read_trail(calls, target):
    response = calls.call("cloudtrail", "get_trail", target.region, Name=target.arn)
    trail = response.get("Trail")
    if (not isinstance(trail, dict) or trail.get("TrailARN") != target.arn or trail.get("HomeRegion") != target.region
            or trail.get("Name", target.resource_id) != target.resource_id):
        raise UnsafeState("trail identity or Home Region could not be verified")
    if trail.get("IsOrganizationTrail") is not False:
        raise UnsafeState("organization trail or ownership not verified")
    if type(trail.get("LogFileValidationEnabled")) is not bool:
        raise UnsafeState("LogFileValidationEnabled missing or malformed")
    return trail


def apply(calls, target, options, result):
    result["limitations"].append("Digest integrity was not verified by this configuration check.")
    try:
        before = read_trail(calls, target)
        expected = {**before, "LogFileValidationEnabled": True}
        disabled = before["LogFileValidationEnabled"] is False
        finding = {"status": "FAIL" if disabled else "PASS",
                   "reason": "Log file validation is disabled" if disabled else None}
        plan = [{"operation": "UpdateTrail", "changes": {"EnableLogFileValidation": True}}] if disabled else []
        if not prepare(result, before, expected, finding, plan):
            return
        current = read_trail(calls, target)
        if current == expected:
            result.update(status="NOOP", reason="Validation enabled before write", after=current,
                          reaudit={"status": "PASS", "reason": None})
            return
        if current != before:
            raise UnsafeState("trail configuration changed before update")
        calls.write_budget()
    except UnsafeState as exc:
        blocked(result, str(exc))
        return

    attempt(calls, result, "cloudtrail", "update_trail", target.region, plan[0],
            Name=target.arn, EnableLogFileValidation=True)
    action = result["executed_actions"][-1]
    try:
        after = read_trail(calls, target)
        if after == expected:
            result.update(status="REMEDIATED", after=after, reaudit={"status": "PASS", "reason": None})
        elif after == before:
            result.update(status="FAILED", after=after, error=action["error"] or "Validation remains disabled",
                          reaudit={"status": "FAIL", "reason": "Log file validation remains disabled"})
        else:
            result.update(status="NOT_VERIFIED", after=after,
                          error="Trail configuration differs from expected state",
                          reaudit={"status": "NOT_VERIFIED", "reason": "Unexpected trail configuration"})
    except UnsafeState as exc:
        result.update(status="NOT_VERIFIED", error=str(exc),
                      reaudit={"status": "NOT_VERIFIED", "reason": str(exc)})
