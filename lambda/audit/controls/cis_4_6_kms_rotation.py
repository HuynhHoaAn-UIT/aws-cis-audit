"""CIS v7 4.6 (Automated): rotation enabled for customer-created symmetric CMKs."""

CONTROL_ID = "4.6"


def check(resource):
    if not isinstance(resource, dict):
        return CONTROL_ID, "ERROR", "(missing key)", "Missing KMS key inventory evidence"
    identifier = resource.get("Arn") or resource.get("KeyId")
    if not identifier:
        return CONTROL_ID, "ERROR", "(missing key)", "Missing KeyId/Arn evidence"
    manager = resource.get("KeyManager")
    state = resource.get("KeyState")
    spec = resource.get("KeySpec", "SYMMETRIC_DEFAULT")
    if manager != "CUSTOMER" or state != "Enabled" or spec != "SYMMETRIC_DEFAULT":
        return (
            CONTROL_ID,
            "NOT_APPLICABLE",
            identifier,
            f"Skipped non-applicable key (KeyManager={manager}, KeyState={state}, KeySpec={spec})",
        )
    rotation = resource.get("KeyRotationEnabled")
    if not isinstance(rotation, bool):
        return CONTROL_ID, "ERROR", identifier, f"Invalid KeyRotationEnabled value: {rotation!r}"
    if rotation is True:
        return CONTROL_ID, "PASS", identifier, "KeyRotationEnabled=True"
    return CONTROL_ID, "FAIL", identifier, "KeyRotationEnabled=False"
