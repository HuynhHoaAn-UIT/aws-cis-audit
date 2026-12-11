"""Shared scoped checks; missing SDK evidence must never become PASS."""


def check_flag(resource, control_id, field, expected, manual=False):
    identifier = resource.get("DBInstanceIdentifier")
    if not identifier or not isinstance(resource.get(field), bool):
        return control_id, "ERROR", identifier or "(unknown DB)", f"Missing/invalid {field} or DBInstanceIdentifier"
    matched = resource[field] is expected
    status = ("MANUAL" if manual else "PASS") if matched else "FAIL"
    note = f"{field}={resource[field]}"
    if manual and matched:
        note += "; automated prerequisite verified; review benchmark applicability and network/HA evidence manually"
    return control_id, status, identifier, note
