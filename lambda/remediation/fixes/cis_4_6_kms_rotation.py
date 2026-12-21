"""Opt-in remediation helper for CIS 4.6 (enable KMS CMK automatic key rotation).

Defaults to dry_run=True and requires an explicit AuditOwner tag guard before writing.
"""


def apply(client, key_id, *, owner_tag_value, dry_run=True):
    if not key_id or not owner_tag_value:
        raise ValueError("key_id and owner_tag_value are required")
    meta = client.describe_key(KeyId=key_id)["KeyMetadata"]
    if (
        meta.get("KeyManager") != "CUSTOMER"
        or meta.get("KeyState") != "Enabled"
        or meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT"
    ):
        return {"status": "skipped", "reason": "not an enabled customer-managed symmetric key", "key_id": key_id}
    tags = {t["TagKey"]: t["TagValue"] for t in client.list_resource_tags(KeyId=key_id).get("Tags", [])}
    if tags.get("AuditOwner") != owner_tag_value:
        return {"status": "skipped", "reason": "AuditOwner tag mismatch", "key_id": key_id}
    before = client.get_key_rotation_status(KeyId=key_id).get("KeyRotationEnabled")
    if before is True:
        return {"status": "skipped", "reason": "rotation already enabled", "key_id": key_id}
    if dry_run:
        return {"status": "dry-run", "before": before, "planned": True, "key_id": key_id}
    client.enable_key_rotation(KeyId=key_id)
    after = client.get_key_rotation_status(KeyId=key_id).get("KeyRotationEnabled")
    return {"status": "fixed" if after is True else "pending", "before": before, "after": after, "key_id": key_id}
