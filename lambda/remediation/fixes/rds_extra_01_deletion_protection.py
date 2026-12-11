"""Opt-in helper only; deliberately NOT wired to the CloudTrail fix handler."""


def apply(client, identifier, *, owner_tag_value, dry_run=True):
    if not identifier or not owner_tag_value:
        raise ValueError("Explicit DB identifier and owner tag value are required")
    db = client.describe_db_instances(DBInstanceIdentifier=identifier)["DBInstances"][0]
    tags = client.list_tags_for_resource(ResourceName=db["DBInstanceArn"])["TagList"]
    if not any(tag["Key"] == "AuditOwner" and tag["Value"] == owner_tag_value for tag in tags):
        return {"status": "skipped", "reason": "AuditOwner tag does not match"}
    if db.get("DeletionProtection") is True:
        return {"status": "skipped", "reason": "already protected"}
    if dry_run:
        return {"status": "dry-run", "resource": identifier, "DeletionProtection": True}
    # Do not set ApplyImmediately: that could also apply unrelated pending changes.
    client.modify_db_instance(DBInstanceIdentifier=identifier, DeletionProtection=True)
    after = client.describe_db_instances(DBInstanceIdentifier=identifier)["DBInstances"][0]
    return {"status": "fixed" if after.get("DeletionProtection") is True else "pending",
            "resource": identifier}
