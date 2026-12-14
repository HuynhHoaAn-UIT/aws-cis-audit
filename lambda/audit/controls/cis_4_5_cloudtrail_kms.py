"""CIS 4.5 — Trail dùng khóa KMS do khách hàng quản lý."""
import boto3

CONTROL_ID = "4.5"


def check(resource):
    arn = resource["TrailARN"]
    key_id = resource.get("KmsKeyId")
    if not key_id:
        return CONTROL_ID, "FAIL", arn, "KmsKeyId is empty"
    if "_verified_manager" in resource:
        manager = resource["_verified_manager"]
        return CONTROL_ID, "PASS" if manager == "CUSTOMER" else "FAIL", arn, f"KeyManager={manager}"
    manager = boto3.client("kms").describe_key(KeyId=key_id)["KeyMetadata"]["KeyManager"]
    return CONTROL_ID, "PASS" if manager == "CUSTOMER" else "FAIL", arn, f"KeyManager={manager}"
