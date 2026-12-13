"""CIS 3.1.1 — Kiểm tra S3 Bucket Policy từ chối request không dùng TLS."""
import json

CONTROL_ID = "3.1.1"


def check(resource):
    bucket_id = resource.get("BucketName")
    if not bucket_id:
        return CONTROL_ID, "ERROR", "(chưa rõ bucket)", "Thiếu BucketName"

    raw_policy = resource.get("Policy")
    if not raw_policy:
        return CONTROL_ID, "FAIL", bucket_id, "DenyNonTLS is false (NoSuchBucketPolicy)"

    policy = json.loads(raw_policy) if isinstance(raw_policy, str) else raw_policy
    statements = policy.get("Statement", [])
    if not isinstance(statements, list):
        statements = [statements]

    for stmt in statements:
        if stmt.get("Effect") == "Deny":
            secure_val = str(
                stmt.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport", "")
            ).lower()
            if secure_val == "false":
                return CONTROL_ID, "PASS", bucket_id, "DenyNonTLS is true"

    return CONTROL_ID, "FAIL", bucket_id, "DenyNonTLS is false"