"""CIS 6.7 — Kiểm tra EC2 instance bắt buộc dùng IMDSv2."""

CONTROL_ID = "6.7"


def check(resource):
    instance_id = resource.get("InstanceId")
    if not instance_id:
        return CONTROL_ID, "ERROR", "(chưa rõ instance)", "Thiếu InstanceId"

    meta = resource.get("MetadataOptions") or {}
    tokens = meta.get("HttpTokens", "unknown")
    endpoint = meta.get("HttpEndpoint", "unknown")
    passed = endpoint == "enabled" and tokens == "required"
    status = "PASS" if passed else "FAIL"
    return CONTROL_ID, status, instance_id, f"HttpTokens={tokens}, HttpEndpoint={endpoint}"