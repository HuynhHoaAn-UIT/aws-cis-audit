"""CIS 3.1.4 — Kiểm tra S3 Block Public Access bật đầy đủ 4 cờ."""

CONTROL_ID = "3.1.4"
BPA_KEYS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def check(resource):
    bucket_id = resource.get("BucketName")
    if not bucket_id:
        return CONTROL_ID, "ERROR", "(chưa rõ bucket)", "Thiếu BucketName"

    cfg = resource.get("PublicAccessBlockConfiguration") or {}
    state = {k: bool(cfg.get(k, False)) for k in BPA_KEYS}
    passed = all(state.values())
    status = "PASS" if passed else "FAIL"
    return CONTROL_ID, status, bucket_id, f"BPA={state}"