"""CIS 3.2.2 — Kiểm tra tự động nâng phiên bản nhỏ của một RDS DB instance."""

CONTROL_ID = "3.2.2"


def check(resource):
    """Nhận một phần tử DBInstances từ RDS DescribeDBInstances do handler truyền vào."""
    resource_id = resource.get("DBInstanceIdentifier")
    if not resource_id:
        return CONTROL_ID, "ERROR", "(chưa rõ DB)", "Thiếu DBInstanceIdentifier"

    # RDS trả về True hoặc False. Thiếu bằng chứng thì ghi ERROR.
    enabled = resource.get("AutoMinorVersionUpgrade")
    if not isinstance(enabled, bool):
        return CONTROL_ID, "ERROR", resource_id, "AutoMinorVersionUpgrade thiếu hoặc sai kiểu"

    status = "PASS" if enabled else "FAIL"
    return CONTROL_ID, status, resource_id, f"AutoMinorVersionUpgrade={enabled}"
