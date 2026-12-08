"""CIS 3.2.1 — Kiểm tra mã hóa dữ liệu lưu trữ của một RDS DB instance."""

CONTROL_ID = "3.2.1"


def check(resource):
    """Nhận một phần tử DBInstances từ RDS DescribeDBInstances do handler truyền vào."""
    resource_id = resource.get("DBInstanceIdentifier")
    if not resource_id:
        return CONTROL_ID, "ERROR", "(chưa rõ DB)", "Thiếu DBInstanceIdentifier"

    # RDS trả về True hoặc False. Thiếu bằng chứng thì ghi ERROR.
    encrypted = resource.get("StorageEncrypted")
    if not isinstance(encrypted, bool):
        return CONTROL_ID, "ERROR", resource_id, "StorageEncrypted thiếu hoặc sai kiểu"

    status = "PASS" if encrypted else "FAIL"
    return CONTROL_ID, status, resource_id, f"StorageEncrypted={encrypted}"
