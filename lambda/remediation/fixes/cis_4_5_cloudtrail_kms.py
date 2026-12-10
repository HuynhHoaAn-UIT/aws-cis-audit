# Nếu trail đã có KmsKeyId, hàm trả về None và giữ nguyên khóa hiện tại.
# Nếu chưa có, hàm kiểm tra khóa do khách hàng quản lý đang bật, cập nhật
# cấu hình trail rồi đọc lại để xác nhận ARN của khóa khớp với key_arn.
import boto3


def apply(arn, key_arn):
    trail = boto3.client("cloudtrail")
    if trail.get_trail(Name=arn)["Trail"].get("KmsKeyId"):
        return None
    key = boto3.client("kms").describe_key(KeyId=key_arn)["KeyMetadata"]
    if key["KeyManager"] != "CUSTOMER" or key["KeyState"] != "Enabled":
        raise ValueError("Expected an enabled customer-managed KMS key")
    trail.update_trail(Name=arn, KmsKeyId=key_arn)
    observed = trail.get_trail(Name=arn)["Trail"].get("KmsKeyId")
    if observed != key_arn:
        raise RuntimeError("CloudTrail has not confirmed the configured key ARN")
    return observed
