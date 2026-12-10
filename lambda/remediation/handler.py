# Lambda lấy trail và khóa KMS từ TRAIL_ARN và KEY_ARN trong biến môi trường.
# Nếu trail đã có khóa, Lambda trả về skipped và không gửi email.
# Sau khi xác nhận khóa mới, Lambda gửi email qua SES bằng mẫu REMEDIATION_TEMPLATE.
import json
import os

import boto3
from fixes.cis_4_5_cloudtrail_kms import apply


def handler(event, context):
    arn = os.environ["TRAIL_ARN"]
    # Kiểm tra cấu hình gửi trước khi cập nhật trail.
    template = os.environ["REMEDIATION_TEMPLATE"]
    sender, recipient = os.environ["SENDER"], os.environ["RECIPIENT"]
    verified_key = apply(arn, os.environ["KEY_ARN"])
    if verified_key is None:
        return {"status": "skipped"}
    # apply chỉ sửa khi key trống và đã đọc lại đúng key ARN bằng GetTrail.
    data = {"region": os.environ["AWS_REGION"], "trail": arn.rsplit("/", 1)[-1],
            "before": "none", "after": verified_key}
    response = boto3.client("ses").send_templated_email(
        Source=sender, Destination={"ToAddresses": [recipient]}, Template=template,
        TemplateData=json.dumps(data),
    )
    return {"status": "fixed", "ses_message_id": response["MessageId"]}
