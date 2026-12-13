"""Gửi một email audit cho mỗi lần Lambda tổng hợp kết quả."""
import os

# CONTROL_NAMES ánh xạ mã tiêu chí sang tên hiển thị trong email.
# Thêm tên tiêu chí mới vào đây để người nhận biết nội dung cần kiểm tra.
CONTROL_NAMES = {
    "3.2.1": "RDS storage is encrypted at rest",
    "3.2.2": "RDS Auto Minor Version Upgrade is enabled",
    "4.5": "CloudTrail logs are encrypted with a customer managed KMS key",
    "3.2.3": "RDS private accessibility (network review required)",
    "3.2.4": "RDS Multi-AZ (Manual)",
    "5.3": "Root account usage monitoring (Manual)",
    "5.4": "IAM policy change monitoring (Manual)",
    "5.16": "Security Hub is enabled in the audited region",
    "RDS-EXTRA-01": "RDS deletion protection (project extension, not CIS)",
    "3.1.1": "S3 Bucket Policy denies non-TLS requests",
    "3.1.4": "S3 Block Public Access is enabled",
    "6.7": "EC2 instances require IMDSv2",
}


def send_report(client, counts, rows, topic_arn=None):
    # Phần tổng hợp đếm mọi kết quả. Phần chi tiết chỉ liệt kê các mục chưa PASS.
    issues = []
    for control, status, resource, evidence in rows:
        if status == "PASS":
            continue
        label = "Resource"
        if control == "4.5":
            label = "Trail"
            resource = resource.rsplit("/", 1)[-1]
        elif control in ("3.1.1", "3.1.4"):
            label = "Bucket"
        elif control == "6.7":
            label = "Instance"
        if evidence == "KmsKeyId is empty":
            evidence += "."
        issues.append(f"- [{status}] {control}: {CONTROL_NAMES.get(control, control)}\n"
                      f"  {label}: {resource}\n  {evidence}")
    # Sửa tiêu đề ở title và mẫu nội dung email ở body bên dưới.
    title = "AWS CIS Audit - " + ("Canh bao" if issues else "Ket qua")
    total = sum(counts.values())
    details = "\n".join(issues) or "Khong co."
    body = (
        f"{title}\n\nRegion: {os.environ['AWS_REGION']}\n"
        f"Tong so control: {total}\n"
        f"PASS: {counts.get('PASS', 0)} | FAIL: {counts.get('FAIL', 0)} | "
        f"ERROR: {counts.get('ERROR', 0)} | MANUAL: {counts.get('MANUAL', 0)}\n\n"
        f"Cac control can xu ly:\n{details}"
    )
    # handler.py lấy topic_arn từ AUDIT_TOPIC_ARN. Nếu thiếu, hàm sẽ dùng SES.
    if topic_arn:
        response = client.publish(TopicArn=topic_arn, Subject=title, Message=body)
        return {"sns_message_id": response["MessageId"], "total": total}
    response = client.send_email(
        Source=os.environ["SENDER"],
        Destination={"ToAddresses": [os.environ["RECIPIENT"]]},
        Message={
            "Subject": {"Data": title, "Charset": "UTF-8"},
            "Body": {"Text": {"Data": body, "Charset": "UTF-8"}},
        },
    )
    return {"ses_message_id": response["MessageId"], "total": total}