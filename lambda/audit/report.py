"""Gửi một email audit cho mỗi lần Lambda tổng hợp kết quả."""
import os

CONTROL_NAMES = {
    "3.2.1": "RDS storage is encrypted at rest",
    "3.2.2": "RDS Auto Minor Version Upgrade is enabled",
    "4.5": "CloudTrail logs are encrypted with a customer managed KMS key",
}


def send_report(client, counts, rows, topic_arn=None):
    issues = []
    for control, status, resource, evidence in rows:
        if status == "PASS":
            continue
        label = "Resource"
        if control == "4.5":
            label = "Trail"
            resource = resource.rsplit("/", 1)[-1]
        if evidence == "KmsKeyId is empty":
            evidence += "."
        issues.append(f"- [{status}] {control}: {CONTROL_NAMES.get(control, control)}\n"
                      f"  {label}: {resource}\n  {evidence}")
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
