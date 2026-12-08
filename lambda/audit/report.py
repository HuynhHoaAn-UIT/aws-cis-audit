"""Gửi một email audit cho mỗi lần Lambda tổng hợp kết quả."""
import json
import os

CONTROL_NAMES = {
    "3.2.1": "RDS storage is encrypted at rest",
    "3.2.2": "RDS Auto Minor Version Upgrade is enabled",
    "4.5": "CloudTrail logs are encrypted with a customer managed KMS key",
}


def send_report(ses, counts, rows):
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
    data = {
        "result": "Canh bao" if issues else "Ket qua",
        "region": os.environ["AWS_REGION"],
        "total": sum(counts.values()),
        "passed": counts.get("PASS", 0),
        "failed": counts.get("FAIL", 0),
        "errors": counts.get("ERROR", 0),
        "manual": counts.get("MANUAL", 0),
        "issues": "\n".join(issues) or "Khong co.",
    }
    response = ses.send_templated_email(
        Source=os.environ["SENDER"],
        Destination={"ToAddresses": [os.environ["RECIPIENT"]]},
        Template=os.environ["AUDIT_TEMPLATE"],
        TemplateData=json.dumps(data, ensure_ascii=False),
    )
    return {"ses_message_id": response["MessageId"], "total": data["total"]}
