"""Gửi một email audit cho mỗi lần Lambda tổng hợp kết quả."""
import json
import os

# CONTROL_NAMES ánh xạ mã tiêu chí sang tên hiển thị trong email.
# Thêm tên tiêu chí mới vào đây để người nhận biết nội dung cần kiểm tra.
CONTROL_NAMES = {
    "3.1.1": "S3 Bucket Policy denies non-TLS requests",
    "3.1.4": "S3 Block Public Access is enabled",
    "6.7": "EC2 instances require IMDSv2",
    "3.2.1": "RDS storage is encrypted at rest",
    "3.2.2": "RDS Auto Minor Version Upgrade is enabled",
    "4.1": "Ensure CloudTrail is enabled in all regions",
    "4.2": "Ensure CloudTrail log file validation is enabled",
    "4.5": "CloudTrail logs are encrypted with a customer managed KMS key",
    "4.10": "Ensure all AWS-managed web front-end services have access logging enabled",
    "5.5": "Ensure CloudTrail configuration changes are monitored",
    "6.4": "Ensure no security groups allow ingress from ::/0 to remote server administration ports",
    "6.5": "Ensure the default security group of every VPC restricts all traffic",
    "3.2.3": "RDS private accessibility (network review required)",
    "3.2.4": "RDS Multi-AZ (Manual)",
    "4.6": "Customer-created symmetric KMS CMK rotation is enabled",
    "5.3": "Root account usage monitoring (Manual)",
    "5.4": "IAM policy change monitoring (Manual)",
    "5.10": "Security group change monitoring (Manual)",
}


def evidence_preview(evidence, limit, request_id):
    if len(evidence.encode("utf-8")) <= limit:
        return evidence
    try:
        data = json.loads(evidence)
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    findings, gaps = data.get("findings", []), data.get("coverage_gaps", [])
    summary = json.dumps({"scope": data.get("scope"), "finding_count": len(findings),
                          "example_findings": findings[:2], "coverage_gap_count": len(gaps),
                          "example_coverage_gaps": gaps[:3]}, ensure_ascii=False)
    preview = summary.encode("utf-8")[:limit].decode("utf-8", errors="ignore")
    return f"{preview}\n  Full evidence in CloudWatch Logs, request {request_id or 'see invocation logs'}."


def send_report(client, counts, rows, topic_arn=None, *, request_id=None, report_info=""):
    # Phần tổng hợp đếm mọi kết quả. Phần chi tiết chỉ liệt kê các mục chưa PASS.
    issues = []
    scopes = set()
    detail_limit = 120_000 // max(1, len(rows))
    for control, status, resource, evidence in rows:
        if control in {"4.1", "4.2", "4.10", "5.5", "6.4", "6.5"} and evidence.startswith("{"):
            observation = json.loads(evidence).get("scope")
            scopes.add(json.dumps(observation, ensure_ascii=False, sort_keys=True))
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
        elif control == "4.6":
            label = "KMS Key"
        if evidence == "KmsKeyId is empty":
            evidence += "."
        evidence = evidence_preview(evidence, detail_limit, request_id)
        issues.append(f"- [{status}] {control}: {CONTROL_NAMES.get(control, control)}\n"
                      f"  {label}: {resource}\n  {evidence}")
    # Sửa tiêu đề ở title và mẫu nội dung email ở body bên dưới.
    title = "AWS CIS Audit - " + ("Canh bao" if issues else "Ket qua")
    total = sum(counts.values())
    details = "\n".join(issues) or "Khong co."
    scope_summary = "".join(f"Audit scope: {scope}\n" for scope in sorted(scopes))
    body = (
        f"{title}\n\nRegion: {os.environ['AWS_REGION']}\n{scope_summary}"
        f"Tong so control: {total}\n"
        f"PASS: {counts.get('PASS', 0)} | FAIL: {counts.get('FAIL', 0)} | "
        f"ERROR: {counts.get('ERROR', 0)} | MANUAL: {counts.get('MANUAL', 0)}\n\n"
        f"Cac control can xu ly:\n{details}"
    )
    return {**send_message(client, title, body + report_info, topic_arn), "total": total}


def send_message(client, title, body, topic_arn):
    if topic_arn:
        response = client.publish(TopicArn=topic_arn, Subject=title, Message=body)
        return {"sns_message_id": response["MessageId"]}
    response = client.send_email(
        Source=os.environ["SENDER"],
        Destination={"ToAddresses": [os.environ["RECIPIENT"]]},
        Message={
            "Subject": {"Data": title, "Charset": "UTF-8"},
            "Body": {"Text": {"Data": body, "Charset": "UTF-8"}},
        },
    )
    return {"ses_message_id": response["MessageId"]}


def send_remediation_report(client, result, topic_arn=None, *, request_id=None, report_info=""):
    title = f"AWS CIS {result['control_id']} remediation - {result['status']}"
    body = json.dumps(result, default=str, ensure_ascii=False, indent=2)
    if len(body.encode("utf-8")) > 120_000:
        summary = {key: result[key] for key in ("control_id", "resource_arn", "status",
                                                "mode", "safety_gate", "reaudit", "error")}
        body = json.dumps(summary, ensure_ascii=False, indent=2)
        body += f"\nFull before/after evidence in CloudWatch Logs, request {request_id}."
    return send_message(client, title, body + report_info, topic_arn)
