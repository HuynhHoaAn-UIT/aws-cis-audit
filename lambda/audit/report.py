"""Gửi một báo cáo tổng hợp sau khi handler đã chạy xong các control."""
import json
import os


def send_report(ses, mode, run_time, counts, details):
    """Giữ giao diện của handler hiện tại. details gồm các dòng [STATUS] ID | resource | evidence."""
    issues = [line for line in details.splitlines()
              if line.startswith(("[FAIL]", "[ERROR]", "[MANUAL]"))]
    data = {
        "result": "Cảnh báo" if counts.get("FAIL") or counts.get("ERROR") else
                  ("Cần rà soát" if counts.get("MANUAL") else "Kết quả"),
        "mode": mode,
        "when": run_time,
        "total": sum(counts.values()),
        "passed": counts.get("PASS", 0),
        "failed": counts.get("FAIL", 0),
        "errors": counts.get("ERROR", 0),
        "manual": counts.get("MANUAL", 0),
        "issues": "\n".join(issues) or "Không có mục cần kiểm tra.",
        "details": details,
    }
    response = ses.send_templated_email(
        Source=os.environ["SENDER"],
        Destination={"ToAddresses": [os.environ["RECIPIENT"]]},
        Template=os.environ["AUDIT_TEMPLATE"],
        TemplateData=json.dumps(data, ensure_ascii=False),
    )
    return {"ses_message_id": response["MessageId"], "total": data["total"]}
