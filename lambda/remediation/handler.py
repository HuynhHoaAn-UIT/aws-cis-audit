"""Single-trail, opt-in CIS 4.5 remediation invoked only by a matched EventBridge finding."""
import json
import os

import boto3
from fixes.cis_4_5_cloudtrail_kms import apply


def handler(event, context):
    if os.environ.get("AUTO_REMEDIATE_CIS_4_5") != "true":
        return {"status": "skipped", "reason": "feature disabled"}
    target = os.environ["TRAIL_ARN"]
    detail = event.get("detail", {}) if isinstance(event, dict) else {}
    if (event.get("source") != "custom.cis.audit"
            or event.get("detail-type") != "CIS Control Failed"
            or detail.get("control_id") != "4.5"
            or detail.get("finding") != "KmsKeyId is empty"
            or detail.get("resource_arn") != target):
        return {"status": "rejected", "reason": "unapproved finding or target"}

    verified_key = apply(target, os.environ["KEY_ARN"])
    if verified_key is None:
        return {"status": "skipped", "reason": "trail already encrypted"}

    result = {"status": "fixed", "control_id": "4.5", "trail": target,
              "before": "none", "after": verified_key}
    print(json.dumps({"action": "remediation_result", **result}))
    topic = os.environ["REMEDIATION_TOPIC_ARN"]
    message = ("CIS 4.5 CloudTrail KMS remediation succeeded\n"
               f"Trail: {target}\nKMS key: {verified_key}\n")
    try:
        sent = boto3.client("sns").publish(TopicArn=topic,
                                            Subject="AWS CIS 4.5 Remediation",
                                            Message=message)
        result["sns_message_id"] = sent["MessageId"]
    except Exception as exc:
        print(json.dumps({"action": "remediation_notification_failed",
                          "error": type(exc).__name__}))
        result["notification"] = "failed"
    return result
