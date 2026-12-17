"""Explicit entry point for three opt-in, single-resource remediation controls."""
import json
import os
import re
from threading import Lock

import boto3

from event_adapter import adapt, reject_duplicate, remember
from fixes import cis_4_2_cloudtrail_validation, cis_6_4_ipv6_management_ports, cis_6_5_default_security_groups
from report import send_remediation_report
from reporting.runtime import notification_text, publish_live, remediation_document, save_notification
from safety import ALLOWLIST_ENV, Calls, MODES, UnsafeState, authorize, blocked


FIXES = {
    "4.2": cis_4_2_cloudtrail_validation,
    "6.4": cis_6_4_ipv6_management_ports,
    "6.5": cis_6_5_default_security_groups,
}
REQUEST_KEYS = {"operation", "control_id", "resource_arn"}
WRITER_LOCK = Lock()


def notify(calls, result, options, request_id, report_info=""):
    topic = options.get("REMEDIATION_TOPIC_ARN")
    if not topic and not (options.get("SENDER") and options.get("RECIPIENT")):
        return {"status": "NOT_CONFIGURED"}
    try:
        if topic:
            arn = re.fullmatch(r"arn:([a-z0-9-]+):sns:([a-z0-9-]+):([0-9]{12}):[A-Za-z0-9_-]+", topic)
            if not arn or (arn[1], arn[3]) != (result["partition"], result["account"]):
                raise UnsafeState("SNS topic is outside the invocation account or partition")
            service, region = "sns", arn[2]
        else:
            service, region = "ses", options["AWS_REGION"]
        if calls.remaining_ms and calls.remaining_ms() < 7_000:
            raise UnsafeState("insufficient Lambda time for notification")
        client = calls.client(service, region)
        return {"status": "ACCEPTED", **send_remediation_report(
            client, result, topic, request_id=request_id, report_info=report_info)}
    except UnsafeState as exc:
        return {"status": "FAILED", "error": str(exc)}
    except Exception as exc:
        # A notification error must never fail the Lambda after a config write.
        return {"status": "FAILED", "error": type(exc).__name__}


def log_result(result, request_id):
    evidence = json.dumps(result, ensure_ascii=True, default=str, sort_keys=True)
    if len(evidence) <= 32_000:
        print(json.dumps({"action": "remediation_result", "request_id": request_id, "result": result}, default=str))
        return
    parts = range(0, len(evidence), 32_000)
    print(json.dumps({"action": "remediation_result", "request_id": request_id, "status": result["status"],
                      "control_id": result["control_id"], "evidence_chunks": len(parts)}))
    for part, start in enumerate(parts, 1):
        print(json.dumps({"action": "remediation_evidence_chunk", "request_id": request_id, "part": part,
                          "evidence": evidence[start:start + 32_000]}))


def handler(event, context):
    mode = os.environ.get("REMEDIATION_MODE", "audit-only")
    request_id = getattr(context, "aws_request_id", None)
    result = {
        "mode": mode, "status": "BLOCKED", "control_id": None, "resource_id": None, "resource_arn": None,
        "account": None, "region": None, "partition": None, "finding": None, "before": None, "expected": None,
        "planned_actions": [], "executed_actions": [], "safety_gate": {"status": "NOT_CHECKED", "reason": None},
        "after": None, "reaudit": {"status": "NOT_RUN", "reason": None}, "aws_requests": [],
        "error": None, "reason": None, "limitations": [], "request_id": request_id,
    }
    calls = Calls(context, result["aws_requests"])
    target = None
    route = None
    writer_acquired = False
    routed = isinstance(event, dict) and any(key in event for key in ("source", "detail-type", "detail"))
    try:
        if mode not in MODES:
            raise UnsafeState("REMEDIATION_MODE is invalid")
        if routed:
            observation_enabled = os.environ.get("REMEDIATION_EVENTS_ENABLED") == "true"
            if mode == "remediate":
                if observation_enabled or os.environ.get("REMEDIATION_EVENT_WRITES_ENABLED") != "true":
                    raise UnsafeState("EventBridge config-write requires explicit writer opt-in")
            elif not observation_enabled:
                raise UnsafeState("EventBridge is disabled for this remediation mode")
            route = adapt(event, os.environ)
            result["routed_event"] = route.metadata
            event = route.request
        if not isinstance(event, dict) or set(event) != REQUEST_KEYS or event["operation"] != "cis-remediation":
            raise UnsafeState("explicit single-resource remediation invocation required")
        control = event["control_id"]
        if not isinstance(control, str) or control not in FIXES:
            raise UnsafeState("control is outside the scoped remediation registry")
        configured = os.environ.get("REMEDIATION_CONTROL_ID")
        if configured is not None and control != configured:
            raise UnsafeState("request does not match the deployment's configured control")
        result["control_id"] = control
        if mode == "remediate":
            if routed:
                resources = os.environ.get(ALLOWLIST_ENV[control], "")
                if not resources.strip() or "," in resources:
                    raise UnsafeState("EventBridge writer requires exactly one allowlisted resource ARN")
            writer_acquired = WRITER_LOCK.acquire(blocking=False)
            if not writer_acquired:
                raise UnsafeState("Scoped writer invocation already in progress")
        if route:
            reject_duplicate(route)
        target = authorize(control, event["resource_arn"], os.environ, calls, result)
        FIXES[control].apply(calls, target, os.environ, result)
        if route and result["status"] != "BLOCKED":
            remember(route)
    except UnsafeState as exc:
        blocked(result, str(exc))
    finally:
        if writer_acquired:
            WRITER_LOCK.release()
    log_result(result, request_id)
    publication = publish_live("remediation", os.environ, context, boto3.client,
                               lambda *identity: remediation_document(result, *identity))
    notify_result = target and (not routed or bool(result["executed_actions"]))
    result["notification"] = (notify(calls, result, os.environ, request_id, notification_text(publication))
                              if notify_result else {"status": "NOT_ATTEMPTED"})
    print(json.dumps({"action": "remediation_notification", "request_id": request_id, **result["notification"]}))
    save_notification(publication, result["notification"])
    return result
