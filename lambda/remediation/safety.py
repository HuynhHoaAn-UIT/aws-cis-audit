"""Scope, bounded AWS calls and result handling for explicit CIS remediation."""
from dataclasses import dataclass
import re

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from audit_inventory import REGION, account_arn
from security_group_inventory import ec2_id


MODES = {"audit-only", "dry-run", "remediate"}
# Keep writer retries independent of the scheduled audit client settings.
REQUEST_CONFIG = Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 1})
ALLOWLIST_ENV = {
    "4.2": "REMEDIATION_42_TRAIL_ARNS",
    "6.4": "REMEDIATION_64_SECURITY_GROUP_ARNS",
    "6.5": "REMEDIATION_65_SECURITY_GROUP_ARNS",
}


class UnsafeState(Exception):
    """A gate or AWS read could not be verified."""


@dataclass(frozen=True)
class Target:
    arn: str
    partition: str
    account: str
    region: str
    resource_id: str


def target_from_arn(control, arn):
    if not isinstance(arn, str):
        raise UnsafeState("resource_arn must be an exact ARN")
    match = re.fullmatch(r"arn:(aws(?:-[a-z0-9-]+)?):([a-z0-9]+):([a-z0-9-]+):([0-9]{12}):([^/]+)/([^/]+)", arn)
    if match is None:
        raise UnsafeState("resource_arn must be an exact ARN")
    partition, service, region, account, kind, name = match.groups()
    if control == "4.2":
        valid = (service, kind) == ("cloudtrail", "trail") and re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]{1,126}[A-Za-z0-9]", name)
    else:
        valid = (service, kind) == ("ec2", "security-group") and ec2_id(name, "sg")
    if not valid or not REGION.fullmatch(region):
        raise UnsafeState("resource ARN type or identifier does not match the control")
    return Target(arn, partition, account, region, name)


class Calls:
    def __init__(self, context, requests):
        self.requests = requests
        self.remaining_ms = getattr(context, "get_remaining_time_in_millis", None)
        self.clients = {}

    def client(self, service, region):
        key = service, region
        if key not in self.clients:
            self.clients[key] = boto3.client(service, region_name=region, config=REQUEST_CONFIG)
        return self.clients[key]

    def write_budget(self):
        if self.remaining_ms and self.remaining_ms() < 30_000:
            raise UnsafeState("insufficient Lambda time for a write and re-audit")

    def call(self, service, operation, region, **params):
        if self.remaining_ms and self.remaining_ms() < 7_000:
            raise UnsafeState(f"{operation}: Lambda time budget exhausted")
        trace = {"service": service, "operation": operation, "region": region, "request_id": None}
        try:
            response = getattr(self.client(service, region), operation)(**params)
        except ClientError as exc:
            metadata = exc.response.get("ResponseMetadata")
            if isinstance(metadata, dict):
                trace["request_id"] = metadata.get("RequestId")
            trace["error"] = exc.response.get("Error", {}).get("Code", "ClientError")
            self.requests.append(trace)
            raise UnsafeState(trace["error"]) from exc
        except BotoCoreError as exc:
            trace["error"] = type(exc).__name__
            self.requests.append(trace)
            raise UnsafeState(trace["error"]) from exc
        except AttributeError as exc:
            trace["error"] = "OperationUnavailable"
            self.requests.append(trace)
            raise UnsafeState(trace["error"]) from exc
        if not isinstance(response, dict):
            trace["error"] = "MalformedResponse"
            self.requests.append(trace)
            raise UnsafeState(trace["error"])
        metadata = response.get("ResponseMetadata")
        if isinstance(metadata, dict):
            trace["request_id"] = metadata.get("RequestId")
        self.requests.append(trace)
        return response

    def ec2_pages(self, operation, key, region, **params):
        items, seen = [], set()
        for _ in range(100):
            response = self.call("ec2", operation, region, MaxResults=100, **params)
            rows = response.get(key)
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                raise UnsafeState(f"{operation}: missing or invalid {key}")
            items.extend(rows)
            token = response.get("NextToken")
            if token is None:
                return items
            if not isinstance(token, str) or not token or token in seen:
                raise UnsafeState(f"{operation}: invalid or repeated pagination token")
            seen.add(token)
            params["NextToken"] = token
        raise UnsafeState(f"{operation}: exceeded 100 pages")


def allowed_resources(control, name, options, target):
    raw = options.get(name, "")
    if not raw:
        raise UnsafeState(f"missing {name}")
    allowed = [target_from_arn(control, arn.strip()) for arn in raw.split(",")]
    if any((item.account, item.partition) != (target.account, target.partition) for item in allowed):
        raise UnsafeState(f"{name} contains an account or partition outside the approved scope")
    return allowed


def authorize(control, arn, options, calls, result):
    target = target_from_arn(control, arn)
    result.update(resource_arn=target.arn, resource_id=target.resource_id, account=target.account,
                  partition=target.partition, region=target.region)
    if (target.account, target.partition) != (options.get("REMEDIATION_ACCOUNT"), options.get("REMEDIATION_PARTITION")):
        raise UnsafeState("target account or partition differs from configured scope")
    regions = {region.strip() for region in options.get("REMEDIATION_REGIONS", "").split(",")}
    if any(not REGION.fullmatch(region) for region in regions) or target.region not in regions:
        raise UnsafeState("target Region is outside the configured Region scope")
    allowed = allowed_resources(control, ALLOWLIST_ENV[control], options, target)
    if target not in allowed or any(item.region not in regions for item in allowed):
        raise UnsafeState("resource is outside the control-specific allowlist or Region scope")
    runtime_region = options.get("AWS_REGION", "")
    if not REGION.fullmatch(runtime_region):
        raise UnsafeState("AWS_REGION is missing or invalid")
    identity = calls.call("sts", "get_caller_identity", runtime_region)
    parts = account_arn(identity.get("Arn"))
    if not parts or (parts[1], parts[2], identity.get("Account")) != (target.partition, target.account, target.account):
        raise UnsafeState("STS caller account or partition could not be verified")
    return target


def blocked(result, reason):
    result.update(status="BLOCKED", safety_gate={"status": "BLOCKED", "reason": reason}, error=reason)


def prepare(result, before, expected, finding, planned):
    result.update(before=before, expected=expected, finding=finding, planned_actions=planned,
                  safety_gate={"status": "PASSED", "reason": None})
    if not planned:
        result.update(status="NOOP", reason="Already compliant")
        return False
    if result["mode"] == "audit-only":
        result.update(status="NOOP", reason="Audit-only mode")
        return False
    if result["mode"] == "dry-run":
        result.update(status="PLANNED", reason="Dry-run mode")
        return False
    return True


def attempt(calls, result, service, operation, region, details, **params):
    """Record an attempted write so callers can always separate it from verification."""
    action = {**details, "outcome": "REQUESTED", "request_id": None, "error": None}
    result["executed_actions"].append(action)
    first = len(calls.requests)
    try:
        reply = calls.call(service, operation, region, **params)
        action["outcome"] = "API_ACCEPTED"
        return reply
    except UnsafeState as exc:
        action.update(outcome="UNCONFIRMED", error=str(exc))
        return None
    finally:
        if len(calls.requests) > first:
            action["request_id"] = calls.requests[-1]["request_id"]
