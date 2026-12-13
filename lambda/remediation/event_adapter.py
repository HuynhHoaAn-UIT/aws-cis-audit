"""Normalize supported CloudTrail events into single-resource scoped requests."""
from dataclasses import dataclass
from datetime import datetime
import re
import time
from uuid import UUID

from safety import UnsafeState, target_from_arn
from security_group_inventory import ec2_id


EVENTS = {
    "4.2": ("cloudtrail", {"CreateTrail", "UpdateTrail"}),
    "6.4": ("ec2", {"AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"}),
    "6.5": ("ec2", {"AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "ModifySecurityGroupRules"}),
}
MAX_EVENT_AGE = 3600
MAX_CLOCK_SKEW = 120
MAX_SEEN = 1024
ROLE_ARN = re.compile(r"arn:(aws(?:-[a-z0-9-]+)?):iam::([0-9]{12}):role/([A-Za-z0-9_+=.@/-]+)")
ASSUMED_ROLE_ARN = re.compile(r"arn:(aws(?:-[a-z0-9-]+)?):sts::([0-9]{12}):assumed-role/([^/]+)/[^/]+")
_seen = {}


@dataclass(frozen=True)
class Route:
    request: dict
    metadata: dict
    expires_at: float

    @property
    def key(self):
        return self.request["control_id"], self.request["resource_arn"], self.metadata["cloudtrail_event_id"]


def canonical_id(value, label):
    if not isinstance(value, str):
        raise UnsafeState(f"Invalid {label}")
    try:
        canonical = str(UUID(value))
    except ValueError as exc:
        raise UnsafeState(f"Invalid {label}") from exc
    if canonical != value.lower():
        raise UnsafeState(f"Invalid {label}")
    return canonical


def expires_at(event_time):
    try:
        parsed = datetime.fromisoformat(event_time)
        if parsed.tzinfo is None:
            raise ValueError()
        recorded = parsed.timestamp()
    except (TypeError, ValueError, OverflowError, OSError) as exc:
        raise UnsafeState("Invalid CloudTrail eventTime") from exc
    now = time.time()
    if recorded < now - MAX_EVENT_AGE or recorded > now + MAX_CLOCK_SKEW:
        raise UnsafeState("CloudTrail event outside the accepted time window")
    return recorded + MAX_EVENT_AGE


def check_actor(identity, options, partition, account):
    raw = options.get("REMEDIATION_EVENT_IGNORED_ROLES", "")
    roles = [ROLE_ARN.fullmatch(role.strip()) for role in raw.split(",")]
    if any(not role or (role[1], role[2]) != (partition, account) for role in roles):
        raise UnsafeState("Scoped EventBridge suppression role list is missing or invalid")
    if not isinstance(identity, dict) or not isinstance(identity.get("type"), str) or not identity["type"]:
        raise UnsafeState("CloudTrail userIdentity is missing or malformed")
    arn = identity.get("arn")
    ignored = {role[0] for role in roles}
    if isinstance(arn, str) and arn in ignored:
        raise UnsafeState("CloudTrail event was produced by a scoped remediation role")
    session = identity.get("sessionContext", {})
    issuer = session.get("sessionIssuer", {}) if isinstance(session, dict) else None
    if not isinstance(issuer, dict):
        raise UnsafeState("CloudTrail session issuer is malformed")
    issuer_arn = issuer.get("arn")
    if isinstance(issuer_arn, str) and issuer_arn in ignored:
        raise UnsafeState("CloudTrail event was produced by a scoped remediation role")
    if identity["type"] == "AssumedRole":
        assumed = ASSUMED_ROLE_ARN.fullmatch(arn) if isinstance(arn, str) else None
        if assumed is None:
            raise UnsafeState("CloudTrail assumed-role ARN is missing or malformed")
        if issuer_arn is not None:
            role = ROLE_ARN.fullmatch(issuer_arn) if isinstance(issuer_arn, str) else None
            if not role or (role[1], role[2], role[3].rsplit("/", 1)[-1]) != assumed.groups():
                raise UnsafeState("CloudTrail role issuer disagrees with the assumed-role ARN")
        names = {(role[1], role[2], role[3].rsplit("/", 1)[-1]) for role in roles}
        if assumed.groups() in names:
            raise UnsafeState("CloudTrail event was produced by a scoped remediation role")


def resource_arn(control, parameters, response, partition, account, region):
    if control == "4.2":
        targets = set()
        for key in ("name", "trailName"):
            if key not in parameters:
                continue
            value = parameters[key]
            if not isinstance(value, str):
                raise UnsafeState("Invalid CloudTrail trail name")
            arn = value if value.startswith("arn:") else f"arn:{partition}:cloudtrail:{region}:{account}:trail/{value}"
            targets.add(arn)
        if len(targets) != 1:
            raise UnsafeState("CloudTrail request does not identify exactly one trail")
        arn = next(iter(targets))
        if any(key in response and response[key] != arn for key in ("trailARN", "trailArn")):
            raise UnsafeState("CloudTrail response target differs from request")
    else:
        group = parameters.get("groupId")
        if not ec2_id(group, "sg"):
            raise UnsafeState("EC2 request does not identify exactly one security group")
        if response.get("groupId", group) != group:
            raise UnsafeState("EC2 response target differs from request")
        arn = f"arn:{partition}:ec2:{region}:{account}:security-group/{group}"
    target = target_from_arn(control, arn)
    if (target.partition, target.account, target.region) != (partition, account, region):
        raise UnsafeState("Resource ARN differs from the AWS event scope")
    return arn


def adapt(event, options):
    """Translate identifiers only. The scoped handler still reads and verifies AWS state."""
    control = options.get("REMEDIATION_CONTROL_ID")
    if control not in EVENTS:
        raise UnsafeState("EventBridge requires one configured control")
    service, accepted = EVENTS[control]
    if event.get("source") != f"aws.{service}" or event.get("detail-type") != "AWS API Call via CloudTrail":
        raise UnsafeState("Unrecognized EventBridge source or detail type")
    detail = event.get("detail")
    if not isinstance(detail, dict) or detail.get("eventSource") != f"{service}.amazonaws.com":
        raise UnsafeState("Unrecognized CloudTrail event source")
    api = detail.get("eventName")
    if (not isinstance(api, str) or api not in accepted or "errorCode" in detail or "errorMessage" in detail
            or detail.get("readOnly", False) is not False):
        raise UnsafeState("CloudTrail API is failed or outside the control's routing rules")

    account, region = event.get("account"), event.get("region")
    partition = options.get("REMEDIATION_PARTITION", "")
    allowed_regions = {value.strip() for value in options.get("REMEDIATION_REGIONS", "").split(",")}
    if (not isinstance(account, str) or not re.fullmatch(r"[0-9]{12}", account)
            or account != options.get("REMEDIATION_ACCOUNT") or account != detail.get("recipientAccountId", account)
            or not isinstance(region, str) or region != options.get("AWS_REGION") or region not in allowed_regions
            or region != detail.get("awsRegion") or not partition):
        raise UnsafeState("EventBridge and CloudTrail account or Region differ from configured scope")

    expires = expires_at(detail.get("eventTime"))
    event_id = canonical_id(event.get("id"), "EventBridge id")
    cloudtrail_id = canonical_id(detail.get("eventID"), "CloudTrail eventID")
    check_actor(detail.get("userIdentity"), options, partition, account)
    parameters = detail.get("requestParameters")
    response = detail.get("responseElements")
    if response is None:
        response = {}
    if not isinstance(parameters, dict) or not isinstance(response, dict):
        raise UnsafeState("Malformed CloudTrail request or response metadata")
    arn = resource_arn(control, parameters, response, partition, account, region)
    return Route({"operation": "cis-remediation", "control_id": control, "resource_arn": arn},
                 {"eventbridge_id": event_id, "cloudtrail_event_id": cloudtrail_id, "api": api}, expires)


def reject_duplicate(route):
    if _seen.get(route.key, 0) >= time.time():
        raise UnsafeState("Duplicate CloudTrail event")
    _seen.pop(route.key, None)


def remember(route):
    _seen[route.key] = route.expires_at
    if len(_seen) > MAX_SEEN:
        del _seen[next(iter(_seen))]
