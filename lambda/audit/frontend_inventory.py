"""Read frontend inventory and access log configuration without reading log payloads."""
import re
from collections import defaultdict

from cloudtrail_monitoring import log_group_arn


CF_FIELDS = ({"c-ip"}, {"timestamp", "date"}, {"cs-method"}, {"cs-uri-stem"},
             {"sc-status"}, {"sc-bytes"}, {"cs-user-agent", "cs(user-agent)"})
API_FIELDS = (r"(?:identity\.sourceIp|http\.sourceIp)", r"requestTime(?:Epoch)?",
              r"(?:httpMethod|http\.method)", r"(?:path|http\.path)", r"status", r"responseLength",
              r"(?:identity\.userAgent|http\.userAgent)")


def arn_in_scope(value, service, region, scope):
    if not isinstance(value, str):
        return False
    parts = value.split(":", 5)
    return len(parts) == 6 and parts[:5] == ["arn", scope["partition"], service, region, scope["account"]] and bool(parts[5])


def api_fields(value):
    return isinstance(value, str) and all(re.search(r"\$context\." + field + r"(?![\w.])", value) for field in API_FIELDS)


def bucket_arn(partition, name):
    if isinstance(name, str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", name):
        return f"arn:{partition}:s3:::{name}"
    return None


def frontend(identifier, service, region, flag, destination=None, **configuration):
    return {"resource": identifier, "service": service, "region": region, "logging": flag,
            "destination": destination, **configuration}


def delivery_paths(inventory, region, gaps):
    """Index Logs v2 deliveries by the source resource ARN."""
    sources = {}
    by_arn = defaultdict(list)
    before = len(gaps)
    for source in inventory.pages(gaps, "logs", "describe_delivery_sources", region, "deliverySources",
                                  token_out="nextToken"):
        name, resources, kind = source.get("name"), source.get("resourceArns"), source.get("logType")
        if (not isinstance(name, str) or name in sources or not isinstance(kind, str)
                or not isinstance(resources, list) or any(not isinstance(arn, str) for arn in resources)):
            gaps.append(f"{region}: malformed Logs delivery source")
            continue
        sources[name] = resources if kind == "ACCESS_LOGS" else []
    destinations = {}
    for row in inventory.pages(gaps, "logs", "describe_delivery_destinations", region, "deliveryDestinations",
                               token_out="nextToken"):
        arn, config = row.get("arn"), row.get("deliveryDestinationConfiguration")
        if not isinstance(arn, str) or arn in destinations or not isinstance(config, dict):
            gaps.append(f"{region}: malformed Logs delivery destination")
            continue
        destinations[arn] = config.get("destinationResourceArn")
    for link in inventory.pages(gaps, "logs", "describe_deliveries", region, "deliveries", token_out="nextToken"):
        source, destination = link.get("deliverySourceName"), link.get("deliveryDestinationArn")
        if not isinstance(source, str) or not isinstance(destination, str) or source not in sources:
            gaps.append(f"{region}: Logs delivery with unresolved source or destination identifier")
            continue
        for arn in sources[source]:
            fields = link.get("recordFields")
            by_arn[arn].append({"delivery": "v2", "delivery_region": region, "delivery_id": link.get("id"),
                                "destination": destinations.get(destination),
                                "record_fields": fields if isinstance(fields, list)
                                and all(isinstance(field, str) for field in fields) else None})
    return by_arn, len(gaps) == before


def cloudfront_rows(inventory, region, deliveries, gaps):
    rows = []
    for summary in inventory.pages(gaps, "cloudfront", "list_distributions", region, "Items",
                                   container="DistributionList", token_out="NextMarker",
                                   token_in="Marker", truncated="IsTruncated"):
        arn, identifier = summary.get("ARN"), summary.get("Id")
        if (not arn_in_scope(arn, "cloudfront", "", inventory.scope) or not isinstance(identifier, str)
                or arn.split(":", 5)[5] != f"distribution/{identifier}"):
            gaps.append("CloudFront distribution identity outside audit scope or incomplete")
            continue
        if summary.get("Enabled") is False:
            continue
        response = inventory.read(gaps, "cloudfront", "get_distribution_config", region, Id=identifier)
        config = response.get("DistributionConfig") if response else None
        if isinstance(config, dict) and config.get("Enabled") is False:
            continue
        legacy = config.get("Logging") if isinstance(config, dict) else None
        links, complete = deliveries(region)
        for link in links[arn]:
            fields = {field.lower() for field in link["record_fields"] or []}
            fields_ok = all(group & fields for group in CF_FIELDS) and (
                "timestamp" in fields or {"date", "time"} <= fields) if link["record_fields"] is not None else None
            options = {**link, "required_fields_present": fields_ok}
            rows.append(frontend(arn, "cloudfront", "global", True, **options))
        flag = legacy.get("Enabled") if isinstance(legacy, dict) else None
        if flag is True:
            host = legacy.get("Bucket")
            match = re.fullmatch(r"(.+)\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com(?:\.cn)?", host) if isinstance(host, str) else None
            rows.append(frontend(arn, "cloudfront", "global", True,
                                 bucket_arn(inventory.scope["partition"], match[1]) if match else None,
                                 delivery="legacy", prefix=legacy.get("Prefix")))
        elif not links[arn]:
            if type(flag) is not bool:
                gaps.append(f"{arn}: CloudFront legacy logging configuration missing or malformed")
            rows.append(frontend(arn, "cloudfront", "global", False if flag is False and complete else None,
                                 reason="Legacy and v2 configuration checked" if complete else "v2 inventory incomplete"))
    return rows


def load_balancer_rows(inventory, region, deliveries, gaps, include_classic):
    rows = []
    partition = inventory.scope["partition"]
    for lb in inventory.pages(gaps, "elbv2", "describe_load_balancers", region, "LoadBalancers",
                              token_out="NextMarker", token_in="Marker"):
        arn, kind = lb.get("LoadBalancerArn"), lb.get("Type")
        if not arn_in_scope(arn, "elasticloadbalancing", region, inventory.scope):
            gaps.append(f"{region}: load balancer ARN outside audit scope or missing")
            continue
        if kind == "gateway":
            continue
        if kind not in ("application", "network"):
            rows.append(frontend(arn, "elb", region, None, reason="Unsupported load balancer type"))
            continue
        service = "alb" if kind == "application" else "nlb"
        if kind == "network":
            before = len(gaps)
            listeners = list(inventory.pages(gaps, "elbv2", "describe_listeners", region, "Listeners",
                                              token_out="NextMarker", token_in="Marker", LoadBalancerArn=arn))
            protocols = {listener.get("Protocol") for listener in listeners}
            if protocols == {"UDP"} and len(gaps) == before:
                continue
        attributes = inventory.read(gaps, "elbv2", "describe_load_balancer_attributes", region, LoadBalancerArn=arn)
        properties = attributes.get("Attributes") if attributes else None
        values = {entry["Key"]: entry.get("Value") for entry in properties
                  if isinstance(entry, dict) and isinstance(entry.get("Key"), str)} if isinstance(properties, list) else {}
        flag = values.get("access_logs.s3.enabled")
        links, complete = deliveries(region)
        manual = "Verify NLB HTTP(S) applicability and request-level fields; native NLB log records cover TLS." if kind == "network" else None
        applicable = "review" if manual else "applicable"
        for link in links[arn]:
            rows.append(frontend(arn, service, region, True, **link, reason=manual, applicability=applicable))
        if flag == "true":
            rows.append(frontend(arn, service, region, True, bucket_arn(partition, values.get("access_logs.s3.bucket")),
                                 delivery="legacy", prefix=values.get("access_logs.s3.prefix"), reason=manual,
                                 applicability=applicable))
        elif not links[arn]:
            if not manual and flag not in ("true", "false"):
                gaps.append(f"{arn}: ALB legacy access log flag missing or malformed")
            rows.append(frontend(arn, service, region, False if flag == "false" and complete and not manual else None,
                                 reason=manual or "Checked legacy and v2 access logging", applicability=applicable))
    if include_classic:
        for lb in inventory.pages(gaps, "elb", "describe_load_balancers", region, "LoadBalancerDescriptions",
                                  token_out="NextMarker", token_in="Marker"):
            name, descriptions = lb.get("LoadBalancerName"), lb.get("ListenerDescriptions")
            if not isinstance(name, str) or not isinstance(descriptions, list) or any(
                    not isinstance(row.get("Listener"), dict) or not isinstance(row["Listener"].get("Protocol"), str)
                    for row in descriptions if isinstance(row, dict)) or any(not isinstance(row, dict) for row in descriptions):
                gaps.append(f"{region}: Classic ELB name or listener inventory invalid")
                continue
            if not any(row["Listener"]["Protocol"].upper() in ("HTTP", "HTTPS") for row in descriptions):
                continue
            response = inventory.read(gaps, "elb", "describe_load_balancer_attributes", region, LoadBalancerName=name)
            attributes = response.get("LoadBalancerAttributes", {}).get("AccessLog", {}) if response else {}
            flag = attributes.get("Enabled")
            rows.append(frontend(name, "classic-elb", region, flag if type(flag) is bool else None,
                                 bucket_arn(partition, attributes.get("S3BucketName")),
                                 delivery="legacy", prefix=attributes.get("S3BucketPrefix")))
    return rows


def api_gateway_rows(inventory, region, gaps):
    rows = []
    rest = inventory.pages(gaps, "apigateway", "get_rest_apis", region, "items", token_out="position")
    http = inventory.pages(gaps, "apigatewayv2", "get_apis", region, "Items", token_out="NextToken")
    for apis, is_rest in ((rest, True), (http, False)):
        for api in apis:
            identifier = api.get("id" if is_rest else "ApiId")
            if not isinstance(identifier, str) or not identifier:
                gaps.append(f"{region}: API Gateway identifier missing")
                continue
            endpoint = api.get("endpointConfiguration")
            types = endpoint.get("types") if isinstance(endpoint, dict) and is_rest else None
            if is_rest and types == ["PRIVATE"]:
                continue
            protocol = api.get("ProtocolType")
            if not is_rest and protocol == "WEBSOCKET":
                continue
            if not is_rest and protocol != "HTTP":
                gaps.append(f"{region} {identifier}: unknown API Gateway protocol")
                continue
            public = (any(kind in ("EDGE", "REGIONAL") for kind in types) if isinstance(types, list) else not is_rest)
            public = public and api.get("disableExecuteApiEndpoint" if is_rest else "DisableExecuteApiEndpoint") is not True
            if is_rest:
                response = inventory.read(gaps, "apigateway", "get_stages", region, restApiId=identifier)
                stages = response.get("item") if response is not None else None
                if not isinstance(stages, list):
                    if response is not None:
                        gaps.append(f"{region} {identifier}: malformed REST API stage inventory")
                    continue
            else:
                stages = inventory.pages(gaps, "apigatewayv2", "get_stages", region, "Items", ApiId=identifier)
            for stage in stages:
                name = stage.get("stageName" if is_rest else "StageName") if isinstance(stage, dict) else None
                if not isinstance(name, str) or not name:
                    gaps.append(f"{region} {identifier}: invalid API stage name")
                    continue
                settings = stage.get("accessLogSettings" if is_rest else "AccessLogSettings", {})
                if not isinstance(settings, dict):
                    gaps.append(f"{region} {identifier}/{name}: malformed access log settings")
                    continue
                destination = settings.get("destinationArn" if is_rest else "DestinationArn")
                if destination is not None and not isinstance(destination, str):
                    gaps.append(f"{region} {identifier}/{name}: malformed destination ARN")
                    continue
                uri = f"{identifier}/{name}"
                service = "api-gateway-rest" if is_rest else "api-gateway-http"
                rows.append(frontend(uri, service, region, bool(destination) if public else None, destination,
                                     required_fields_present=api_fields(settings.get("format" if is_rest else "Format")),
                                     reason=None if public else "Review custom domains and public endpoint scope",
                                     applicability="applicable" if public else "review"))
    return rows


def destination_protection(inventory, arn, region, gaps):
    scope = inventory.scope
    partition, account = scope["partition"], scope["account"]
    if not isinstance(arn, str):
        gaps.append(f"{region}: enabled logging with missing destination")
        return "unknown"
    bucket = re.fullmatch(fr"arn:{re.escape(partition)}:s3:::([^/*]+)(?:/[^*]*)?", arn)
    if bucket and bucket_arn(partition, bucket[1]):
        params = {"Bucket": bucket[1], "ExpectedBucketOwner": account}
        location = inventory.read(gaps, "s3", "get_bucket_location", region, **params)
        if location is None:
            return "unknown"
        bucket_region = location.get("LocationConstraint") or "us-east-1"
        if bucket_region == "EU":
            bucket_region = "eu-west-1"
        access_gaps, policy_gaps = [], []
        access = inventory.read(access_gaps, "s3", "get_public_access_block", bucket_region, **params)
        policy = inventory.read(policy_gaps, "s3", "get_bucket_policy_status", bucket_region, **params)
        gaps.extend(gap for gap in access_gaps + policy_gaps if not gap.endswith(
            (": NoSuchPublicAccessBlockConfiguration", ": NoSuchBucketPolicy")))
        status = policy.get("PolicyStatus", {}).get("IsPublic") if policy else None
        flags = access.get("PublicAccessBlockConfiguration", {}) if access else {}
        if status is True:
            return "public"
        if status is False and all(flags.get(flag) is True for flag in
                                    ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")):
            return "protected"
        return "review effective bucket access"
    parts = log_group_arn(arn)
    if parts and (parts[1], parts[3]) == (partition, account):
        before = len(gaps)
        rows = inventory.pages(gaps, "logs", "describe_log_groups", parts[2], "logGroups",
                               token_out="nextToken", logGroupNamePrefix=parts[4])
        found = any(row.get("logGroupName") == parts[4] and
                    (row.get("logGroupArn") or row.get("arn") or "").removesuffix(":*") == arn.removesuffix(":*")
                    for row in rows)
        if found:
            return "review effective log group access"
        if len(gaps) == before:
            return "missing"
        return "unknown"
    return "review unsupported or cross-account destination"


def collect(inventory, include_classic=True):
    gaps, rows, delivery_cache = list(inventory.gaps), [], {}
    scope = inventory.scope

    def deliveries(region):
        if region not in delivery_cache:
            delivery_cache[region] = delivery_paths(inventory, region, gaps)
        return delivery_cache[region]

    if scope["regions"]:
        cf_region = {"aws": "us-east-1", "aws-cn": "cn-northwest-1"}.get(scope["partition"])
        if cf_region:
            rows.extend(cloudfront_rows(inventory, cf_region, deliveries, gaps))
        else:
            gaps.append("Global CloudFront inventory unsupported for the caller partition")
        for region in scope["regions"]:
            rows.extend(load_balancer_rows(inventory, region, deliveries, gaps, include_classic))
            rows.extend(api_gateway_rows(inventory, region, gaps))
    protection = {}
    for row in rows:
        arn = row.get("destination")
        if row.get("logging") is True or isinstance(arn, str) and arn:
            region = row.get("delivery_region") or (inventory.region if row["region"] == "global" else row["region"])
            key = arn if isinstance(arn, str) else None, region
            if key not in protection:
                protection[key] = destination_protection(inventory, key[0], region, gaps)
            row["destination_protection"] = protection[key]
    return {"scope": scope, "gaps": gaps, "frontends": rows, "classic_elb_in_scope": include_classic}
