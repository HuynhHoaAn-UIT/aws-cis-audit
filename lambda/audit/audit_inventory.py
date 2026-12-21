"""Read-only AWS scope and API helpers for the assigned scheduled controls."""
import json
import re

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError


REGION = re.compile(r"[a-z]{2}(?:-[a-z0-9]+)+-\d+")
READ_CONFIG = Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 1})


def account_arn(value):
    if isinstance(value, str):
        return re.fullmatch(r"arn:([a-z0-9-]+):(?:iam|sts)::(\d{12}):.+", value)
    return None


class AuditInventory:
    def __init__(self, region, requested_regions="", expected_account="", remaining_ms=None):
        self.region = region
        self.remaining_ms = remaining_ms
        self.clients = {}
        self.gaps = []
        self.scope = {"account": None, "partition": None, "regions": [], "excluded_enabled_regions": []}
        self.discover(requested_regions, expected_account)

    def read(self, gaps, service, operation, region, **params):
        label = f"{region} {service}.{operation}"
        if self.remaining_ms and self.remaining_ms() < 9000:
            gaps.append(f"{label}: audit time budget exhausted")
            return None
        key = service, region
        try:
            if key not in self.clients:
                self.clients[key] = boto3.client(service, region_name=region, config=READ_CONFIG)
            method = getattr(self.clients[key], operation, None)
            if method is None:
                gaps.append(f"{label}: operation unavailable in runtime SDK")
                return None
            response = method(**params)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "ClientError")
            gaps.append(f"{label}: {code}")
            return None
        except BotoCoreError as exc:
            gaps.append(f"{label}: {type(exc).__name__}")
            return None
        if not isinstance(response, dict):
            gaps.append(f"{label}: malformed response")
            return None
        return response

    def pages(self, gaps, service, operation, region, items_key, *,
              token_out="NextToken", token_in=None, container=None, truncated=None, **params):
        """Keep items from completed pages even when a later page fails."""
        seen = set()
        while True:
            response = self.read(gaps, service, operation, region, **params)
            if response is None:
                return
            if container:
                response = response.get(container)
            label = f"{region} {service}.{operation}"
            if not isinstance(response, dict):
                gaps.append(f"{label}: malformed collection")
                return
            items = response.get(items_key)
            if items is None and truncated and response.get(truncated) is False and response.get("Quantity") == 0:
                items = []
            if not isinstance(items, list):
                gaps.append(f"{label}: missing or invalid {items_key}")
                return
            for item in items:
                if isinstance(item, dict):
                    yield item
                else:
                    gaps.append(f"{label}: invalid collection item")
            token = response.get(token_out)
            if token is None and (not truncated or response.get(truncated) is False):
                return
            if not isinstance(token, str) or not token or token in seen:
                gaps.append(f"{label}: missing, invalid or repeated pagination token")
                return
            seen.add(token)
            params[token_in or token_out] = token

    def discover(self, requested_regions, expected_account):
        identity = self.read(self.gaps, "sts", "get_caller_identity", self.region)
        if identity is None:
            return
        parts = account_arn(identity.get("Arn"))
        if not parts or parts[2] != identity.get("Account"):
            self.gaps.append("STS caller account or partition could not be verified")
            return
        self.scope.update(partition=parts[1], account=parts[2])
        if expected_account and expected_account != parts[2]:
            self.gaps.append("STS caller differs from AUDIT_EXPECTED_ACCOUNT")
            return
        configured = {region.strip() for region in requested_regions.split(",") if region.strip()}
        if requested_regions and (not configured or any(not REGION.fullmatch(r) for r in configured)):
            self.gaps.append("AUDIT_REGIONS must contain valid AWS Region names")
            return
        response = self.read(self.gaps, "ec2", "describe_regions", self.region, AllRegions=True)
        if response is None:
            return
        rows = response.get("Regions")
        if not isinstance(rows, list) or not rows:
            self.gaps.append("Enabled Region inventory missing or empty")
            return
        seen, enabled = set(), set()
        for row in rows:
            name = row.get("RegionName") if isinstance(row, dict) else None
            status = row.get("OptInStatus") if isinstance(row, dict) else None
            if (not isinstance(name, str) or not REGION.fullmatch(name) or name in seen
                    or status not in ("opt-in-not-required", "opted-in", "not-opted-in")):
                self.gaps.append("Malformed or duplicate Region entry")
                continue
            seen.add(name)
            if status != "not-opted-in":
                enabled.add(name)
        if self.region not in enabled:
            self.gaps.append("Lambda Region missing from enabled Region inventory")
        self.gaps.extend(f"{region}: configured Region is not enabled" for region in sorted(configured - enabled))
        self.scope["regions"] = sorted(enabled & configured if configured else enabled)
        self.scope["excluded_enabled_regions"] = sorted(enabled - configured) if configured else []
        if not self.scope["regions"]:
            self.gaps.append("No enabled Regions in audit scope")


def audit_result(control, resource, expected, recommendation, observations, findings, gaps, *,
                 manual=False, not_applicable=False):
    scope = resource["scope"]
    status = "FAIL" if findings else "ERROR" if gaps else "MANUAL" if manual else "PASS"
    if not_applicable and status == "PASS":
        status = "NOT_VERIFIED"
    identifier = f"account/{scope.get('account') or 'unknown'}"
    evidence = {
        "scope": scope, "expected": expected, "actual": observations,
        "findings": findings, "coverage_gaps": sorted(set(gaps)), "remediation": recommendation,
    }
    return control, status, identifier, json.dumps(evidence, ensure_ascii=False, sort_keys=True)
