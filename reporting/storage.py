"""Conditional, checksum-verified S3 publication for complete report bundles."""
from base64 import b64encode
from hashlib import sha256
from botocore.exceptions import BotoCoreError, ClientError, HTTPClientError

from .inputs import ARTIFACT_FILENAME, matches, timestamp
from .render import HTML, JSON, TITLES, json_bytes, redact


MANUAL_CONTROLS = ("4.1", "4.10", "5.5")
BUCKET = r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"
PREFIX = r"[a-z0-9][a-z0-9_-]{0,31}(?:/[a-z0-9][a-z0-9_-]{0,31}){0,3}"
RUN_ID = r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}"
ACCOUNT = r"[0-9]{12}"
OCTETS = "application/octet-stream"
MAX_BYTES = 32 * 1024 * 1024


class ReportBudgetExhausted(Exception):
    pass


def error_label(error):
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code")
        return {"PreconditionFailed": "COLLISION", "412": "COLLISION",
                "ConditionalRequestConflict": "CONFLICT", "409": "CONFLICT",
                "AccessDenied": "ACCESS_DENIED", "403": "ACCESS_DENIED",
                "RequestTimeout": "UNCONFIRMED", "RequestTimeoutException": "UNCONFIRMED"}.get(code, "S3_ERROR")
    if isinstance(error, HTTPClientError):
        return "UNCONFIRMED"
    if isinstance(error, ReportBudgetExhausted):
        return "TIME_BUDGET"
    return "SDK_ERROR"


class Storage:
    def __init__(self, client, bucket, prefix, account, before_put=None):
        if not matches(BUCKET, bucket) or not matches(PREFIX, prefix) or not matches(ACCOUNT, account):
            raise ValueError("Invalid report bucket, prefix or owning account")
        self.client, self.bucket, self.prefix, self.account = client, bucket, prefix, account
        self.before_put = before_put

    def directory(self, kind, run_id, observed_at, control):
        if not matches(RUN_ID, run_id):
            raise ValueError("Invalid run ID")
        day = timestamp(observed_at).date().isoformat()
        if kind in TITLES:
            return f"{self.prefix}/{kind}/{self.account}/{day}/{run_id}/"
        if kind not in ("manual-evidence", "manual-review") or control not in MANUAL_CONTROLS:
            raise ValueError("Invalid storage type or manual control")
        folder = "raw" if kind == "manual-evidence" else "decisions"
        return f"{self.prefix}/evidence/manual/{self.account}/{folder}/{control}/{day}/{run_id}/"

    def put(self, key, body, mime, run_id, kind):
        if self.before_put:
            self.before_put()
        self.client.put_object(Bucket=self.bucket, Key=key, Body=body, ContentType=mime,
                               ExpectedBucketOwner=self.account, IfNoneMatch="*", ServerSideEncryption="AES256",
                               ChecksumSHA256=b64encode(sha256(body).digest()).decode("ascii"),
                               Metadata={"run-id": run_id, "report-type": kind, "sha256": sha256(body).hexdigest()})

    def publish(self, kind, run_id, observed_at, artifacts, *, control=None):
        directory = self.directory(kind, run_id, observed_at, control)
        if kind in TITLES:
            names = {f"{kind}-report.{ext}" for ext in ("html", "json")}
            if artifacts.keys() != names:
                raise ValueError("HTML and JSON report artifacts required")
        if (not artifacts or {"manifest.json", "notification.json"} & artifacts.keys()
                or any(not matches(ARTIFACT_FILENAME, name) or ".." in name or not isinstance(body, bytes)
                       or mime not in (HTML, JSON, OCTETS) for name, (body, mime) in artifacts.items())
                or sum(len(body) for body, _ in artifacts.values()) > MAX_BYTES):
            raise ValueError("Invalid or oversized report artifacts")
        receipt = {"run_id": run_id, "report_type": kind, "account": self.account,
                   "generation_status": "GENERATED", "bucket": self.bucket}
        manifest = {"schema_version": 1, "run_id": run_id, "type": kind, "account": self.account,
                    "observed_at": timestamp(observed_at).isoformat(), "artifacts": []}
        if control:
            manifest["control_id"] = control
        try:
            for name, (body, mime) in artifacts.items():
                self.put(directory + name, body, mime, run_id, kind)
                manifest["artifacts"].append({"name": name, "content_type": mime,
                                              "size": len(body), "sha256": sha256(body).hexdigest()})
            self.put(directory + "manifest.json", json_bytes(manifest), JSON, run_id, kind)
        except (ClientError, BotoCoreError, ReportBudgetExhausted) as error:
            return {**receipt, "upload_status": "PARTIAL" if manifest["artifacts"] else "FAILED",
                    "error": error_label(error), "confirmed_objects": len(manifest["artifacts"])}
        return {**receipt, "upload_status": "UPLOADED", "manifest_key": directory + "manifest.json",
                "object_keys": [directory + artifact["name"] for artifact in manifest["artifacts"]]}

    def notification_receipt(self, report, notification):
        key = report["manifest_key"].removesuffix("manifest.json") + "notification.json"
        body = json_bytes(redact({"schema_version": 1, "run_id": report["run_id"],
                                  "manifest_key": report["manifest_key"], "notification": notification}))
        try:
            self.put(key, body, JSON, report["run_id"], report["report_type"])
        except (ClientError, BotoCoreError, ReportBudgetExhausted) as error:
            return {"status": "FAILED", "error": error_label(error)}
        return {"status": "UPLOADED", "object_key": key}
