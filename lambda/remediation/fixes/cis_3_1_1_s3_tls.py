"""CIS 3.1.1 — Gộp policy từ chối Non-TLS cho S3 bucket."""
import json
import time
import boto3
from botocore.exceptions import ClientError

SID = "DenyNonTLSRequests"


def apply(bucket_name):
    s3 = boto3.client("s3")
    existing_policy = None
    try:
        existing_policy = json.loads(s3.get_bucket_policy(Bucket=bucket_name)["Policy"])
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchBucketPolicy":
            raise

    deny_stmt = {
        "Sid": SID,
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }

    if existing_policy:
        stmts = existing_policy.get("Statement", [])
        if not isinstance(stmts, list):
            stmts = [stmts]
        stmts = [s for s in stmts if s.get("Sid") != SID]
        stmts.append(deny_stmt)
        existing_policy["Statement"] = stmts
        new_policy = existing_policy
    else:
        new_policy = {"Version": "2012-10-17", "Statement": [deny_stmt]}

    s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(new_policy))
    time.sleep(3)
    verified = json.loads(s3.get_bucket_policy(Bucket=bucket_name)["Policy"])
    return any(
        s.get("Effect") == "Deny"
        and str(s.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport", "")).lower() == "false"
        for s in verified.get("Statement", [])
    )