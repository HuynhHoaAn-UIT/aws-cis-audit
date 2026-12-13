"""CIS 3.1.4 — Bật đầy đủ 4 cờ Block Public Access cho S3 bucket."""
import time
import boto3

KEYS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def apply(bucket_name):
    s3 = boto3.client("s3")
    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    time.sleep(3)
    cfg = s3.get_public_access_block(Bucket=bucket_name).get("PublicAccessBlockConfiguration", {})
    return all(bool(cfg.get(k, False)) for k in KEYS)