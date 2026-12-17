"""CIS 6.7 — Bật bắt buộc IMDSv2 cho EC2 instance."""
import time
import boto3


def apply(instance_id):
    ec2 = boto3.client("ec2")
    ec2.modify_instance_metadata_options(
        InstanceId=instance_id,
        HttpTokens="required",
        HttpEndpoint="enabled",
    )
    time.sleep(5)
    meta = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0].get("MetadataOptions", {})
    return meta.get("HttpTokens") == "required" and meta.get("HttpEndpoint") == "enabled"