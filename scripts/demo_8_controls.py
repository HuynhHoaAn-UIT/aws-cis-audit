#!/usr/bin/env python3
"""Demo orchestrator cho 8 control Automated có Auto-Remediation:
  3.1.1, 3.1.4, 4.2, 4.5, 4.6, 6.4, 6.5, 6.7
Đồng thời GIỮ NGUYÊN các control nhạy cảm (RDS 3.2.1, 3.2.2, 3.2.3) ở trạng thái PASS.

Cách dùng:
  python scripts/demo_8_controls.py break   # Cố ý làm FAIL 8 control, giữ RDS nhạy cảm PASS
  python scripts/demo_8_controls.py fix     # Tự động sửa cả 8 control bằng Boto3 (lambda/remediation/fixes/)
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

REPO_ROOT = Path(__file__).resolve().parents[1]
TF_DIR = REPO_ROOT / "terraform" / "terraform-tri"
sys.path.insert(0, str(REPO_ROOT / "lambda" / "remediation"))

from fixes import (  # noqa: E402
    cis_3_1_1_s3_tls,
    cis_3_1_4_s3_bpa,
    cis_4_5_cloudtrail_kms,
    cis_4_6_kms_rotation,
    cis_6_7_imdsv2,
)

REGION = os.environ.get("AWS_REGION", "us-east-1")
LAB_PREFIX = os.environ.get("LAB_NAME", "nt542-tri-cis")
ADMIN_PORTS = {22, 3389}

RESET = "\033[0m"
BOLD = "\033[1m"
GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
CYAN = "\033[36m"


def tf_outputs():
    if not (TF_DIR / "terraform.tfstate").exists():
        return {}
    proc = subprocess.run(
        ["terraform", f"-chdir={TF_DIR}", "output", "-json"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}
    try:
        raw = json.loads(proc.stdout)
        return {k: v.get("value") for k, v in raw.items() if isinstance(v, dict)}
    except Exception:
        return {}


def discover_targets():
    outs = tf_outputs()
    s3 = boto3.client("s3", region_name=REGION)
    ct = boto3.client("cloudtrail", region_name=REGION)
    kms = boto3.client("kms", region_name=REGION)
    ec2 = boto3.client("ec2", region_name=REGION)
    rds = boto3.client("rds", region_name=REGION)

    bucket = outs.get("log_bucket_name")
    if not bucket:
        for b in s3.list_buckets().get("Buckets", []):
            if b["Name"].startswith(f"{LAB_PREFIX}-logs-"):
                bucket = b["Name"]
                break

    trail_arn = outs.get("cloudtrail_arn")
    if not trail_arn:
        for t in ct.describe_trails(includeShadowTrails=False).get("trailList", []):
            if t.get("Name") == f"{LAB_PREFIX}-trail":
                trail_arn = t.get("TrailARN")
                break

    key_id = outs.get("kms_key_id")
    key_arn = outs.get("kms_key_arn")
    if not key_id or not key_arn:
        try:
            meta = kms.describe_key(KeyId=f"alias/{LAB_PREFIX}-cmk")["KeyMetadata"]
            key_id, key_arn = meta["KeyId"], meta["Arn"]
        except ClientError:
            pass

    sg_id = outs.get("lab_security_group_id")
    vpc_id = outs.get("lab_vpc_id")
    if not sg_id:
        sgs = ec2.describe_security_groups(
            Filters=[{"Name": "group-name", "Values": [f"{LAB_PREFIX}-db-sg"]}]
        ).get("SecurityGroups", [])
        if sgs:
            sg_id = sgs[0]["GroupId"]
            vpc_id = vpc_id or sgs[0]["VpcId"]

    ec2_id = outs.get("ec2_instance_id")
    if not ec2_id:
        res = ec2.describe_instances(
            Filters=[
                {"Name": "tag:Name", "Values": [f"{LAB_PREFIX}-ec2"]},
                {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
            ]
        ).get("Reservations", [])
        for r in res:
            for inst in r.get("Instances", []):
                ec2_id = inst["InstanceId"]
                break

    db_id = outs.get("rds_identifier") or f"{LAB_PREFIX}-db"
    db_info = None
    try:
        db_info = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]
    except ClientError:
        pass

    return {
        "bucket": bucket,
        "trail_arn": trail_arn,
        "key_id": key_id,
        "key_arn": key_arn,
        "sg_id": sg_id,
        "vpc_id": vpc_id,
        "ec2_id": ec2_id,
        "db_id": db_id,
        "db_info": db_info,
    }


def log_step(tag, color, cid, msg):
    print(f"  {color}{BOLD}[{tag:<9}]{RESET} {BOLD}{cid:<5}{RESET} {msg}")


def check_sensitive_rds(t):
    db = t["db_info"]
    if not db:
        log_step("SKIP", YELLOW, "RDS", f"Không tìm thấy DB {t['db_id']}")
        return
    enc = db.get("StorageEncrypted")
    upg = db.get("AutoMinorVersionUpgrade")
    pub = db.get("PubliclyAccessible")
    ok = (enc is True) and (upg is True) and (pub is False)
    status = "KEEP PASS" if ok else "WARN"
    color = GREEN if ok else YELLOW
    log_step(
        status,
        color,
        "3.2.x",
        f"{t['db_id']} (Encrypted={enc}, AutoUpgrade={upg}, Public={pub}) — giữ nguyên an toàn qua IaC",
    )


def port_hits_admin(perm):
    proto = str(perm.get("IpProtocol", ""))
    if proto == "-1":
        return True
    if proto not in ("tcp", "6"):
        return False
    from_p = perm.get("FromPort")
    to_p = perm.get("ToPort")
    if from_p is None or to_p is None:
        return True
    return any(from_p <= p <= to_p for p in ADMIN_PORTS)


def do_break(t):
    print(f"\n{CYAN}{BOLD}▶ [DEMO SCRIPT 1] GIỮ RDS NHẠY CẢM PASS & TẠO VI PHẠM (FAIL) CHO 8 CONTROL AUTO-REMEDIATION{RESET}")
    print(f"{CYAN}{'─' * 98}{RESET}")
    check_sensitive_rds(t)

    s3 = boto3.client("s3", region_name=REGION)
    ct = boto3.client("cloudtrail", region_name=REGION)
    kms = boto3.client("kms", region_name=REGION)
    ec2 = boto3.client("ec2", region_name=REGION)

    # 1. CIS 3.1.1 — gỡ statement DenyNonTLS / DenyInsecureTransport, giữ quyền CloudTrail
    if t["bucket"]:
        try:
            pol = json.loads(s3.get_bucket_policy(Bucket=t["bucket"])["Policy"])
            stmts = pol.get("Statement", [])
            if not isinstance(stmts, list):
                stmts = [stmts]
            kept = [
                s for s in stmts
                if not (
                    s.get("Effect") == "Deny"
                    and str(s.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport", "")).lower() == "false"
                )
            ]
            if kept:
                pol["Statement"] = kept
                s3.put_bucket_policy(Bucket=t["bucket"], Policy=json.dumps(pol))
            else:
                s3.delete_bucket_policy(Bucket=t["bucket"])
            log_step("BROKEN", RED, "3.1.1", f"Đã gỡ rule Deny HTTP trên S3 bucket {t['bucket']} (giữ quyền CloudTrail)")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchBucketPolicy":
                log_step("BROKEN", RED, "3.1.1", f"Bucket {t['bucket']} vốn chưa có Bucket Policy")
            else:
                raise
    else:
        log_step("SKIP", YELLOW, "3.1.1", "Không tìm thấy S3 log bucket")

    # 2. CIS 3.1.4 — tắt cả 4 cờ S3 Block Public Access
    if t["bucket"]:
        s3.put_public_access_block(
            Bucket=t["bucket"],
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
        )
        log_step("BROKEN", RED, "3.1.4", f"Đã tắt cả 4 cờ Block Public Access trên {t['bucket']}")
    else:
        log_step("SKIP", YELLOW, "3.1.4", "Không tìm thấy S3 log bucket")

    # 3. CIS 4.2 — tắt CloudTrail Log File Validation
    if t["trail_arn"]:
        ct.update_trail(Name=t["trail_arn"], EnableLogFileValidation=False)
        log_step("BROKEN", RED, "4.2", f"Đã tắt EnableLogFileValidation trên {t['trail_arn'].rsplit('/', 1)[-1]}")
    else:
        log_step("SKIP", YELLOW, "4.2", "Không tìm thấy CloudTrail trail")

    # 4. CIS 4.5 — gỡ KMS key khỏi CloudTrail
    if t["trail_arn"]:
        ct.update_trail(Name=t["trail_arn"], KmsKeyId="")
        log_step("BROKEN", RED, "4.5", f"Đã gỡ KmsKeyId trên {t['trail_arn'].rsplit('/', 1)[-1]}")
    else:
        log_step("SKIP", YELLOW, "4.5", "Không tìm thấy CloudTrail trail")

    # 5. CIS 4.6 — tắt tự động xoay khóa KMS CMK
    if t["key_id"]:
        kms.disable_key_rotation(KeyId=t["key_id"])
        log_step("BROKEN", RED, "4.6", f"Đã tắt Automatic Key Rotation trên KMS key {t['key_id']}")
    else:
        log_step("SKIP", YELLOW, "4.6", "Không tìm thấy KMS CMK")

    # 6. CIS 6.4 — mở IPv6 ::/0 cổng 22 trên SG lab
    if t["sg_id"]:
        try:
            ec2.authorize_security_group_ingress(
                GroupId=t["sg_id"],
                IpPermissions=[{
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "Ipv6Ranges": [{"CidrIpv6": "::/0", "Description": "NT542 demo break CIS 6.4"}],
                }],
            )
            log_step("BROKEN", RED, "6.4", f"Đã thêm rule IPv6 ::/0 port 22 trên SG {t['sg_id']}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidPermission.Duplicate":
                log_step("BROKEN", RED, "6.4", f"SG {t['sg_id']} đã có sẵn rule IPv6 ::/0 port 22")
            else:
                raise
    else:
        log_step("SKIP", YELLOW, "6.4", "Không tìm thấy Security Group lab")

    # 7. CIS 6.5 — đảm bảo Default SG của VPC lab có rule (để FAIL ngay cả khi chạy lại nhiều lần)
    default_sgs = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": ["default"]}]
    ).get("SecurityGroups", [])
    target_default = next((g for g in default_sgs if g.get("VpcId") == t["vpc_id"]), None) or (
        default_sgs[0] if default_sgs else None
    )
    if target_default:
        dg_id = target_default["GroupId"]
        if not target_default.get("IpPermissions") and not target_default.get("IpPermissionsEgress"):
            ec2.authorize_security_group_egress(
                GroupId=dg_id,
                IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
            )
            log_step("BROKEN", RED, "6.5", f"Đã mở lại rule egress 0.0.0.0/0 trên Default SG {dg_id}")
        else:
            log_step("BROKEN", RED, "6.5", f"Default SG {dg_id} đang có rule ingress/egress vi phạm")
    else:
        log_step("SKIP", YELLOW, "6.5", "Không tìm thấy Default SG")

    # 8. CIS 6.7 — hạ IMDSv2 xuống Optional trên EC2 lab
    if t["ec2_id"]:
        ec2.modify_instance_metadata_options(
            InstanceId=t["ec2_id"],
            HttpTokens="optional",
            HttpEndpoint="enabled",
        )
        log_step("BROKEN", RED, "6.7", f"Đã đổi HttpTokens=optional (cho phép IMDSv1) trên EC2 {t['ec2_id']}")
    else:
        log_step("SKIP", YELLOW, "6.7", "Chưa có EC2 lab — chạy 'terraform apply' ở terraform-tri để tạo EC2 t3.micro")

    print(f"{CYAN}{'─' * 98}{RESET}")
    print("==> Chờ 4 giây để AWS đồng bộ cấu hình trước khi gọi Lambda Audit...")
    time.sleep(4)


def do_fix(t):
    print(f"\n{CYAN}{BOLD}▶ [DEMO SCRIPT 2] TỰ ĐỘNG KHẮC PHỤC (AUTO-REMEDIATION) CẢ 8 CONTROL BẰNG BOTO3{RESET}")
    print(f"{CYAN}{'─' * 98}{RESET}")
    check_sensitive_rds(t)

    ct = boto3.client("cloudtrail", region_name=REGION)
    kms = boto3.client("kms", region_name=REGION)
    ec2 = boto3.client("ec2", region_name=REGION)

    # 1. CIS 3.1.1 — fixes/cis_3_1_1_s3_tls.py
    if t["bucket"]:
        ok = cis_3_1_1_s3_tls.apply(t["bucket"])
        log_step("FIXED" if ok else "ERROR", GREEN if ok else RED, "3.1.1", f"Đã gắn DenyNonTLSRequests trên {t['bucket']} (verified={ok})")
    else:
        log_step("SKIP", YELLOW, "3.1.1", "Không tìm thấy S3 log bucket")

    # 2. CIS 3.1.4 — fixes/cis_3_1_4_s3_bpa.py
    if t["bucket"]:
        ok = cis_3_1_4_s3_bpa.apply(t["bucket"])
        log_step("FIXED" if ok else "ERROR", GREEN if ok else RED, "3.1.4", f"Đã bật đủ 4 cờ Block Public Access trên {t['bucket']} (verified={ok})")
    else:
        log_step("SKIP", YELLOW, "3.1.4", "Không tìm thấy S3 log bucket")

    # 3. CIS 4.2 — bật CloudTrail Log File Validation
    if t["trail_arn"]:
        ct.update_trail(Name=t["trail_arn"], EnableLogFileValidation=True)
        verified = ct.get_trail(Name=t["trail_arn"])["Trail"].get("LogFileValidationEnabled") is True
        log_step(
            "FIXED" if verified else "ERROR",
            GREEN if verified else RED,
            "4.2",
            f"Đã bật LogFileValidationEnabled=True trên {t['trail_arn'].rsplit('/', 1)[-1]} (verified={verified})",
        )
    else:
        log_step("SKIP", YELLOW, "4.2", "Không tìm thấy CloudTrail trail")

    # 4. CIS 4.5 — fixes/cis_4_5_cloudtrail_kms.py
    if t["trail_arn"] and t["key_arn"]:
        res = cis_4_5_cloudtrail_kms.apply(t["trail_arn"], t["key_arn"])
        if res:
            log_step("FIXED", GREEN, "4.5", f"Đã gắn KMS CMK {t['key_id']} vào {t['trail_arn'].rsplit('/', 1)[-1]}")
        else:
            log_step("OK", GREEN, "4.5", f"Trail {t['trail_arn'].rsplit('/', 1)[-1]} đã được mã hóa KMS sẵn")
    else:
        log_step("SKIP", YELLOW, "4.5", "Thiếu CloudTrail ARN hoặc KMS Key ARN")

    # 5. CIS 4.6 — fixes/cis_4_6_kms_rotation.py
    if t["key_id"]:
        res = cis_4_6_kms_rotation.apply(kms, t["key_id"], owner_tag_value="tri", dry_run=False)
        st = res.get("status", "unknown").upper()
        log_step(st, GREEN if st in ("FIXED", "SKIPPED") else RED, "4.6", f"KMS {t['key_id']} -> {res}")
    else:
        log_step("SKIP", YELLOW, "4.6", "Không tìm thấy KMS CMK")

    # 6. CIS 6.4 — gỡ toàn bộ rule IPv6 ::/0 mở port quản trị trên mọi SG trong region
    revoked_64 = 0
    for sg in ec2.describe_security_groups().get("SecurityGroups", []):
        to_revoke = []
        for perm in sg.get("IpPermissions", []):
            ipv6_open = [r for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
            if ipv6_open and port_hits_admin(perm):
                entry = {"IpProtocol": perm["IpProtocol"], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
                if "FromPort" in perm:
                    entry["FromPort"] = perm["FromPort"]
                if "ToPort" in perm:
                    entry["ToPort"] = perm["ToPort"]
                to_revoke.append(entry)
        if to_revoke:
            ec2.revoke_security_group_ingress(GroupId=sg["GroupId"], IpPermissions=to_revoke)
            revoked_64 += len(to_revoke)
            log_step("FIXED", GREEN, "6.4", f"Đã thu hồi {len(to_revoke)} rule IPv6 ::/0 admin trên SG {sg['GroupId']}")
    if revoked_64 == 0:
        log_step("OK", GREEN, "6.4", "Không có Security Group nào mở IPv6 ::/0 vào cổng quản trị")

    # 7. CIS 6.5 — thu hồi toàn bộ ingress/egress rules trên mọi Default SG trong region
    cleaned_65 = []
    for sg in ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["default"]}]).get("SecurityGroups", []):
        gid = sg["GroupId"]
        changed = False
        if sg.get("IpPermissions"):
            ec2.revoke_security_group_ingress(GroupId=gid, IpPermissions=sg["IpPermissions"])
            changed = True
        if sg.get("IpPermissionsEgress"):
            ec2.revoke_security_group_egress(GroupId=gid, IpPermissions=sg["IpPermissionsEgress"])
            changed = True
        if changed:
            cleaned_65.append(gid)
    if cleaned_65:
        log_step("FIXED", GREEN, "6.5", f"Đã khóa toàn bộ ingress/egress trên {len(cleaned_65)} Default SG: {', '.join(cleaned_65)}")
    else:
        log_step("OK", GREEN, "6.5", "Mọi Default Security Group đã không còn rule nào")

    # 8. CIS 6.7 — fixes/cis_6_7_imdsv2.py cho EC2 lab
    if t["ec2_id"]:
        ok = cis_6_7_imdsv2.apply(t["ec2_id"])
        log_step("FIXED" if ok else "ERROR", GREEN if ok else RED, "6.7", f"Đã bật HttpTokens=required (IMDSv2) trên EC2 {t['ec2_id']} (verified={ok})")
    else:
        log_step("SKIP", YELLOW, "6.7", "Chưa có EC2 lab trong tài khoản")

    print(f"{CYAN}{'─' * 98}{RESET}")
    print("==> Chờ 4 giây để AWS đồng bộ cấu hình trước khi chạy Audit xác minh...")
    time.sleep(4)


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("break", "fix"):
        print("Cách dùng: python scripts/demo_8_controls.py [break|fix]")
        sys.exit(1)
    targets = discover_targets()
    if sys.argv[1] == "break":
        do_break(targets)
    else:
        do_fix(targets)


if __name__ == "__main__":
    main()
