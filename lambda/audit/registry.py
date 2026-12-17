# Để thêm tiêu chí cho RDS hoặc CloudTrail, import module mới rồi thêm vào
# danh sách "rds" hoặc "trail" bên dưới. Bật mã tiêu chí trong ENABLED_CONTROLS
# trên Lambda. Nếu thêm dịch vụ mới, cần bổ sung cách đọc tài nguyên ở handler.py.
from controls import cis_4_1_cloudtrail_regions, cis_4_2_cloudtrail_validation
from controls import cis_4_10_frontend_access_logs
from controls import cis_5_5_cloudtrail_changes
from controls import cis_6_4_ipv6_management_ports, cis_6_5_default_security_groups
from controls import (
    cis_3_1_1_s3_tls,
    cis_3_1_4_s3_bpa,
    cis_6_7_imdsv2,
    cis_3_2_1_rds_encryption,
    cis_3_2_2_rds_minor_upgrade,
    cis_3_2_3_rds_private,
    cis_3_2_4_rds_multi_az,
    cis_4_5_cloudtrail_kms,
    cis_5_3_root_usage,
    cis_5_4_iam_changes,
    cis_5_16_security_hub,
    rds_extra_01_deletion_protection,
)

GROUPS = {
    "s3": [cis_3_1_1_s3_tls, cis_3_1_4_s3_bpa],
    "ec2": [cis_6_7_imdsv2],
    "rds": [cis_3_2_1_rds_encryption, cis_3_2_2_rds_minor_upgrade,
            cis_3_2_3_rds_private, cis_3_2_4_rds_multi_az,
            rds_extra_01_deletion_protection],
    "trail": [cis_4_5_cloudtrail_kms],
    "trail_inventory": [cis_4_1_cloudtrail_regions, cis_4_2_cloudtrail_validation, cis_5_5_cloudtrail_changes],
    "security_group_inventory": [cis_6_4_ipv6_management_ports, cis_6_5_default_security_groups],
    "frontend_inventory": [cis_4_10_frontend_access_logs],
    "monitoring": [cis_5_3_root_usage, cis_5_4_iam_changes],
    "securityhub": [cis_5_16_security_hub],
}
