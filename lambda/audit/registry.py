# Để thêm tiêu chí cho RDS hoặc CloudTrail, import module mới rồi thêm vào
# danh sách "rds" hoặc "trail" bên dưới. Bật mã tiêu chí trong ENABLED_CONTROLS
# trên Lambda. Nếu thêm dịch vụ mới, cần bổ sung cách đọc tài nguyên ở handler.py.
from controls import (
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
    "rds": [cis_3_2_1_rds_encryption, cis_3_2_2_rds_minor_upgrade,
            cis_3_2_3_rds_private, cis_3_2_4_rds_multi_az,
            rds_extra_01_deletion_protection],
    "trail": [cis_4_5_cloudtrail_kms],
    "monitoring": [cis_5_3_root_usage, cis_5_4_iam_changes],
    "securityhub": [cis_5_16_security_hub],
}
