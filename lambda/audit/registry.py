# Để thêm tiêu chí cho RDS hoặc CloudTrail, import module mới rồi thêm vào
# danh sách "rds" hoặc "trail" bên dưới. Bật mã tiêu chí trong ENABLED_CONTROLS
# trên Lambda. Nếu thêm dịch vụ mới, cần bổ sung cách đọc tài nguyên ở handler.py.
from controls import cis_3_2_1_rds_encryption, cis_3_2_2_rds_minor_upgrade, cis_4_5_cloudtrail_kms

GROUPS = {
    "rds": [cis_3_2_1_rds_encryption, cis_3_2_2_rds_minor_upgrade],
    "trail": [cis_4_5_cloudtrail_kms],
}
