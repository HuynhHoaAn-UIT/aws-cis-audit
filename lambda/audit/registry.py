from controls import (
    cis_3_1_1_s3_tls,
    cis_3_1_4_s3_bpa,
    cis_3_2_1_rds_encryption,
    cis_3_2_2_rds_minor_upgrade,
    cis_4_5_cloudtrail_kms,
    cis_6_7_imdsv2,
)

GROUPS = {
    "s3": [cis_3_1_1_s3_tls, cis_3_1_4_s3_bpa],
    "ec2": [cis_6_7_imdsv2],
    "rds": [
        cis_3_2_1_rds_encryption,
        cis_3_2_2_rds_minor_upgrade,
    ],
    "trail": [cis_4_5_cloudtrail_kms],
}
