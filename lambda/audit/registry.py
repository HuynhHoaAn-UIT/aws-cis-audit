from controls import cis_3_2_1_rds_encryption, cis_3_2_2_rds_minor_upgrade, cis_4_5_cloudtrail_kms

GROUPS = {
    "rds": [cis_3_2_1_rds_encryption, cis_3_2_2_rds_minor_upgrade],
    "trail": [cis_4_5_cloudtrail_kms],
}
