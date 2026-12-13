"""Project extension, NOT an official CIS identifier."""
from controls.rds_flags import check_flag

CONTROL_ID = "RDS-EXTRA-01"


def check(resource):
    return check_flag(resource, CONTROL_ID, "DeletionProtection", True)
