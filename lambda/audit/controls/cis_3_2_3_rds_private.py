"""CIS v7 3.2.3 (Automated): RDS instances are not publicly accessible."""
from controls.rds_flags import check_flag

CONTROL_ID = "3.2.3"


def check(resource):
    return check_flag(resource, CONTROL_ID, "PubliclyAccessible", False, manual=False)
