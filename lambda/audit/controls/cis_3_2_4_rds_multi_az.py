"""CIS v7 3.2.4 (Manual): RDS Multi-AZ prerequisite."""
from controls.rds_flags import check_flag

CONTROL_ID = "3.2.4"


def check(resource):
    return check_flag(resource, CONTROL_ID, "MultiAZ", True, manual=True)
