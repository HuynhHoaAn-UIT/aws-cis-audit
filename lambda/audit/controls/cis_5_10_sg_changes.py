"""CIS v7 5.10 (Manual): monitor security group changes."""
from controls.monitoring_pipeline import check_pipeline

CONTROL_ID = "5.10"


def check(resource):
    return check_pipeline(resource, CONTROL_ID)
