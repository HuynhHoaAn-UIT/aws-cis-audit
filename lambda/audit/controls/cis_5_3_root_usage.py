"""CIS v7 5.3 (Manual): monitor root usage."""
from controls.monitoring_pipeline import check_pipeline

CONTROL_ID = "5.3"


def check(resource):
    return check_pipeline(resource, CONTROL_ID)
