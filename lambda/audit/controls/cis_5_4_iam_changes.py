"""CIS v7 5.4 (Manual): monitor IAM policy changes."""
from controls.monitoring_pipeline import check_pipeline

CONTROL_ID = "5.4"


def check(resource):
    return check_pipeline(resource, CONTROL_ID)
