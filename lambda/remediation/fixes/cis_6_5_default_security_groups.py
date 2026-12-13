"""Remove exact ingress and egress rules from one unused default VPC SG."""
from fixes.network import run


def selected_rules(before, options, target, result):
    return before["rules"], "Default security group permits ingress or egress traffic"


def apply(calls, target, options, result):
    run(calls, target, options, result, selected_rules, default_only=True)
