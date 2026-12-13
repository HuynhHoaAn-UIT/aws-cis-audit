import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

import boto3
from botocore.exceptions import ClientError, ReadTimeoutError
from botocore.stub import Stubber


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lambda/audit'))
sys.path.insert(1, str(ROOT / 'lambda/remediation'))

ACCOUNT = '111111111111'
REGION = 'us-east-1'
TRAIL = f'arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/test-trail'
GROUP = 'sg-0123456789abcdef0'
GROUP_ARN = f'arn:aws:ec2:{REGION}:{ACCOUNT}:security-group/{GROUP}'
VPC = 'vpc-0123456789abcdef0'
IPV6_RULE = 'sgr-00000000000000001'
IPV4_RULE = 'sgr-00000000000000002'
EGRESS_RULE = 'sgr-00000000000000003'
APP_RULE = 'sgr-00000000000000004'
SELF_RULE = 'sgr-00000000000000005'
ENI = 'eni-00000000000000001'
TOPIC = f'arn:aws:sns:{REGION}:{ACCOUNT}:fixture'
ENV = {
    'AWS_REGION': REGION, 'REMEDIATION_ACCOUNT': ACCOUNT, 'REMEDIATION_PARTITION': 'aws',
    'REMEDIATION_REGIONS': REGION, 'REMEDIATION_42_TRAIL_ARNS': TRAIL,
    'REMEDIATION_64_SECURITY_GROUP_ARNS': GROUP_ARN, 'REMEDIATION_65_SECURITY_GROUP_ARNS': GROUP_ARN,
    'REMEDIATION_64_ACCESS_REVIEW_ARNS': GROUP_ARN, 'AUDIT_MANAGEMENT_PORTS': '22,3389,8443',
}


def request(control='4.2', arn=None):
    return {'operation': 'cis-remediation', 'control_id': control,
            'resource_arn': arn or (TRAIL if control == '4.2' else GROUP_ARN)}


def trail(enabled=False, **overrides):
    return {'Trail': {'TrailARN': TRAIL, 'HomeRegion': REGION, 'IsOrganizationTrail': False,
                      'Name': 'test-trail', 'LogFileValidationEnabled': enabled, 'IsMultiRegionTrail': True,
                      'IncludeGlobalServiceEvents': True, 'S3BucketName': 'fixture-logs',
                      'KmsKeyId': 'fixture-key', **overrides}}


def aws_error(code):
    return ClientError({'Error': {'Code': code, 'Message': 'fixture details'},
                        'ResponseMetadata': {'RequestId': 'fixture-denied'}}, 'FixtureOperation')


def rule(rule_id, source, value, *, egress=False, protocol='tcp', ports=(22, 22)):
    row = {'GroupId': GROUP, 'GroupOwnerId': ACCOUNT, 'SecurityGroupRuleId': rule_id,
           'IsEgress': egress, 'IpProtocol': protocol, source: value}
    if ports:
        row.update(FromPort=ports[0], ToPort=ports[1])
    return row


def network(rules, *, name='test-network', member=False):
    group = {'GroupId': GROUP, 'OwnerId': ACCOUNT, 'VpcId': VPC, 'GroupName': name,
             'IpPermissions': [], 'IpPermissionsEgress': []}
    for value in rules:
        permission = {key: value[key] for key in ('IpProtocol', 'FromPort', 'ToPort') if key in value}
        if 'CidrIpv6' in value:
            permission['Ipv6Ranges'] = [{'CidrIpv6': value['CidrIpv6']}]
        elif 'CidrIpv4' in value:
            permission['IpRanges'] = [{'CidrIp': value['CidrIpv4']}]
        elif 'ReferencedGroupInfo' in value:
            permission['UserIdGroupPairs'] = [value['ReferencedGroupInfo']]
        group['IpPermissionsEgress' if value['IsEgress'] else 'IpPermissions'].append(permission)
    return {'SecurityGroups': [group]}, {'SecurityGroupRules': rules}, {
        'NetworkInterfaces': [{'NetworkInterfaceId': ENI, 'Groups': [{'GroupId': GROUP}]}] if member else []}


class ScopedFixture(unittest.TestCase):
    def setUp(self):
        self.clients = {service: Mock() for service in ('sts', 'cloudtrail', 'ec2', 'sns', 'ses')}
        self.clients['sts'].get_caller_identity.return_value = {
            'Account': ACCOUNT, 'Arn': f'arn:aws:sts::{ACCOUNT}:assumed-role/fixture/session'}
        self.clients['cloudtrail'].get_trail.return_value = trail()
        self.clients['cloudtrail'].update_trail.return_value = {'ResponseMetadata': {'RequestId': 'fixture-update'}}
        self.clients['ec2'].describe_vpcs.return_value = {
            'Vpcs': [{'VpcId': VPC, 'OwnerId': ACCOUNT, 'State': 'available'}]}
        for direction in ('ingress', 'egress'):
            getattr(self.clients['ec2'], f'revoke_security_group_{direction}').return_value = {'Return': True}
        for name in ('publish', 'send_email'):
            getattr(self.clients['sns' if name == 'publish' else 'ses'], name).return_value = {
                'MessageId': 'fixture-message'}

    def set_network(self, *snapshots):
        groups, rules, interfaces = zip(*snapshots)
        for method, responses in [('describe_security_groups', groups), ('describe_security_group_rules', rules),
                                  ('describe_network_interfaces', interfaces)]:
            getattr(self.clients['ec2'], method).side_effect = responses

    def invoke(self, event=None, **settings):
        from scoped_handler import handler

        with patch.dict(os.environ, {**ENV, **settings}, clear=True), \
                patch('boto3.client', side_effect=lambda service, **opts: self.clients[service]), \
                contextlib.redirect_stdout(io.StringIO()):
            return handler(request() if event is None else event, SimpleNamespace(aws_request_id='fixture-invocation'))


class TrailFixTests(ScopedFixture):
    def test_default_audit_mode_and_dry_run_do_not_write(self):
        result = self.invoke()
        self.assertEqual((result['mode'], result['status']), ('audit-only', 'NOOP'))
        self.assertFalse(result['before']['LogFileValidationEnabled'])
        self.assertTrue(result['expected']['LogFileValidationEnabled'])
        self.assertEqual(self.invoke(REMEDIATION_MODE='dry-run')['status'], 'PLANNED')
        self.clients['cloudtrail'].update_trail.assert_not_called()

    def test_success_and_replay_use_only_validation_flag(self):
        client = self.clients['cloudtrail']
        client.get_trail.side_effect = [trail(), trail(), trail(True), trail(True)]
        result = self.invoke(REMEDIATION_MODE='remediate')
        self.assertEqual(result['status'], 'REMEDIATED')
        self.assertEqual(result['reaudit']['status'], 'PASS')
        self.assertTrue(result['after']['LogFileValidationEnabled'])
        self.assertEqual(self.invoke(REMEDIATION_MODE='remediate')['status'], 'NOOP')
        client.update_trail.assert_called_once_with(Name=TRAIL, EnableLogFileValidation=True)
        self.assertIn('fixture-update', [row['request_id'] for row in result['aws_requests']])

    def test_scope_and_unsafe_event_are_blocked_before_target_reads(self):
        events = [request(arn=TRAIL.replace(ACCOUNT, '222222222222')), request(arn=TRAIL.replace('arn:aws:', 'arn:aws-cn:')),
                  request(arn=TRAIL.replace(REGION, 'us-west-2')), request(arn=TRAIL.replace('test-trail', 'other-trail')),
                  {'mode': 'scheduled'}, {**request(), 'mode': 'remediate'}, request('4.5', TRAIL)]
        for event in events:
            with self.subTest(event=event):
                self.assertEqual(self.invoke(event, REMEDIATION_MODE='remediate')['status'], 'BLOCKED')
        for settings in ({'REMEDIATION_42_TRAIL_ARNS': TRAIL + ',*'}, {'REMEDIATION_MODE': 'unexpected'}):
            self.assertEqual(self.invoke(**settings)['status'], 'BLOCKED')
        self.clients['cloudtrail'].get_trail.assert_not_called()
        self.clients['cloudtrail'].update_trail.assert_not_called()

    def test_sts_identity_scope_is_checked_even_for_allowed_target(self):
        self.clients['sts'].get_caller_identity.return_value['Arn'] = f'arn:aws-us-gov:sts::{ACCOUNT}:assumed-role/f/r'
        self.assertEqual(self.invoke(REMEDIATION_MODE='remediate')['status'], 'BLOCKED')
        self.clients['cloudtrail'].get_trail.assert_not_called()

    def test_owner_org_missing_and_access_denied_are_blocked(self):
        client = self.clients['cloudtrail']
        responses = [trail(IsOrganizationTrail=True), trail(IsOrganizationTrail=None),
                     trail(TrailARN=TRAIL.replace(ACCOUNT, '222222222222')), aws_error('AccessDenied'),
                     aws_error('TrailNotFoundException')]
        client.get_trail.side_effect = responses
        for response in responses:
            self.assertEqual(self.invoke(REMEDIATION_MODE='remediate')['status'], 'BLOCKED')
        client.update_trail.assert_not_called()

    def test_fresh_read_drift_blocks_write(self):
        client = self.clients['cloudtrail']
        client.get_trail.side_effect = [trail(), trail(KmsKeyId='changed-key')]
        result = self.invoke(REMEDIATION_MODE='remediate')
        self.assertEqual(result['status'], 'BLOCKED')
        client.update_trail.assert_not_called()

    def test_timeout_is_followed_by_read_and_verified_outcome(self):
        client = self.clients['cloudtrail']
        client.get_trail.side_effect = [trail(), trail(), trail(True)]
        client.update_trail.side_effect = ReadTimeoutError(endpoint_url='https://fixture.invalid')
        result = self.invoke(REMEDIATION_MODE='remediate')
        self.assertEqual(result['status'], 'REMEDIATED')
        self.assertEqual(result['executed_actions'][0]['error'], 'ReadTimeoutError')
        self.assertEqual(client.get_trail.call_count, 3)
        self.assertEqual(client.update_trail.call_count, 1)

    def test_write_failure_and_reaudit_failure_have_distinct_results(self):
        client = self.clients['cloudtrail']
        client.get_trail.side_effect = [trail(), trail(), trail()]
        client.update_trail.side_effect = aws_error('AccessDenied')
        self.assertEqual(self.invoke(REMEDIATION_MODE='remediate')['status'], 'FAILED')

        client.update_trail.side_effect = None
        client.get_trail.side_effect = [trail(), trail(), aws_error('AccessDenied')]
        self.assertEqual(self.invoke(REMEDIATION_MODE='remediate')['status'], 'NOT_VERIFIED')

    def test_notification_failure_does_not_retry_config_write(self):
        client = self.clients['cloudtrail']
        client.get_trail.side_effect = [trail(), trail(), trail(True), trail(True)]
        self.clients['sns'].publish.side_effect = aws_error('AccessDenied')
        first = self.invoke(REMEDIATION_MODE='remediate', REMEDIATION_TOPIC_ARN=TOPIC)
        self.assertEqual(first['status'], 'REMEDIATED')
        self.assertEqual(first['notification']['status'], 'FAILED')
        self.assertEqual(self.invoke(REMEDIATION_MODE='remediate', REMEDIATION_TOPIC_ARN=TOPIC)['status'], 'NOOP')
        client.update_trail.assert_called_once()
        message = self.clients['sns'].publish.call_args_list[0].kwargs['Message']
        self.assertIn('LogFileValidationEnabled', message)
        self.assertIn('REMEDIATED', message)

    def test_stubber_verifies_normal_handler_api_contract(self):
        sts = boto3.client('sts', region_name=REGION, aws_access_key_id='fixture', aws_secret_access_key='fixture')
        cloudtrail = boto3.client('cloudtrail', region_name=REGION, aws_access_key_id='fixture',
                                  aws_secret_access_key='fixture')
        self.clients.update(sts=sts, cloudtrail=cloudtrail)
        with Stubber(sts) as identity, Stubber(cloudtrail) as api:
            identity.add_response('get_caller_identity', {'Account': ACCOUNT,
                'Arn': f'arn:aws:sts::{ACCOUNT}:assumed-role/fixture/session', 'UserId': 'fixture'}, {})
            api.add_response('get_trail', trail(), {'Name': TRAIL})
            api.add_response('get_trail', trail(), {'Name': TRAIL})
            api.add_response('update_trail', {'ResponseMetadata': {'RequestId': 'fixture-update'}},
                             {'Name': TRAIL, 'EnableLogFileValidation': True})
            api.add_response('get_trail', trail(True), {'Name': TRAIL})
            self.assertEqual(self.invoke(REMEDIATION_MODE='remediate')['status'], 'REMEDIATED')
            api.assert_no_pending_responses()

    def test_insufficient_time_blocks_write_after_fresh_read(self):
        from scoped_handler import handler

        context = SimpleNamespace(aws_request_id='fixture-invocation', get_remaining_time_in_millis=lambda: 29_000)
        with patch.dict(os.environ, {**ENV, 'REMEDIATION_MODE': 'remediate'}, clear=True), \
                patch('boto3.client', side_effect=lambda service, **opts: self.clients[service]), \
                contextlib.redirect_stdout(io.StringIO()):
            result = handler(request(), context)
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(self.clients['cloudtrail'].get_trail.call_count, 2)
        self.clients['cloudtrail'].update_trail.assert_not_called()


class NetworkFixTests(ScopedFixture):
    def test_6_4_stubber_verifies_filtered_reads_and_rule_id_write(self):
        ec2 = boto3.client('ec2', region_name=REGION, aws_access_key_id='fixture',
                           aws_secret_access_key='fixture')
        self.clients['ec2'] = ec2
        before = network([rule(IPV6_RULE, 'CidrIpv6', '::/0')])
        after = network([])
        group = [{'Name': 'group-id', 'Values': [GROUP]}]
        vpc = [{'Name': 'vpc-id', 'Values': [VPC]}]
        with Stubber(ec2) as stub:
            for i, (groups, rules, interfaces) in enumerate((before, before, after)):
                stub.add_response('describe_security_groups', groups, {'MaxResults': 100, 'Filters': group})
                stub.add_response('describe_vpcs', {'Vpcs': [{'VpcId': VPC, 'OwnerId': ACCOUNT, 'State': 'available'}]},
                                  {'MaxResults': 100, 'Filters': vpc})
                stub.add_response('describe_security_group_rules', rules, {'MaxResults': 100, 'Filters': group})
                stub.add_response('describe_network_interfaces', interfaces,
                                  {'MaxResults': 100, 'Filters': group, 'IncludeManagedResources': True})
                if i == 1:
                    stub.add_response('revoke_security_group_ingress', {'Return': True},
                                      {'GroupId': GROUP, 'SecurityGroupRuleIds': [IPV6_RULE]})
            result = self.invoke(request('6.4'), REMEDIATION_MODE='remediate')
            self.assertEqual(result['status'], 'REMEDIATED')
            stub.assert_no_pending_responses()

    def test_6_4_changes_only_ipv6_management_range_and_all_protocol_ids(self):
        v6 = rule(IPV6_RULE, 'CidrIpv6', '::/0', protocol='udp', ports=(8000, 9000))
        all_protocols = rule(SELF_RULE, 'CidrIpv6', '::/0', protocol='-1', ports=None)
        ipv4 = rule(IPV4_RULE, 'CidrIpv4', '0.0.0.0/0')
        out = rule(EGRESS_RULE, 'CidrIpv6', '::/0', egress=True)
        app = rule(APP_RULE, 'CidrIpv6', '::/0', ports=(443, 443))
        before = network([v6, all_protocols, ipv4, out, app])
        after = network([ipv4, out, app])
        self.set_network(before, before, after, after)
        result = self.invoke(request('6.4'), REMEDIATION_MODE='remediate')
        self.assertEqual(result['status'], 'REMEDIATED')
        self.assertEqual(set(result['after']['rules']), {IPV4_RULE, EGRESS_RULE, APP_RULE})
        self.assertEqual(self.invoke(request('6.4'), REMEDIATION_MODE='remediate')['status'], 'NOOP')
        ec2 = self.clients['ec2']
        ec2.revoke_security_group_ingress.assert_called_once_with(
            GroupId=GROUP, SecurityGroupRuleIds=[IPV6_RULE, SELF_RULE])
        ec2.revoke_security_group_egress.assert_not_called()

    def test_read_modes_and_access_safety_never_write_6_4(self):
        before = network([rule(IPV6_RULE, 'CidrIpv6', '::/0')])
        attached = network([rule(IPV6_RULE, 'CidrIpv6', '::/0')], member=True)
        self.set_network(before, before, before, before, attached)
        self.assertEqual(self.invoke(request('6.4'))['status'], 'NOOP')
        plan = self.invoke(request('6.4'), REMEDIATION_MODE='dry-run')
        self.assertEqual(plan['status'], 'PLANNED')
        self.assertEqual(plan['planned_actions'][0]['rule_ids'], [IPV6_RULE])
        blocked = self.invoke(request('6.4'), REMEDIATION_MODE='remediate', REMEDIATION_64_ACCESS_REVIEW_ARNS='')
        self.assertEqual(blocked['status'], 'BLOCKED')
        self.assertEqual(blocked['finding']['rule_ids'], [IPV6_RULE])
        self.assertEqual(blocked['expected']['rules'], {})
        self.assertEqual(self.invoke(request('6.4'), REMEDIATION_MODE='remediate',
                                     AUDIT_MANAGEMENT_PORTS='')['status'], 'BLOCKED')
        self.assertEqual(self.invoke(request('6.4'), REMEDIATION_MODE='remediate')['status'], 'BLOCKED')
        self.clients['ec2'].revoke_security_group_ingress.assert_not_called()

    def test_rule_identity_drift_blocks_6_4_before_write(self):
        original = rule(IPV6_RULE, 'CidrIpv6', '::/0')
        self.set_network(network([original]), network([{**original, 'FromPort': 443, 'ToPort': 443}]))
        self.assertEqual(self.invoke(request('6.4'), REMEDIATION_MODE='remediate')['status'], 'BLOCKED')
        self.clients['ec2'].revoke_security_group_ingress.assert_not_called()

    def test_6_5_remediates_self_reference_and_egress_with_fresh_read(self):
        ref = rule(SELF_RULE, 'ReferencedGroupInfo', {'GroupId': GROUP, 'UserId': ACCOUNT}, protocol='-1', ports=None)
        out = rule(EGRESS_RULE, 'CidrIpv4', '0.0.0.0/0', egress=True, protocol='-1', ports=None)
        before = network([ref, out], name='default')
        self.set_network(before, before, network([out], name='default'), network([], name='default'))
        result = self.invoke(request('6.5'), REMEDIATION_MODE='remediate')
        self.assertEqual(result['status'], 'REMEDIATED')
        self.assertEqual(result['reaudit']['status'], 'PASS')
        ec2 = self.clients['ec2']
        ec2.revoke_security_group_ingress.assert_called_once_with(GroupId=GROUP, SecurityGroupRuleIds=[SELF_RULE])
        ec2.revoke_security_group_egress.assert_called_once_with(GroupId=GROUP, SecurityGroupRuleIds=[EGRESS_RULE])
        self.assertEqual(ec2.describe_network_interfaces.call_count, 4)

    def test_6_5_audit_only_and_dry_run_keep_rules_and_send_ses_plan(self):
        ref = rule(SELF_RULE, 'ReferencedGroupInfo', {'GroupId': GROUP})
        out = rule(EGRESS_RULE, 'CidrIpv4', '0.0.0.0/0', egress=True)
        before = network([ref, out], name='default')
        self.set_network(before, before)
        self.assertEqual(self.invoke(request('6.5'))['status'], 'NOOP')
        plan = self.invoke(request('6.5'), REMEDIATION_MODE='dry-run',
                           SENDER='lab@example.invalid', RECIPIENT='reviewer@example.invalid')
        self.assertEqual(plan['status'], 'PLANNED')
        self.assertEqual(plan['notification']['status'], 'ACCEPTED')
        message = self.clients['ses'].send_email.call_args.kwargs['Message']['Body']['Text']['Data']
        self.assertEqual(json.loads(message)['expected']['rules'], {})
        self.assertEqual([action['rule_ids'] for action in plan['planned_actions']], [[SELF_RULE], [EGRESS_RULE]])
        self.clients['ec2'].revoke_security_group_ingress.assert_not_called()
        self.clients['ec2'].revoke_security_group_egress.assert_not_called()

    def test_6_5_default_group_outside_allowlist_and_nondefault_group_are_blocked(self):
        new_group = GROUP_ARN[:-1] + '9'
        blocked = self.invoke(request('6.5'), REMEDIATION_MODE='remediate',
                              REMEDIATION_65_SECURITY_GROUP_ARNS=new_group)
        self.assertEqual(blocked['status'], 'BLOCKED')
        self.clients['ec2'].describe_security_groups.assert_not_called()
        self.set_network(network([], name='custom'))
        self.assertEqual(self.invoke(request('6.5'), REMEDIATION_MODE='remediate')['status'], 'BLOCKED')

    def test_6_5_eni_on_second_page_and_token_loop_block_writes(self):
        out = rule(EGRESS_RULE, 'CidrIpv4', '0.0.0.0/0', egress=True)
        before = network([out], name='default')
        self.set_network(before, before)
        ec2 = self.clients['ec2']
        ec2.describe_network_interfaces.side_effect = [
            {'NetworkInterfaces': [], 'NextToken': 'page-2'},
            {'NetworkInterfaces': [{'NetworkInterfaceId': ENI, 'Groups': [{'GroupId': GROUP}]}]},
            {'NetworkInterfaces': [], 'NextToken': 'loop'}, {'NetworkInterfaces': [], 'NextToken': 'loop'},
        ]
        for test in ('second-page', 'token-loop'):
            with self.subTest(case=test):
                self.assertEqual(self.invoke(request('6.5'), REMEDIATION_MODE='remediate')['status'], 'BLOCKED')
        ec2.revoke_security_group_egress.assert_not_called()
        self.assertEqual(ec2.describe_network_interfaces.call_args_list[1].kwargs['NextToken'], 'page-2')

    def test_6_5_partial_failure_and_midrace_eni_protect_remaining_egress(self):
        ref = rule(SELF_RULE, 'ReferencedGroupInfo', {'GroupId': GROUP})
        out = rule(EGRESS_RULE, 'CidrIpv4', '0.0.0.0/0', egress=True)
        before = network([ref, out], name='default')
        ec2 = self.clients['ec2']
        for attached in (False, True):
            with self.subTest(attached=attached):
                remaining = network([out], name='default', member=attached)
                self.set_network(before, before, remaining, remaining)
                ec2.revoke_security_group_egress.reset_mock()
                ec2.revoke_security_group_egress.side_effect = aws_error('AccessDenied')
                result = self.invoke(request('6.5'), REMEDIATION_MODE='remediate')
                self.assertEqual(result['status'], 'PARTIAL')
                self.assertEqual(set(result['after']['rules']), {EGRESS_RULE})
                self.assertEqual(ec2.revoke_security_group_egress.call_count, 0 if attached else 1)

    def test_owner_or_flat_grouped_rule_mismatch_is_blocked(self):
        candidate = rule(IPV6_RULE, 'CidrIpv6', '::/0')
        groups, rules, eni = network([candidate])
        mismatched_group = network([])
        _, other_rules, _ = network([{**candidate, 'GroupOwnerId': '222222222222'}])
        self.set_network((groups, other_rules, eni), (mismatched_group[0], rules, eni))
        for _ in range(2):
            self.assertEqual(self.invoke(request('6.4'), REMEDIATION_MODE='remediate')['status'], 'BLOCKED')
        self.clients['ec2'].revoke_security_group_ingress.assert_not_called()

    def test_6_5_cannot_claim_full_fix_when_external_change_completes_blocked_egress(self):
        ref = rule(SELF_RULE, 'ReferencedGroupInfo', {'GroupId': GROUP})
        out = rule(EGRESS_RULE, 'CidrIpv4', '0.0.0.0/0', egress=True)
        before = network([ref, out], name='default')
        self.set_network(before, before, network([out], name='default', member=True), network([], name='default'))
        result = self.invoke(request('6.5'), REMEDIATION_MODE='remediate')
        self.assertEqual(result['status'], 'PARTIAL')
        self.assertEqual(result['safety_gate']['status'], 'BLOCKED')
        self.assertEqual(result['reaudit']['status'], 'PASS')
        self.clients['ec2'].revoke_security_group_egress.assert_not_called()

    def test_6_4_unreadable_after_state_never_claims_verified_write(self):
        before = network([rule(IPV6_RULE, 'CidrIpv6', '::/0')])
        self.set_network(before, before)
        self.clients['ec2'].describe_security_groups.side_effect = [before[0], before[0], aws_error('AccessDenied')]
        self.assertEqual(self.invoke(request('6.4'), REMEDIATION_MODE='remediate')['status'], 'NOT_VERIFIED')
        self.clients['ec2'].revoke_security_group_ingress.assert_called_once()


class LegacyRemediationTests(ScopedFixture):
    def test_4_5_current_handler_still_updates_and_sends_existing_ses_template(self):
        spec = importlib.util.spec_from_file_location('legacy_45', ROOT / 'lambda/remediation/handler.py')
        legacy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(legacy)
        cloudtrail = self.clients['cloudtrail']
        key = 'fixture-key'
        cloudtrail.get_trail.side_effect = [trail(KmsKeyId=None), trail(KmsKeyId=key)]
        self.clients['kms'] = Mock()
        self.clients['kms'].describe_key.return_value = {'KeyMetadata': {'KeyManager': 'CUSTOMER', 'KeyState': 'Enabled'}}
        self.clients['ses'].send_templated_email.return_value = {'MessageId': 'fixture-45'}
        env = {'TRAIL_ARN': TRAIL, 'KEY_ARN': key, 'AWS_REGION': REGION,
               'SENDER': 'lab@example.invalid', 'RECIPIENT': 'reviewer@example.invalid',
               'REMEDIATION_TEMPLATE': 'existing-template'}
        with patch.dict(os.environ, env, clear=True), patch('boto3.client', side_effect=self.clients.get):
            self.assertEqual(legacy.handler({}, None), {'status': 'fixed', 'ses_message_id': 'fixture-45'})
        cloudtrail.update_trail.assert_called_once_with(Name=TRAIL, KmsKeyId=key)
        self.assertEqual(self.clients['ses'].send_templated_email.call_args.kwargs['Template'], 'existing-template')


class RemediationZipTests(unittest.TestCase):
    def test_remediation_zip_imports_both_entry_points(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'remediation.zip'
            build = subprocess.run([sys.executable, '-B', str(ROOT / 'scripts/build_lambda_zip.py'),
                                    '--target', 'remediation', '--output', str(archive)],
                                   text=True, capture_output=True, timeout=20)
            self.assertEqual(build.returncode, 0, build.stderr)
            with ZipFile(archive) as bundle:
                names = set(bundle.namelist())
                self.assertIn('handler.py', names)
                self.assertIn('scoped_handler.py', names)
                self.assertIn('reporting/runtime.py', names)
                self.assertIn('controls/cis_6_4_ipv6_management_ports.py', names)
                self.assertTrue(all('\\' not in name and name.endswith('.py') for name in names))
            code = ('import os, sys; os.environ["REPORT_UPLOAD_ENABLED"] = sys.argv[3]; '
                    'sys.path[:0] = sys.argv[1:3]; import handler, scoped_handler, reporting.runtime; '
                    'assert all(module.__file__.startswith(sys.argv[1]) '
                    'for module in (handler, scoped_handler, reporting.runtime)); '
                    'print(",".join(sorted(scoped_handler.FIXES)))')
            sdk = str(Path(boto3.__file__).resolve().parents[1])
            for enabled in ('false', 'true'):
                smoke = subprocess.run([sys.executable, '-I', '-B', '-c', code, str(archive), sdk, enabled],
                                       check=True, text=True, capture_output=True, cwd=directory, timeout=20)
                self.assertEqual(smoke.stdout.strip(), '4.2,6.4,6.5')
