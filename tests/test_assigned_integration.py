import contextlib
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
from botocore.stub import Stubber

from test_audit_regression import AuditFixture, ENV, TRAIL, TRAIL_EVENT
from test_assigned_network import OWNER, REGION, RULE, SG, VPC, fixture


ROOT = Path(__file__).resolve().parents[1]
CONTROL_IDS = '4.1,4.2,4.10,5.5,6.4,6.5'


class AssignedIntegration(AuditFixture, unittest.TestCase):
    def test_scheduled_new_only_controls_need_no_legacy_target_environment(self):
        import handler

        self.set_identity(account='222222222222')
        settings = {'AWS_REGION': REGION, 'AUDIT_EXPECTED_ACCOUNT': OWNER,
                    'AUDIT_TOPIC_ARN': 'mock-topic', 'ENABLED_CONTROLS': '4.2'}
        with patch.dict(os.environ, settings, clear=True), patch('boto3.client', side_effect=self.client), \
                contextlib.redirect_stdout(None):
            result = handler.handler({'mode': 'scheduled'}, SimpleNamespace(aws_request_id='new-controls-only'))
        self.assertEqual(result, {'sns_message_id': 'sns-mock', 'total': 1})
        self.clients['cloudtrail'].get_trail.assert_not_called()

    def test_time_budget_keeps_scope_unverified_before_starting_another_aws_call(self):
        from audit_inventory import AuditInventory
        from controls.cis_4_2_cloudtrail_validation import check
        import trail_inventory

        with patch('boto3.client') as boto_client:
            snapshot = trail_inventory.collect(AuditInventory(REGION, remaining_ms=lambda: 8999), {'4.2'})
        boto_client.assert_not_called()
        result = check(snapshot)
        self.assertEqual(result[1], 'ERROR')
        self.assertIn('audit time budget exhausted', result[3])

    def set_identity(self, account=OWNER):
        self.clients['sts'] = Mock()
        self.clients['sts'].get_caller_identity.return_value = {
            'Account': account, 'Arn': f'arn:aws:sts::{account}:assumed-role/fixture/session'}

    def stubbed_ec2(self, stack):
        client = boto3.client('ec2', region_name=REGION, aws_access_key_id='fixture', aws_secret_access_key='fixture')
        self.clients['ec2'] = client
        stubber = stack.enter_context(Stubber(client))
        stubber.add_response('describe_regions', {'Regions': [
            {'RegionName': REGION, 'OptInStatus': 'opt-in-not-required'},
            {'RegionName': 'us-west-2', 'OptInStatus': 'opted-in'}]}, {'AllRegions': True})
        return stubber

    def test_paginated_network_keeps_finding_after_repeated_token_and_other_region_denial(self):
        self.set_identity()
        view = fixture()['regional'][REGION]
        with contextlib.ExitStack() as stack:
            ec2 = self.stubbed_ec2(stack)
            ec2.add_response('describe_vpcs', {'Vpcs': view['vpcs']}, {'MaxResults': 100})
            ec2.add_response('describe_security_groups', {'SecurityGroups': view['groups']}, {'MaxResults': 100})
            ec2.add_response('describe_security_group_rules', {'SecurityGroupRules': [], 'NextToken': 'second'},
                             {'MaxResults': 100})
            ec2.add_response('describe_security_group_rules',
                             {'SecurityGroupRules': view['rules'], 'NextToken': 'second'},
                             {'MaxResults': 100, 'NextToken': 'second'})
            west = boto3.client('ec2', region_name='us-west-2', aws_access_key_id='fixture',
                               aws_secret_access_key='fixture')
            self.clients['ec2', 'us-west-2'] = west
            failed = stack.enter_context(Stubber(west))
            for operation in ('describe_vpcs', 'describe_security_groups', 'describe_security_group_rules'):
                failed.add_client_error(operation, 'AccessDenied', expected_params={'MaxResults': 100})
            _, rows = self.run_audit({'mode': 'scheduled'}, ENABLED_CONTROLS='6.4', AUDIT_MANAGEMENT_PORTS='8443')
            self.assertEqual(rows, {'6.4': 'FAIL'})
            ec2.assert_no_pending_responses()
            failed.assert_no_pending_responses()
        message = self.clients['ses'].send_email.call_args.kwargs['Message']['Body']['Text']['Data']
        for detail in (SG, RULE, 'repeated pagination token', 'AccessDenied', 'us-west-2'):
            self.assertIn(detail, message)

    def test_all_six_can_run_together_and_event_does_not_launch_inventory(self):
        self.set_identity()
        for service in ('ec2', 'cloudfront', 'elbv2', 'apigateway', 'apigatewayv2'):
            self.clients[service] = Mock()
        self.clients['ec2'].describe_regions.return_value = {
            'Regions': [{'RegionName': REGION, 'OptInStatus': 'opt-in-not-required'}]}
        for operation, collection in (('describe_vpcs', 'Vpcs'), ('describe_security_groups', 'SecurityGroups'),
                                      ('describe_security_group_rules', 'SecurityGroupRules'),
                                      ('describe_network_interfaces', 'NetworkInterfaces')):
            getattr(self.clients['ec2'], operation).return_value = {collection: []}
        self.clients['cloudtrail'].describe_trails.return_value = {'trailList': []}
        self.clients['cloudfront'].list_distributions.return_value = {
            'DistributionList': {'IsTruncated': False, 'Quantity': 0}}
        self.clients['elbv2'].describe_load_balancers.return_value = {'LoadBalancers': []}
        self.clients['apigateway'].get_rest_apis.return_value = {'items': []}
        self.clients['apigatewayv2'].get_apis.return_value = {'Items': []}
        reply, rows = self.run_audit({'mode': 'scheduled'}, ENABLED_CONTROLS=CONTROL_IDS,
                                     AUDIT_CLASSIC_ELB='false', AUDIT_TOPIC_ARN='mock-topic')
        self.assertEqual(reply['total'], 6)
        self.assertEqual(rows, {'4.1': 'FAIL', '4.2': 'NOT_VERIFIED', '5.5': 'FAIL', '6.4': 'MANUAL',
                                '6.5': 'MANUAL', '4.10': 'MANUAL'})
        self.clients['sts'].get_caller_identity.assert_called_once()
        self.clients['ec2'].describe_vpcs.assert_called_once_with(MaxResults=100)
        self.clients['ec2'].describe_network_interfaces.assert_called_once_with(MaxResults=100, IncludeManagedResources=True)
        reply, _ = self.run_audit(TRAIL_EVENT, ENABLED_CONTROLS=CONTROL_IDS)
        self.assertEqual(reply, {'status': 'ignored'})
        self.clients['sts'].get_caller_identity.assert_called_once()

    def test_mismatched_caller_creates_error_and_skips_inventory(self):
        self.set_identity()
        _, rows = self.run_audit({'mode': 'scheduled'}, ENABLED_CONTROLS='4.2',
                                 AUDIT_EXPECTED_ACCOUNT='222222222222')
        self.assertEqual(rows, {'4.2': 'ERROR'})
        self.clients['cloudtrail'].describe_trails.assert_not_called()

    def test_home_region_outside_scope_cannot_turn_shadow_into_pass(self):
        from audit_inventory import AuditInventory
        from controls.cis_4_2_cloudtrail_validation import check
        import trail_inventory

        self.set_identity()
        self.clients['ec2'] = Mock()
        self.clients['ec2'].describe_regions.return_value = {'Regions': [
            {'RegionName': REGION, 'OptInStatus': 'opt-in-not-required'},
            {'RegionName': 'us-west-2', 'OptInStatus': 'opted-in'}]}
        arn = TRAIL.replace(REGION, 'us-west-2')
        self.clients['cloudtrail'].describe_trails.return_value = {
            'trailList': [{'TrailARN': arn, 'HomeRegion': 'us-west-2', 'LogFileValidationEnabled': True}]}
        with patch('boto3.client', side_effect=self.client):
            result = check(trail_inventory.collect(AuditInventory(REGION, REGION), {'4.2'}))
        self.assertEqual(result[1], 'ERROR')
        self.assertIn('outside selected scope', result[3])
        self.clients['cloudtrail'].get_trail.assert_not_called()

    def test_large_report_keeps_complete_chunks_and_sends_a_bounded_summary(self):
        import handler

        self.set_identity(account='222222222222')
        evidence = json.dumps({'scope': {'account': OWNER}, 'actual': 'X' * 300000,
                               'coverage_gaps': ['Missing region'], 'findings': [{'reason': 'rule violation'}]})
        stdout = contextlib.redirect_stdout
        from io import StringIO
        stream = StringIO()
        with patch.dict(os.environ, {**ENV, 'ENABLED_CONTROLS': '4.2', 'AUDIT_TOPIC_ARN': 'fixture-topic',
                                    'AUDIT_EXPECTED_ACCOUNT': OWNER}, clear=True), \
                patch('boto3.client', side_effect=self.client), \
                patch('handler.trail_inventory.collect', return_value={}), \
                patch('controls.cis_4_2_cloudtrail_validation.check', return_value=('4.2', 'FAIL', 'account/test', evidence)), \
                stdout(stream):
            handler.handler({'mode': 'scheduled'}, SimpleNamespace(aws_request_id='long-report'))
        messages = [json.loads(line) for line in stream.getvalue().splitlines()]
        chunks = [row for row in messages if row['action'] == 'control_evidence_chunk']
        self.assertEqual(''.join(row['evidence'] for row in chunks), evidence)
        message = self.clients['sns'].publish.call_args.kwargs['Message']
        self.assertLess(len(message.encode('utf-8')), 256 * 1024)
        self.assertIn('long-report', message)
        self.assertIn('rule violation', message)


class PackageTests(unittest.TestCase):
    def test_production_zip_can_import_handler_and_all_six_controls(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'audit.zip'
            build = subprocess.run([sys.executable, '-B', str(ROOT / 'scripts/build_lambda_zip.py'),
                                    '--target', 'audit', '--output', str(path)],
                                   capture_output=True, text=True, timeout=20)
            self.assertEqual(build.returncode, 0, build.stderr)
            with ZipFile(path) as archive:
                names = archive.namelist()
                self.assertIn('handler.py', names)
                self.assertIn('reporting/runtime.py', names)
                self.assertIn('controls/cis_6_5_default_security_groups.py', names)
                self.assertTrue(all('\\' not in name and name.endswith('.py') for name in names))
            code = ('import os, sys; os.environ["REPORT_UPLOAD_ENABLED"] = sys.argv[3]; '
                    'sys.path[:0] = sys.argv[1:3]; import handler, reporting.runtime; '
                    'assert handler.__file__.startswith(sys.argv[1]); '
                    'assert reporting.runtime.__file__.startswith(sys.argv[1]); '
                    'print(",".join(sorted(m.CONTROL_ID for checks in handler.GROUPS.values() for m in checks)))')
            sdk = str(Path(boto3.__file__).resolve().parents[1])
            for enabled in ('false', 'true'):
                result = subprocess.run([sys.executable, '-I', '-B', '-c', code, str(path), sdk, enabled],
                                        check=True, text=True, capture_output=True, cwd=directory, timeout=20)
                self.assertTrue(set(CONTROL_IDS.split(',')) <= set(result.stdout.strip().split(',')))
