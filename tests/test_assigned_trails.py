from contextlib import ExitStack
import json
import unittest

import boto3
from botocore.stub import Stubber

from test_audit_regression import AuditFixture, TRAIL


class ScheduledTrailTests(AuditFixture, unittest.TestCase):
    def test_single_home_read_serves_both_controls(self):
        with ExitStack() as stack:
            stubbers = []
            for service, region in (('sts', 'us-east-1'), ('ec2', 'us-east-1'),
                                    ('cloudtrail', 'us-east-1'), ('cloudtrail', 'us-west-2')):
                client = boto3.client(service, region_name=region, aws_access_key_id='fixture',
                                      aws_secret_access_key='fixture')
                self.clients[service, region] = client
                stubber = stack.enter_context(Stubber(client))
                stubbers.append(stubber)
                if service == 'sts':
                    stubber.add_response('get_caller_identity', {'UserId': 'fixture', 'Account': '111111111111',
                        'Arn': 'arn:aws:sts::111111111111:assumed-role/fixture/session'}, {})
                elif service == 'ec2':
                    stubber.add_response('describe_regions', {'Regions': [
                        {'RegionName': 'us-east-1', 'OptInStatus': 'opt-in-not-required'},
                        {'RegionName': 'us-west-2', 'OptInStatus': 'opted-in'},
                        {'RegionName': 'af-south-1', 'OptInStatus': 'not-opted-in'}]}, {'AllRegions': True})
                else:
                    trail = {'TrailARN': TRAIL, 'HomeRegion': 'us-east-1', 'IsOrganizationTrail': False,
                             'IsMultiRegionTrail': True, 'IncludeGlobalServiceEvents': True,
                             'LogFileValidationEnabled': True, 'S3BucketName': 'fixture-bucket'}
                    stubber.add_response('describe_trails', {'trailList': [trail]}, {'includeShadowTrails': True})
                    if region == 'us-east-1':
                        stubber.add_response('get_trail', {'Trail': trail}, {'Name': TRAIL})
                        stubber.add_response('get_trail_status', {'IsLogging': True}, {'Name': TRAIL})
                        stubber.add_response('get_event_selectors', {'TrailARN': TRAIL, 'EventSelectors': [
                            {'ReadWriteType': 'All', 'IncludeManagementEvents': True}]}, {'TrailName': TRAIL})
            _, rows = self.run_audit({'mode': 'scheduled'}, ENABLED_CONTROLS='4.1,4.2')
            self.assertEqual(rows, {'4.1': 'MANUAL', '4.2': 'PASS'})
            for stubber in stubbers:
                stubber.assert_no_pending_responses()
            message = self.clients['ses'].send_email.call_args.kwargs['Message']['Body']['Text']['Data']
            self.assertIn('us-west-2', message)


class TrailEvaluationTests(unittest.TestCase):
    def test_4_1_rejects_read_only_and_reports_home_region_evidence(self):
        from controls.cis_4_1_cloudtrail_regions import check

        item = {'trail': {'HomeRegion': 'us-east-1', 'IsMultiRegionTrail': True, 'IncludeGlobalServiceEvents': True},
                'seen_regions': ['us-east-1'], 'detail_gaps': [], 'status': {'IsLogging': True},
                'selectors': {'EventSelectors': [{'ReadWriteType': 'ReadOnly', 'IncludeManagementEvents': True}]}}
        snapshot = {'scope': {'account': '111111111111', 'regions': ['us-east-1']}, 'gaps': [], 'trails': {TRAIL: item}}
        result = check(snapshot)
        self.assertEqual(result[1], 'FAIL')
        self.assertEqual(json.loads(result[3])['actual']['trails'][0]['region'], 'us-east-1')
        item['selectors'] = {'AdvancedEventSelectors': [
            {'FieldSelectors': [{'Field': 'eventCategory', 'Equals': ['Management']}]}]}
        self.assertEqual(check(snapshot)[1], 'MANUAL')

    def test_confirmed_false_is_kept_when_another_region_is_denied(self):
        from controls import cis_4_2_cloudtrail_validation as control

        result = control.check({'scope': {'account': '111111111111', 'regions': ['us-east-1', 'us-west-2']},
            'gaps': ['us-west-2 CloudTrail DescribeTrails: AccessDenied'], 'trails': {
                TRAIL: {'trail': {'HomeRegion': 'us-east-1', 'LogFileValidationEnabled': False},
                        'seen_regions': ['us-east-1']}}})
        self.assertEqual(result[:2], ('4.2', 'FAIL'))
        evidence = json.loads(result[3])
        self.assertEqual(evidence['findings'][0]['resource'], TRAIL)
        self.assertIn('AccessDenied', evidence['coverage_gaps'][0])

    def test_invalid_flag_and_empty_inventory_have_distinct_results(self):
        from controls import cis_4_2_cloudtrail_validation as control

        resource = {'scope': {'regions': ['us-east-1']}, 'gaps': [], 'trails': {}}
        # CIS v7.1.0 p170 checks the flag on each existing trail.
        _, status, _, evidence = control.check(resource)
        self.assertEqual(status, 'NOT_VERIFIED')
        self.assertEqual(json.loads(evidence)['actual']['applicability'], 'not_applicable')
        resource['gaps'] = ['us-east-1 CloudTrail DescribeTrails: AccessDenied']
        _, status, _, evidence = control.check(resource)
        self.assertEqual(status, 'ERROR')
        self.assertIn('AccessDenied', json.loads(evidence)['coverage_gaps'][0])
        self.assertEqual(json.loads(evidence)['actual']['applicability'], 'unknown')
        resource['gaps'] = []
        resource['trails'][TRAIL] = {'trail': {'HomeRegion': 'us-east-1', 'LogFileValidationEnabled': 'true'}}
        self.assertEqual(control.check(resource)[1], 'ERROR')
