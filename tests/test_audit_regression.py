import contextlib
import io
import json
import os
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lambda' / 'audit'))

import handler


TRAIL = 'arn:aws:cloudtrail:us-east-1:111111111111:trail/test-trail'
RDS_EVENT = {'source': 'aws.rds', 'detail-type': 'RDS DB Instance Event',
             'detail': {'SourceIdentifier': 'test-db'}}
TRAIL_EVENT = {'source': 'aws.cloudtrail', 'detail-type': 'AWS API Call via CloudTrail',
               'detail': {'eventSource': 'cloudtrail.amazonaws.com', 'eventName': 'UpdateTrail',
                          'requestParameters': {'name': 'test-trail'}}}
ENV = {'AWS_REGION': 'us-east-1', 'DB_ID': 'test-db', 'TRAIL_ARN': TRAIL,
       'SENDER': 'audit@example.invalid', 'RECIPIENT': 'test@example.invalid'}


class AuditFixture:
    def setUp(self):
        self.clients = {service: Mock() for service in ('rds', 'cloudtrail', 'kms', 'sns', 'ses')}
        self.clients['rds'].describe_db_instances.return_value = {'DBInstances': [
            {'DBInstanceIdentifier': 'test-db', 'StorageEncrypted': True, 'AutoMinorVersionUpgrade': False}]}
        self.clients['cloudtrail'].get_trail.return_value = {'Trail': {'TrailARN': TRAIL}}
        self.clients['sns'].publish.return_value = {'MessageId': 'sns-mock'}
        self.clients['ses'].send_email.return_value = {'MessageId': 'ses-mock'}

    def run_audit(self, event, **settings):
        stdout = io.StringIO()
        with patch.dict(os.environ, {**ENV, **settings}, clear=True), \
                patch('boto3.client', side_effect=self.client), \
                contextlib.redirect_stdout(stdout):
            reply = handler.handler(event, SimpleNamespace(aws_request_id='test-request'))
        logs = list(map(json.loads, stdout.getvalue().splitlines()))
        return reply, {log['control']: log['status'] for log in logs if log['action'] == 'control_result'}

    def client(self, service, **kwargs):
        regional_key = (service, kwargs.get('region_name'))
        return self.clients[regional_key] if regional_key in self.clients else self.clients[service]


class AuditRegression(AuditFixture, unittest.TestCase):
    def test_schedule_uses_default_controls_and_sns_summary(self):
        reply, rows = self.run_audit({'mode': 'scheduled'}, AUDIT_TOPIC_ARN='mock-topic')
        self.assertEqual(reply, {'sns_message_id': 'sns-mock', 'total': 3})
        self.assertEqual(rows, {'3.2.1': 'PASS', '3.2.2': 'FAIL', '4.5': 'FAIL'})
        self.clients['rds'].describe_db_instances.assert_called_once_with(DBInstanceIdentifier='test-db')
        message = self.clients['sns'].publish.call_args.kwargs['Message']
        self.assertIn('PASS: 1 | FAIL: 2 | ERROR: 0 | MANUAL: 0', message)
        self.assertIn('KmsKeyId is empty.', message)
        self.assertNotIn('[PASS]', message)

    def test_rds_event_honors_enabled_controls_and_uses_ses(self):
        reply, rows = self.run_audit(RDS_EVENT, ENABLED_CONTROLS='3.2.2, 4.5')
        self.assertEqual(reply, {'ses_message_id': 'ses-mock', 'total': 1})
        self.assertEqual(rows, {'3.2.2': 'FAIL'})
        self.clients['cloudtrail'].get_trail.assert_not_called()
        message = self.clients['ses'].send_email.call_args.kwargs['Message']['Body']['Text']['Data']
        self.assertIn('AutoMinorVersionUpgrade=False', message)

    def test_cloudtrail_event_checks_kms_and_ignores_rds(self):
        self.clients['cloudtrail'].get_trail.return_value['Trail']['KmsKeyId'] = 'fixture-key'
        self.clients['kms'].describe_key.return_value = {'KeyMetadata': {'KeyManager': 'CUSTOMER'}}
        _, rows = self.run_audit(TRAIL_EVENT)
        self.assertEqual(rows, {'4.5': 'PASS'})
        self.clients['rds'].describe_db_instances.assert_not_called()
        self.clients['kms'].describe_key.assert_called_once_with(KeyId='fixture-key')

    def test_foreign_rds_target_and_failed_cloudtrail_event_are_ignored(self):
        for event in ({**RDS_EVENT, 'detail': {'SourceIdentifier': 'other-db'}},
                      {**TRAIL_EVENT, 'detail': {**TRAIL_EVENT['detail'], 'errorCode': 'AccessDenied'}}):
            with self.subTest(event=event['source']):
                self.assertEqual(self.run_audit(event), ({'status': 'ignored'}, {}))
        self.clients['ses'].send_email.assert_not_called()
