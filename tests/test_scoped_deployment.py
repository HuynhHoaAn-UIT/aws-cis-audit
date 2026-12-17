import copy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from uuid import uuid4
from zipfile import ZipFile

from test_scoped_remediation import ACCOUNT, EGRESS_RULE, GROUP, GROUP_ARN, IPV6_RULE, REGION, ROOT, TRAIL
from test_scoped_remediation import ScopedFixture, network, request, rule, trail


WRITER = f'arn:aws:iam::{ACCOUNT}:role/nt542/writer'
ROUTER = f'arn:aws:iam::{ACCOUNT}:role/nt542/observer'
REVOKE_IN = 'ec2:RevokeSecurityGroupIngress'
REVOKE_OUT = 'ec2:RevokeSecurityGroupEgress'
UPDATE = 'cloudtrail:UpdateTrail'
TEMPLATE = ROOT / 'lambda/nt542-scoped-remediation.json'
SCRIPT = ROOT / 'scripts/New-Nt542ScopedDeployment.ps1'


def aws_event(control='4.2', *, api=None):
    service = 'cloudtrail' if control == '4.2' else 'ec2'
    return {
        'source': f'aws.{service}', 'detail-type': 'AWS API Call via CloudTrail', 'id': str(uuid4()),
        'account': ACCOUNT, 'region': REGION, 'detail': {
            'eventSource': f'{service}.amazonaws.com',
            'eventName': api or ('UpdateTrail' if control == '4.2' else 'AuthorizeSecurityGroupIngress'),
            'eventID': str(uuid4()), 'eventTime': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'awsRegion': REGION, 'recipientAccountId': ACCOUNT, 'readOnly': False,
            'requestParameters': {'name': 'test-trail'} if control == '4.2' else {'groupId': GROUP},
            'userIdentity': {'type': 'IAMUser', 'arn': f'arn:aws:iam::{ACCOUNT}:user/fixture'},
        },
    }


def routing_env(control, mode='audit-only', enabled='true'):
    return {'REMEDIATION_CONTROL_ID': control, 'REMEDIATION_EVENTS_ENABLED': enabled,
            'REMEDIATION_EVENT_IGNORED_ROLES': f'{ROUTER},{WRITER}', 'REMEDIATION_MODE': mode}


class RoutedEventTests(ScopedFixture):
    def test_cloudtrail_event_reads_fresh_arn_and_warm_duplicate_uses_no_aws(self):
        event = aws_event()
        event['detail']['requestParameters']['enableLogFileValidation'] = True
        options = routing_env('4.2')
        result = self.invoke(event, **options)
        self.assertEqual(result['status'], 'NOOP')
        self.assertEqual(result['resource_arn'], TRAIL)
        self.assertEqual(result['finding']['status'], 'FAIL')
        self.assertEqual(result['notification']['status'], 'NOT_ATTEMPTED')
        duplicate = copy.deepcopy(event)
        duplicate['id'] = str(uuid4())
        self.assertEqual(self.invoke(duplicate, **options)['error'], 'Duplicate CloudTrail event')
        self.clients['cloudtrail'].get_trail.assert_called_once_with(Name=TRAIL)
        self.clients['cloudtrail'].update_trail.assert_not_called()
        self.clients['sts'].get_caller_identity.assert_called_once()

    def test_ec2_event_uses_configured_control_and_reads_live_rules(self):
        ipv6 = rule(IPV6_RULE, 'CidrIpv6', '::/0')
        out = rule(EGRESS_RULE, 'CidrIpv4', '0.0.0.0/0', egress=True)
        self.set_network(network([ipv6, out]), network([ipv6, out], name='default'))
        for control, planned in [('6.4', [IPV6_RULE]), ('6.5', [IPV6_RULE, EGRESS_RULE])]:
            with self.subTest(control=control):
                event = aws_event(control, api='ModifySecurityGroupRules')
                result = self.invoke(event, **routing_env(control, 'dry-run'))
                self.assertEqual(result['status'], 'PLANNED')
                self.assertEqual(result['finding']['rule_ids'], sorted(planned))
                self.assertEqual(result['resource_arn'], GROUP_ARN)
        self.clients['ec2'].revoke_security_group_ingress.assert_not_called()
        self.clients['ec2'].revoke_security_group_egress.assert_not_called()

    def test_routed_event_is_rejected_in_writer_and_when_disabled(self):
        event = aws_event()
        for options in (routing_env('4.2', 'remediate'), routing_env('4.2', enabled='false')):
            with self.subTest(options=options):
                self.assertEqual(self.invoke(event, **options)['status'], 'BLOCKED')
        self.clients['sts'].get_caller_identity.assert_not_called()
        self.clients['cloudtrail'].update_trail.assert_not_called()

    def test_writer_can_only_receive_its_configured_direct_control(self):
        options = routing_env('4.2', 'remediate', enabled='false')
        self.assertEqual(self.invoke(request('6.5'), **options)['status'], 'BLOCKED')
        self.clients['cloudtrail'].get_trail.side_effect = [trail(), trail(), trail(True)]
        self.assertEqual(self.invoke(request('4.2'), **options)['status'], 'REMEDIATED')
        self.clients['ec2'].describe_security_groups.assert_not_called()
        self.clients['cloudtrail'].update_trail.assert_called_once()

    def test_stale_future_self_generated_and_revoke_events_are_ignored(self):
        stale, future, own, fallback = (aws_event() for _ in range(4))
        stale['detail']['eventTime'] = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        future['detail']['eventTime'] = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        own['detail']['userIdentity'] = {'type': 'AssumedRole',
            'arn': f'arn:aws:sts::{ACCOUNT}:assumed-role/writer/session',
            'sessionContext': {'sessionIssuer': {'arn': WRITER}}}
        fallback['detail']['userIdentity'] = {'type': 'AssumedRole',
            'arn': f'arn:aws:sts::{ACCOUNT}:assumed-role/observer/session'}
        for event in (stale, future, own, fallback):
            with self.subTest(event=event):
                self.assertEqual(self.invoke(event, **routing_env('4.2'))['status'], 'BLOCKED')
        revoke = aws_event('6.5', api='RevokeSecurityGroupEgress')
        self.assertEqual(self.invoke(revoke, **routing_env('6.5'))['status'], 'BLOCKED')
        self.clients['sts'].get_caller_identity.assert_not_called()

    def test_create_trail_uses_consistent_name_and_response_target(self):
        event = aws_event(api='CreateTrail')
        event['detail']['responseElements'] = {'trailARN': TRAIL}
        self.clients['cloudtrail'].get_trail.return_value = trail(True)
        self.assertEqual(self.invoke(event, **routing_env('4.2'))['finding']['status'], 'PASS')
        self.clients['cloudtrail'].get_trail.assert_called_once_with(Name=TRAIL)

    def test_optional_cloudtrail_fields_may_be_absent_but_contradictions_are_rejected(self):
        event = aws_event()
        del event['detail']['recipientAccountId']
        del event['detail']['readOnly']
        self.assertEqual(self.invoke(event, **routing_env('4.2'))['resource_arn'], TRAIL)
        self.clients['cloudtrail'].get_trail.assert_called_once_with(Name=TRAIL)

    def test_malformed_failed_wrong_scope_and_ambiguous_targets_are_blocked(self):
        cases = []
        for key, value in [('eventID', 'bad-id'), ('eventTime', '2026-12-12'), ('awsRegion', 'us-west-2'),
                           ('recipientAccountId', '222222222222'), ('errorCode', 'AccessDenied'),
                           ('requestParameters', ['not-a-dict']), ('readOnly', True),
                           ('responseElements', {'trailARN': TRAIL.replace('test-trail', 'other-trail')})]:
            event = aws_event()
            event['detail'][key] = value
            cases.append(event)
        other = aws_event()
        other['detail']['requestParameters']['name'] = 'different-trail'
        cases.append(other)
        for event in cases:
            with self.subTest(event=event):
                self.assertEqual(self.invoke(event, **routing_env('4.2'))['status'], 'BLOCKED')
        missing_group = aws_event('6.5')
        missing_group['detail']['requestParameters'] = {'vpcId': 'vpc-not-a-target'}
        self.assertEqual(self.invoke(missing_group, **routing_env('6.5'))['status'], 'BLOCKED')
        egress = aws_event('6.4', api='AuthorizeSecurityGroupEgress')
        self.assertEqual(self.invoke(egress, **routing_env('6.4'))['status'], 'BLOCKED')
        self.clients['sts'].get_caller_identity.assert_not_called()


OMIT = object()


class TemplateView:
    """Resolve the intrinsic expressions used by this template for offline assertions."""
    def __init__(self, **parameters):
        self.template = json.loads(TEMPLATE.read_text(encoding='utf-8'))
        self.parameters = {key: value['Default'] for key, value in self.template['Parameters'].items()
                           if 'Default' in value}
        target = {'TrailName': 'test-trail'} if parameters.get('ControlId', '4.2') == '4.2' else {'SecurityGroupId': GROUP}
        self.parameters.update({'AWS::Region': REGION, 'AWS::AccountId': ACCOUNT, 'AWS::Partition': 'aws',
                                'AWS::NoValue': OMIT, 'FunctionName': 'fixture-function',
                                'ArtifactBucket': 'fixture-bucket', 'ArtifactKey': 'fixture.zip',
                                **target, **parameters})

    def condition(self, name):
        return self.resolve(self.template['Conditions'][name])

    def resources(self):
        return {key: {**value, 'Properties': self.resolve(value['Properties'])}
                for key, value in self.template['Resources'].items()
                if 'Condition' not in value or self.condition(value['Condition'])}

    def rejected_rules(self):
        return {name for name, rule in self.template['Rules'].items()
                if self.resolve(rule.get('RuleCondition', True))
                and any(not self.resolve(item['Assert']) for item in rule['Assertions'])}

    def resolve(self, value):
        if isinstance(value, list):
            return [item for raw in value if (item := self.resolve(raw)) is not OMIT]
        if not isinstance(value, dict):
            return value
        if 'Ref' in value:
            key = value['Ref']
            return self.parameters.get(key, key)
        if set(value) == {'Condition'}:
            return self.condition(value['Condition'])
        if 'Fn::If' in value:
            condition, yes, no = value['Fn::If']
            return self.resolve(yes if self.condition(condition) else no)
        if 'Fn::Equals' in value:
            left, right = self.resolve(value['Fn::Equals'])
            return left == right
        if 'Fn::Not' in value:
            return not self.resolve(value['Fn::Not'])[0]
        if 'Fn::And' in value:
            return all(self.resolve(value['Fn::And']))
        if 'Fn::Or' in value:
            return any(self.resolve(value['Fn::Or']))
        if 'Fn::Join' in value:
            delimiter, parts = value['Fn::Join']
            return delimiter.join(self.resolve(parts))
        if 'Fn::GetAtt' in value:
            name, attr = value['Fn::GetAtt']
            return f'{name}.{attr}'
        if 'Fn::Sub' in value:
            import re
            return re.sub(r'\$\{([^}]+)\}', lambda match: str(self.parameters.get(match[1], match[1])), value['Fn::Sub'])
        return {key: item for key, raw in value.items() if (item := self.resolve(raw)) is not OMIT}


class DeploymentTemplateTests(unittest.TestCase):
    def test_default_stack_reads_and_has_no_event_invocation(self):
        resources = TemplateView().resources()
        self.assertNotIn('EventRule', resources)
        self.assertNotIn('EventPermission', resources)
        variables = resources['Function']['Properties']['Environment']['Variables']
        self.assertEqual(variables['REMEDIATION_MODE'], 'audit-only')
        self.assertEqual(variables['REMEDIATION_EVENTS_ENABLED'], 'false')
        self.assertEqual(TemplateView().rejected_rules(), set())

    def test_parameter_assumptions_reject_mixed_targets_and_event_driven_writers(self):
        self.assertEqual(TemplateView(SecurityGroupId=GROUP).rejected_rules(), {'ExactlyOneTarget'})
        writer = TemplateView(ControlId='6.4', ExecutionMode='remediate', EnableAuditEvents='true')
        self.assertEqual(writer.rejected_rules(), {'ReadOnlyEventRouting', 'ReviewIpv6BeforeWrites'})
        reviewed = TemplateView(ControlId='6.4', ExecutionMode='remediate',
                                ManagementPathReviewed='true', ManagementPorts='22,3389')
        self.assertEqual(reviewed.rejected_rules(), set())
        self.assertIn('NotificationChannel', TemplateView(Sender='fixture@example.invalid').rejected_rules())

    def test_each_policy_mode_and_scope_enforces_its_actual_api_allowlist(self):
        ec2_reads = {'ec2:DescribeSecurityGroups', 'ec2:DescribeSecurityGroupRules',
                     'ec2:DescribeNetworkInterfaces', 'ec2:DescribeVpcs'}
        for control, resource, expected, reads in (
            ('4.2', TRAIL, {UPDATE}, {'cloudtrail:GetTrail'}),
            ('6.4', GROUP_ARN, {REVOKE_IN}, ec2_reads),
            ('6.5', GROUP_ARN, {REVOKE_IN, REVOKE_OUT}, ec2_reads),
        ):
            for mode in ('audit-only', 'dry-run', 'remediate'):
                with self.subTest(control=control, mode=mode):
                    resources = TemplateView(ControlId=control, ExecutionMode=mode, EnableAuditEvents='true').resources()
                    statements = [statement for policy in resources['Role']['Properties']['Policies']
                                  for statement in policy['PolicyDocument']['Statement']]
                    items = {action: statement['Resource'] for statement in statements
                             for action in ([statement['Action']] if isinstance(statement['Action'], str) else statement['Action'])}
                    self.assertEqual(set(items) & {UPDATE, REVOKE_IN, REVOKE_OUT},
                                     expected if mode == 'remediate' else set())
                    permitted = reads | {'logs:CreateLogStream', 'logs:PutLogEvents'}
                    self.assertEqual(set(items), permitted | (expected if mode == 'remediate' else set()))
                    self.assertTrue(all(items[action] == resource for action in expected if action in items))
                    if mode == 'remediate':
                        self.assertNotIn('EventRule', resources)
                        self.assertNotIn('EventPermission', resources)
                        self.assertEqual(resources['Function']['Properties']['ReservedConcurrentExecutions'], 1)

    def test_notification_is_scoped_and_separate_from_config_write(self):
        base = ('Role', 'Properties', 'Policies')
        scenarios = (
            ({'TopicName': 'fixture-topic'}, 'sns:Publish', f'arn:aws:sns:{REGION}:{ACCOUNT}:fixture-topic'),
            ({'Sender': 'audit@example.invalid', 'Recipient': 'review@example.invalid'},
             'ses:SendEmail', f'arn:aws:ses:{REGION}:{ACCOUNT}:identity/audit@example.invalid'),
        )
        for params, action, resource in scenarios:
            with self.subTest(action=action):
                current = TemplateView(ExecutionMode='dry-run', **params).resources()
                for key in base:
                    current = current[key]
                statements = current[0]['PolicyDocument']['Statement']
                selected = next(row for row in statements if row['Action'] == action)
                self.assertEqual(selected['Resource'], resource)
                self.assertTrue(all(row['Action'] != UPDATE for row in statements))

    def test_routing_pattern_and_permission_pin_account_target_and_rule(self):
        picks = [('4.2', 'aws.cloudtrail', 'name', 'test-trail', {'CreateTrail', 'UpdateTrail'}),
                 ('6.4', 'aws.ec2', 'groupId', GROUP, {'AuthorizeSecurityGroupIngress', 'ModifySecurityGroupRules'}),
                 ('6.5', 'aws.ec2', 'groupId', GROUP, {'AuthorizeSecurityGroupIngress',
                                                     'AuthorizeSecurityGroupEgress', 'ModifySecurityGroupRules'})]
        for control, source, key, value, apis in picks:
            with self.subTest(control=control):
                resources = TemplateView(ControlId=control, EnableAuditEvents='true').resources()
                pattern = resources['EventRule']['Properties']['EventPattern']
                self.assertEqual(pattern['source'], [source])
                self.assertEqual(pattern['account'], [ACCOUNT])
                self.assertEqual(pattern['region'], [REGION])
                self.assertIn(value, pattern['detail']['requestParameters'][key])
                self.assertEqual(set(pattern['detail']['eventName']), apis)
                self.assertEqual(pattern['detail']['errorCode'], [{'exists': False}])
                permission = resources['EventPermission']['Properties']
                self.assertEqual(permission['SourceArn'], 'EventRule.Arn')
                self.assertEqual(permission['FunctionName'], 'Function.Arn')
                self.assertEqual(permission['Principal'], 'events.amazonaws.com')


class DeploymentPackageTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('powershell') or shutil.which('pwsh'), 'PowerShell required')
    def test_offline_deployment_config_builds_hashed_production_zip(self):
        shell = shutil.which('powershell') or shutil.which('pwsh')
        flags = ['-NoProfile', '-ExecutionPolicy', 'RemoteSigned'] if os.name == 'nt' else ['-NoProfile']
        sample = ROOT / 'examples/scoped-remediation-6-5-dry-run.json'
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'out'
            build = subprocess.run([shell, *flags, '-File', str(SCRIPT), '-Configuration', str(sample),
                                    '-OutputDirectory', str(output)], text=True, capture_output=True, timeout=30)
            self.assertEqual(build.returncode, 0, build.stderr)
            manifest = json.loads((output / 'deployment-manifest.json').read_text(encoding='utf-8-sig'))
            params = {item['ParameterKey']: item['ParameterValue'] for item in
                      json.loads((output / 'parameters.json').read_text(encoding='utf-8-sig'))}
            from hashlib import sha256
            archive = output / 'remediation.zip'
            self.assertEqual(manifest['sha256'], sha256(archive.read_bytes()).hexdigest())
            self.assertIn(manifest['sha256'], params['ArtifactKey'])
            self.assertEqual(params['ExecutionMode'], 'dry-run')
            self.assertEqual(params['EnableAuditEvents'], 'false')
            with ZipFile(archive) as bundle:
                self.assertIn('event_adapter.py', bundle.namelist())
            cmd = ('import sys; sys.path.insert(0, sys.argv[1]); import scoped_handler, event_adapter; '
                   'print(",".join(scoped_handler.FIXES))')
            check = subprocess.run([sys.executable, '-B', '-c', cmd, str(archive)], check=True,
                                   capture_output=True, text=True, cwd=directory, timeout=20)
            self.assertEqual(check.stdout.strip(), '4.2,6.4,6.5')
            config = json.loads(sample.read_text(encoding='utf-8'))
            config.update(ExecutionMode='remediate', EnableAuditEvents='true')
            invalid = Path(directory) / 'invalid.json'
            invalid.write_text(json.dumps(config), encoding='utf-8')
            rejected = subprocess.run([shell, *flags, '-File', str(SCRIPT), '-Configuration', str(invalid),
                                       '-OutputDirectory', str(output / 'rejected')], text=True,
                                      capture_output=True, timeout=20)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn('read-only', rejected.stderr)
            self.assertFalse((output / 'rejected').exists())
