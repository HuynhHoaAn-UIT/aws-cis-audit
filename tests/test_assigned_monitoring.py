import json
import unittest
from unittest.mock import Mock, patch

from test_audit_regression import AuditFixture, TRAIL


class MonitoringTests(unittest.TestCase):
    def resource(self):
        topic = 'arn:aws:sns:us-east-1:111111111111:fixture'
        log = 'arn:aws:logs:us-east-1:111111111111:log-group:fixture'
        events = ('CreateTrail', 'UpdateTrail', 'DeleteTrail', 'StartLogging', 'StopLogging')
        pattern = '{ ' + ' || '.join('($.eventName = "' + event + '")' for event in events) + ' }'
        return {
            'scope': {'account': '111111111111', 'partition': 'aws', 'regions': ['us-east-1']},
            'gaps': [], 'trails': {TRAIL: {'trail': {
                'HomeRegion': 'us-east-1', 'IsMultiRegionTrail': True, 'IncludeGlobalServiceEvents': True,
                'CloudWatchLogsLogGroupArn': log}, 'seen_regions': ['us-east-1'], 'detail_gaps': [],
                'status': {'IsLogging': True},
                'selectors': {'EventSelectors': [{'ReadWriteType': 'All', 'IncludeManagementEvents': True}]}}},
            'monitoring': {log: {
                'groups': [{'logGroupName': 'fixture', 'logGroupArn': log}],
                'filters': [{'filterName': 'changes', 'filterPattern': pattern, 'logGroupName': 'fixture',
                             'metricTransformations': [{'metricNamespace': 'fixture', 'metricName': 'Changes',
                                                        'metricValue': '1', 'dimensions': {'Kind': 'trail'}}]}],
                'alarms': [{'AlarmName': 'changes', 'Namespace': 'fixture', 'MetricName': 'Changes',
                            'Dimensions': [{'Name': 'Kind', 'Value': 'trail'}], 'ActionsEnabled': True,
                            'Statistic': 'Sum', 'Period': 300, 'EvaluationPeriods': 1, 'Threshold': 1,
                            'ComparisonOperator': 'GreaterThanOrEqualToThreshold', 'AlarmActions': [topic]}],
                'topics': {topic: {'exists': True, 'subscriptions': [{'SubscriptionArn': topic + ':confirmed'}]}},
                'gaps': []}},
        }

    def test_confirmed_native_chain_stays_pending_manual_review(self):
        from controls.cis_5_5_cloudtrail_changes import check

        status, evidence = check(self.resource())[1::2]
        self.assertEqual(status, 'MANUAL')
        self.assertEqual(json.loads(evidence)['actual']['linked_native_paths'], 1)

    def test_broader_filter_and_linked_alarm_outside_remediation_example(self):
        from controls.cis_5_5_cloudtrail_changes import check
        from cloudtrail_monitoring import collect
        from audit_inventory import AuditInventory

        resource = self.resource()
        resource['trails'][TRAIL]['trail']['IncludeGlobalServiceEvents'] = False
        pipeline = next(iter(resource['monitoring'].values()))
        metric_filter = pipeline['filters'][0]
        metric_filter['filterPattern'] = metric_filter['filterPattern'][:-1] + '|| ($.eventName = PutEventSelectors) }'
        metric_filter['metricTransformations'][0]['metricValue'] = '2'
        pipeline['alarms'][0].update(Statistic='Maximum', Period=60, Threshold=2, EvaluationPeriods=2)
        inventory = Mock(spec=AuditInventory, scope=resource['scope'])
        responses = {
            'describe_log_groups': pipeline['groups'], 'describe_metric_filters': pipeline['filters'],
            'describe_alarms': pipeline['alarms'],
            'list_subscriptions_by_topic': next(iter(pipeline['topics'].values()))['subscriptions'],
        }
        inventory.pages.side_effect = lambda gaps, service, operation, *args, **params: responses[operation]
        inventory.read.side_effect = lambda gaps, service, operation, region, **params: {'Attributes': params}
        resource['monitoring'] = collect(inventory, resource['trails'])
        result = check(resource)
        self.assertEqual(result[1], 'MANUAL')
        self.assertEqual(json.loads(result[3])['actual']['linked_native_paths'], 1)

    def test_dimensions_actions_and_pending_subscription_uncouple_pipeline(self):
        from controls.cis_5_5_cloudtrail_changes import check

        for problem in ('dimension', 'actions', 'subscription'):
            with self.subTest(problem=problem):
                resource = self.resource()
                pipeline = next(iter(resource['monitoring'].values()))
                if problem == 'dimension':
                    pipeline['alarms'][0]['Dimensions'][0]['Value'] = 'different'
                if problem == 'actions':
                    pipeline['alarms'][0]['ActionsEnabled'] = False
                if problem == 'subscription':
                    next(iter(pipeline['topics'].values()))['subscriptions'][0]['SubscriptionArn'] = 'PendingConfirmation'
                self.assertEqual(check(resource)[1], 'FAIL')

    def test_linked_path_with_delivery_error_and_unreachable_filter_only_threshold(self):
        from controls.cis_5_5_cloudtrail_changes import check

        resource = self.resource()
        resource['trails'][TRAIL]['status']['LatestCloudWatchLogsDeliveryError'] = 'fixture delivery denied'
        pipeline = next(iter(resource['monitoring'].values()))
        alarm = pipeline['alarms'][0]
        alarm.update(Statistic='Maximum', Threshold=3, ComparisonOperator='GreaterThanThreshold')
        result = check(resource)
        evidence = json.loads(result[3])['actual']
        self.assertEqual(result[1], 'MANUAL')
        self.assertNotIn('verified_native_paths', evidence)
        self.assertEqual(evidence['linked_native_paths'], 1)
        self.assertEqual(evidence['notification_delivery'], 'pending reviewer')
        trail = evidence['trails'][0]
        self.assertTrue(trail['cloudwatch_delivery_error_reported'])
        self.assertTrue(trail['delivery_requires_review'])
        metric = trail['metrics'][0]
        self.assertEqual(metric['metric_value'], '1')
        detail = metric['alarms'][0]
        self.assertEqual(detail['trigger_assessment'], 'unreachable_on_filter_values')
        self.assertEqual(detail['trigger_configuration']['Threshold'], 3)
        for statistic, default in (('Sum', 0), ('Maximum', 4)):
            with self.subTest(statistic=statistic, default=default):
                alarm['Statistic'] = statistic
                pipeline['filters'][0]['metricTransformations'][0]['defaultValue'] = default
                detail = json.loads(check(resource)[3])['actual']['trails'][0]['metrics'][0]['alarms'][0]
                self.assertEqual(detail['trigger_assessment'], 'requires_manual_review')

    def test_custom_filter_is_manual_and_a_denied_read_is_error(self):
        from controls.cis_5_5_cloudtrail_changes import check

        resource = self.resource()
        pipeline = next(iter(resource['monitoring'].values()))
        pipeline['filters'][0]['filterPattern'] = '{ ($.eventName = CreateTrail) && ($.eventName = StopLogging) }'
        self.assertEqual(check(resource)[1], 'MANUAL')
        pipeline['gaps'].append('describe_metric_filters: AccessDeniedException')
        self.assertEqual(check(resource)[1], 'ERROR')


class MonitoringCollectorTests(AuditFixture, unittest.TestCase):
    def test_native_collector_follows_subscriber_pagination_and_checks_dimensions(self):
        from audit_inventory import AuditInventory
        from cloudtrail_monitoring import collect
        from controls.cis_5_5_cloudtrail_changes import check

        resource = MonitoringTests().resource()
        group_arn, path = next(iter(resource['monitoring'].items()))
        topic_arn, topic = next(iter(path['topics'].items()))
        for service in ('sts', 'ec2', 'logs', 'cloudwatch'):
            self.clients[service] = Mock()
        self.clients['sts'].get_caller_identity.return_value = {
            'Account': '111111111111', 'Arn': 'arn:aws:sts::111111111111:assumed-role/fixture/session'}
        self.clients['ec2'].describe_regions.return_value = {
            'Regions': [{'RegionName': 'us-east-1', 'OptInStatus': 'opt-in-not-required'}]}
        self.clients['logs'].describe_log_groups.return_value = {'logGroups': path['groups']}
        self.clients['logs'].describe_metric_filters.return_value = {'metricFilters': path['filters']}
        self.clients['cloudwatch'].describe_alarms.return_value = {'MetricAlarms': path['alarms']}
        sns = self.clients['sns']
        sns.get_topic_attributes.return_value = {'Attributes': {'TopicArn': topic_arn}}
        sns.list_subscriptions_by_topic.side_effect = [
            {'Subscriptions': [{'SubscriptionArn': 'PendingConfirmation'}], 'NextToken': 'other-subscribers'},
            {'Subscriptions': topic['subscriptions']},
        ]
        with patch('boto3.client', side_effect=self.client):
            resource['monitoring'] = collect(AuditInventory('us-east-1'), resource['trails'])
        self.assertIn(group_arn, resource['monitoring'])
        result = check(resource)
        self.assertEqual(result[1], 'MANUAL')
        self.assertEqual(json.loads(result[3])['actual']['linked_native_paths'], 1)
        sns.list_subscriptions_by_topic.assert_called_with(TopicArn=topic_arn, NextToken='other-subscribers')
