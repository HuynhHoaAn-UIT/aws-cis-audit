import json
import unittest
from unittest.mock import Mock, patch

from test_audit_regression import AuditFixture


class FrontendChecks(unittest.TestCase):
    def fixture(self):
        return {'scope': {'account': '111111111111', 'regions': ['us-east-1']}, 'gaps': [], 'frontends': []}

    def test_complete_empty_scope_is_manual_and_incomplete_empty_scope_is_error(self):
        from controls.cis_4_10_frontend_access_logs import check

        resource = self.fixture()
        result = check(resource)
        self.assertEqual(result[1], 'MANUAL')
        self.assertIn('no applicable frontends', result[3])
        resource['gaps'].append('us-east-1 apigateway.get_rest_apis: AccessDeniedException')
        self.assertEqual(check(resource)[1], 'ERROR')

    def test_configuration_ready_stays_manual_until_delivery_review(self):
        from controls.cis_4_10_frontend_access_logs import check

        resource = self.fixture()
        resource['frontends'] = [{'resource': 'distribution', 'region': 'global', 'service': 'cloudfront',
                                  'logging': True, 'destination_protection': 'protected', 'delivery': 'v2'}]
        result = check(resource)
        self.assertEqual(result[1], 'MANUAL')
        self.assertEqual(json.loads(result[3])['actual']['delivery_and_request_correlation'], 'pending reviewer')

    def test_disabled_logging_retains_failure_with_coverage_gap(self):
        from controls.cis_4_10_frontend_access_logs import check

        resource = self.fixture()
        resource['gaps'].append('us-west-2 ELB: AccessDenied')
        resource['frontends'] = [{'resource': 'load-balancer', 'region': 'us-east-1', 'service': 'alb',
                                  'logging': False, 'destination_protection': 'unknown'}]
        result = check(resource)
        self.assertEqual(result[1], 'FAIL')
        self.assertIn('us-west-2 ELB: AccessDenied', result[3])

    def test_optional_incomplete_v2_path_does_not_hide_valid_legacy_path(self):
        from controls.cis_4_10_frontend_access_logs import check

        resource = self.fixture()
        legacy = {'resource': 'distribution', 'region': 'global', 'service': 'cloudfront',
                  'logging': True, 'delivery': 'legacy', 'destination_protection': 'protected'}
        v2 = {**legacy, 'delivery': 'v2', 'required_fields_present': False}
        resource['frontends'] = [legacy, v2]
        self.assertEqual(check(resource)[1], 'MANUAL')
        v2['destination_protection'] = 'public'
        self.assertEqual(check(resource)[1], 'FAIL')


class FrontendCollectorTests(AuditFixture, unittest.TestCase):
    def test_cloudfront_legacy_and_v2_alb_nlb_and_api_stage_evidence(self):
        from audit_inventory import AuditInventory
        from controls.cis_4_10_frontend_access_logs import check
        from frontend_inventory import collect

        for service in ('sts', 'ec2', 'cloudfront', 'logs', 'elbv2', 'apigateway', 'apigatewayv2', 's3'):
            self.clients[service] = Mock()
        owner, region = '111111111111', 'us-east-1'
        self.clients['sts'].get_caller_identity.return_value = {
            'Account': owner, 'Arn': f'arn:aws:sts::{owner}:assumed-role/fixture/session'}
        self.clients['ec2'].describe_regions.return_value = {
            'Regions': [{'RegionName': region, 'OptInStatus': 'opt-in-not-required'}]}
        legacy, v2 = (f'arn:aws:cloudfront::{owner}:distribution/{name}' for name in ('LEGACY', 'V2'))
        cf = self.clients['cloudfront']
        cf.list_distributions.side_effect = [
            {'DistributionList': {'Items': [{'Id': 'LEGACY', 'ARN': legacy, 'Enabled': True}],
                                  'Quantity': 1, 'IsTruncated': True, 'NextMarker': 'second'}},
            {'DistributionList': {'Items': [{'Id': 'V2', 'ARN': v2, 'Enabled': True}],
                                  'Quantity': 1, 'IsTruncated': False}},
        ]
        cf.get_distribution_config.side_effect = [
            {'DistributionConfig': {'Enabled': True, 'Logging': {
                'Enabled': True, 'Bucket': 'fixture-logs.s3.amazonaws.com', 'Prefix': 'legacy/'}}},
            {'DistributionConfig': {'Enabled': True, 'Logging': {'Enabled': False}}},
        ]
        alb, nlb = (f'arn:aws:elasticloadbalancing:{region}:{owner}:loadbalancer/{kind}/fixture/123'
                    for kind in ('app', 'net'))
        destination = f'arn:aws:logs:{region}:{owner}:delivery-destination:fixture'
        log = f'arn:aws:logs:{region}:{owner}:log-group:fixture'
        logs = self.clients['logs']
        logs.describe_delivery_sources.return_value = {'deliverySources': [
            {'name': 'source', 'resourceArns': [v2, alb], 'logType': 'ACCESS_LOGS'}]}
        logs.describe_delivery_destinations.return_value = {'deliveryDestinations': [
            {'arn': destination, 'deliveryDestinationConfiguration': {'destinationResourceArn': 'arn:aws:s3:::fixture-logs'}}]}
        logs.describe_deliveries.return_value = {'deliveries': [
            {'id': 'v2', 'deliverySourceName': 'source', 'deliveryDestinationArn': destination,
             'recordFields': ['c-ip', 'date', 'time', 'cs-method', 'cs-uri-stem', 'sc-status', 'sc-bytes', 'cs-user-agent']}]}
        logs.describe_log_groups.return_value = {'logGroups': [{'logGroupName': 'fixture', 'logGroupArn': log}]}
        self.clients['elbv2'].describe_load_balancers.return_value = {'LoadBalancers': [
            {'Type': 'application', 'LoadBalancerArn': alb}, {'Type': 'network', 'LoadBalancerArn': nlb}]}
        self.clients['elbv2'].describe_listeners.return_value = {'Listeners': [{'Protocol': 'TLS'}]}
        self.clients['elbv2'].describe_load_balancer_attributes.return_value = {
            'Attributes': [{'Key': 'access_logs.s3.enabled', 'Value': 'false'}]}
        rest = self.clients['apigateway']
        rest.get_rest_apis.return_value = {'items': [
            {'id': 'private', 'endpointConfiguration': {'types': ['PRIVATE']}},
            {'id': 'public', 'endpointConfiguration': {'types': ['REGIONAL']}}]}
        rest.get_stages.return_value = {'item': [{'stageName': 'prod', 'accessLogSettings': {
            'destinationArn': log, 'format': '$context.identity.sourceIp $context.requestTime '
            '$context.httpMethod $context.path $context.status $context.responseLength $context.identity.userAgent'}}]}
        self.clients['apigatewayv2'].get_apis.return_value = {'Items': [{'ApiId': 'http', 'ProtocolType': 'HTTP'}]}
        self.clients['apigatewayv2'].get_stages.return_value = {'Items': [
            {'StageName': '$default', 'AccessLogSettings': {'DestinationArn': log, 'Format': '$context.requestId'}}]}
        s3 = self.clients['s3']
        s3.get_bucket_location.return_value = {'LocationConstraint': None}
        s3.get_public_access_block.return_value = {'PublicAccessBlockConfiguration': {
            'BlockPublicAcls': True, 'IgnorePublicAcls': True, 'BlockPublicPolicy': True, 'RestrictPublicBuckets': True}}
        s3.get_bucket_policy_status.return_value = {'PolicyStatus': {'IsPublic': False}}

        with patch('boto3.client', side_effect=self.client):
            snapshot = collect(AuditInventory(region), include_classic=False)
        result = check(snapshot)
        evidence = json.loads(result[3])
        self.assertEqual(result[1], 'FAIL')
        self.assertEqual(evidence['coverage_gaps'], [])
        observed = {row['resource']: row for row in evidence['actual']['frontends']}
        self.assertEqual(observed[legacy]['delivery'], 'legacy')
        self.assertTrue(observed[v2]['required_fields_present'])
        self.assertEqual(observed[v2]['destination_protection'], 'protected')
        self.assertEqual(observed[alb]['delivery'], 'v2')
        self.assertIn('HTTP(S) applicability', observed[nlb]['reason'])
        self.assertTrue(observed['public/prod']['required_fields_present'])
        self.assertEqual(evidence['findings'][0]['resource'], 'http/$default')
        rest.get_stages.assert_called_once_with(restApiId='public')
        self.assertEqual(cf.list_distributions.call_args.kwargs, {'Marker': 'second'})
        logs.describe_delivery_sources.assert_called_once()
        s3.get_bucket_policy_status.assert_called_once_with(Bucket='fixture-logs', ExpectedBucketOwner=owner)
