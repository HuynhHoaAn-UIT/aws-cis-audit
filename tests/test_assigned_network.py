import json
import unittest

import test_audit_regression  # Loads the production audit package from the Lambda source directory.


SG = 'sg-0123456789abcdef0'
RULE = 'sgr-0123456789abcdef0'
VPC = 'vpc-0123456789abcdef0'
REGION = 'us-east-1'
OWNER = '111111111111'


def fixture():
    rule = {'GroupId': SG, 'GroupOwnerId': OWNER, 'SecurityGroupRuleId': RULE, 'IsEgress': False,
            'IpProtocol': 'tcp', 'FromPort': 20, 'ToPort': 23, 'CidrIpv6': '::/0'}
    group = {'GroupId': SG, 'GroupName': 'default', 'VpcId': VPC, 'OwnerId': OWNER,
             'IpPermissions': [{'IpProtocol': 'tcp', 'FromPort': 20, 'ToPort': 23,
                                'Ipv6Ranges': [{'CidrIpv6': '::/0'}]}], 'IpPermissionsEgress': []}
    return {'scope': {'account': OWNER, 'partition': 'aws', 'regions': [REGION]}, 'gaps': [],
            'admin_ports': [22, 3389], 'catalogue_complete': True,
            'regional': {REGION: {'groups': [group], 'rules': [rule],
                         'vpcs': [{'VpcId': VPC, 'OwnerId': OWNER, 'IsDefault': True}],
                         'interfaces': [], 'gaps': [], 'membership_gaps': []}}}


class NetworkChecks(unittest.TestCase):
    def test_udp_and_all_protocols_match_declared_management_ports(self):
        from controls.cis_6_4_ipv6_management_ports import port_match

        self.assertEqual(port_match("udp", 8000, 9000, [22, 3389, 8443], True), ([8443], None))
        self.assertEqual(port_match("-1", None, None, [22, 3389], False), ([22, 3389], None))
        self.assertIn("catalogue is incomplete", port_match("tcp", 443, 443, [22, 3389], False)[1])
    def test_ipv6_finding_keeps_rule_id_and_error_in_other_region(self):
        from controls.cis_6_4_ipv6_management_ports import check

        resource = fixture()
        resource['gaps'].append('us-west-2: AccessDenied')
        result = check(resource)
        self.assertEqual(result[1], 'FAIL')
        evidence = json.loads(result[3])
        self.assertEqual(evidence['findings'][0]['rule_id'], RULE)
        self.assertEqual(evidence['findings'][0]['management_ports'], [22])
        self.assertIn('us-west-2: AccessDenied', evidence['coverage_gaps'])

    def test_ipv4_and_egress_do_not_trigger_6_4(self):
        from controls.cis_6_4_ipv6_management_ports import check

        resource = fixture()
        view = resource['regional'][REGION]
        rule = view['rules'][0]
        rule['CidrIpv4'] = '0.0.0.0/0'
        del rule['CidrIpv6']
        permission = view['groups'][0]['IpPermissions'][0]
        del permission['Ipv6Ranges']
        permission['IpRanges'] = [{'CidrIp': '0.0.0.0/0'}]
        view['rules'].append({'GroupId': SG, 'SecurityGroupRuleId': 'sgr-abcdef01234567890',
                              'IsEgress': True, 'IpProtocol': '-1', 'CidrIpv6': '::/0'})
        view['groups'][0]['IpPermissionsEgress'] = [{'IpProtocol': '-1', 'Ipv6Ranges': [{'CidrIpv6': '::/0'}]}]
        self.assertEqual(check(resource)[1], 'PASS')

    def test_default_sg_self_reference_and_member_eni_are_reported(self):
        from controls.cis_6_5_default_security_groups import check

        resource = fixture()
        view = resource['regional'][REGION]
        view['groups'][0]['IpPermissions'] = [{'IpProtocol': '-1', 'UserIdGroupPairs': [{'GroupId': SG}]}]
        view['rules'] = [{'GroupId': SG, 'SecurityGroupRuleId': RULE, 'IsEgress': False, 'IpProtocol': '-1',
                          'ReferencedGroupInfo': {'GroupId': SG}}]
        view['interfaces'] = [{'NetworkInterfaceId': 'eni-0123456789abcdef0', 'Groups': [{'GroupId': SG}]}]
        result = check(resource)
        self.assertEqual(result[1], 'FAIL')
        finding = json.loads(result[3])['findings'][0]
        self.assertTrue(finding['self_reference'])
        self.assertEqual(finding['member_eni_ids'], ['eni-0123456789abcdef0'])

    def test_unreadable_membership_blocks_default_group_pass(self):
        from controls.cis_6_5_default_security_groups import check

        resource = fixture()
        view = resource['regional'][REGION]
        view['groups'][0]['IpPermissions'].clear()
        view['rules'].clear()
        self.assertEqual(check(resource)[1], 'PASS')
        view['membership_gaps'].append('DescribeNetworkInterfaces: AccessDenied')
        self.assertEqual(check(resource)[1], 'ERROR')
