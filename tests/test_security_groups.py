import pytest

from auditor.checks.security_groups import find_open_ssh

ANYONE = "0.0.0.0/0"


@pytest.fixture
def group_id(ec2):
    vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    group = ec2.create_security_group(GroupName="web", Description="test", VpcId=vpc_id)
    return group["GroupId"]


def allow(ec2, group_id, protocol="tcp", ports=(22, 22), ipv4=(), ipv6=()):
    rule = {
        "IpProtocol": protocol,
        "IpRanges": [{"CidrIp": cidr} for cidr in ipv4],
        "Ipv6Ranges": [{"CidrIpv6": cidr} for cidr in ipv6],
    }
    if ports:
        rule["FromPort"], rule["ToPort"] = ports
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[rule])


def test_reports_ssh_open_to_everyone(ec2, make_context, group_id):
    allow(ec2, group_id, ipv4=[ANYONE])

    findings = find_open_ssh(make_context())

    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert findings[0].resource_id.startswith(f"{group_id}/sgr-")
    assert ANYONE in findings[0].title
    assert "port 22" in findings[0].fix


def test_ipv4_and_ipv6_are_separate_findings(ec2, make_context, group_id):
    allow(ec2, group_id, ipv4=[ANYONE], ipv6=["::/0"])

    findings = find_open_ssh(make_context())

    assert len(findings) == 2
    assert len({finding.finding_id for finding in findings}) == 2


def test_wide_port_range_is_reported_without_a_fix(ec2, make_context, group_id):
    allow(ec2, group_id, ports=(0, 1024), ipv4=[ANYONE])

    findings = find_open_ssh(make_context())

    assert len(findings) == 1
    assert findings[0].fix is None


def test_all_traffic_rule_is_reported_without_a_fix(ec2, make_context, group_id):
    allow(ec2, group_id, protocol="-1", ports=None, ipv4=[ANYONE])

    findings = find_open_ssh(make_context())

    assert len(findings) == 1
    assert findings[0].fix is None


@pytest.mark.parametrize(
    "rule",
    [
        {"ipv4": ["203.0.113.7/32"]},
        {"ports": (443, 443), "ipv4": [ANYONE]},
        {"protocol": "udp", "ipv4": [ANYONE]},
    ],
    ids=["one address only", "another port", "udp"],
)
def test_ignores_safe_rules(ec2, make_context, group_id, rule):
    allow(ec2, group_id, **rule)

    assert find_open_ssh(make_context()) == []


def test_ignores_outbound_rules(ec2, make_context, group_id):
    rules = ec2.describe_security_group_rules()["SecurityGroupRules"]
    assert any(rule["IsEgress"] and rule.get("CidrIpv4") == ANYONE for rule in rules)

    assert find_open_ssh(make_context()) == []
