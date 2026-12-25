"""Finds firewall rules that let anyone on the internet try to log in over SSH."""

from auditor.models import Finding, ScanContext

SSH_PORT = 22
ANYONE = {"0.0.0.0/0", "::/0"}


def find_open_ssh(context: ScanContext) -> list[Finding]:
    ec2 = context.session.client("ec2", region_name=context.region)

    findings = []
    for page in ec2.get_paginator("describe_security_group_rules").paginate():
        for rule in page["SecurityGroupRules"]:
            source = rule.get("CidrIpv4") or rule.get("CidrIpv6")
            if rule["IsEgress"] or source not in ANYONE or not _covers_ssh(rule):
                continue
            findings.append(
                Finding(
                    check="open-ssh",
                    severity="HIGH",
                    account_id=context.account_id,
                    region=context.region,
                    resource_id=f"{rule['GroupId']}/{rule['SecurityGroupRuleId']}",
                    title=f"SSH is open to everyone ({source}, {_describe_ports(rule)})",
                    # Removing a wider rule could break other services, so only report those.
                    fix="Remove this rule for port 22" if _is_only_ssh(rule) else None,
                )
            )
    return findings


def _covers_ssh(rule: dict) -> bool:
    if rule["IpProtocol"] == "-1":  # AWS uses -1 for "all traffic"
        return True
    return rule["IpProtocol"] == "tcp" and rule["FromPort"] <= SSH_PORT <= rule["ToPort"]


def _is_only_ssh(rule: dict) -> bool:
    return rule["IpProtocol"] == "tcp" and rule["FromPort"] == rule["ToPort"] == SSH_PORT


def _describe_ports(rule: dict) -> str:
    if rule["IpProtocol"] == "-1":
        return "all traffic"
    if rule["FromPort"] == rule["ToPort"]:
        return f"port {rule['FromPort']}"
    return f"ports {rule['FromPort']}-{rule['ToPort']}"
