"""AWS Lambda: answer Amazon GuardDuty findings.

EventBridge calls it for every finding. What it may change is off until you
switch it on, so it is safe to deploy first and watch what it reports:

    ALERT_TOPIC_ARN  SNS topic that gets a message for every finding
    BLOCK_IP_SET     WAF IP set to add attackers to, as name|id|REGIONAL
    DISABLE_KEYS     "true" switches off access keys that seem to be stolen
"""

from __future__ import annotations

import json
import logging
import os

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Findings about credentials that somebody else seems to be using.
STOLEN_KEY_FINDINGS = (
    "CredentialAccess:IAMUser/",
    "Exfiltration:IAMUser/",
    "Impact:IAMUser/",
    "Persistence:IAMUser/",
    "PrivilegeEscalation:IAMUser/",
    "UnauthorizedAccess:IAMUser/",
)


def severity_name(score: float) -> str:
    """Translate GuardDuty's score into the words Trident uses."""
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    return "medium" if score >= 4 else "low"


def remote_addresses(finding: dict) -> list[str]:
    """Return the addresses that caused a finding."""
    found: list[str] = []
    for details in (finding.get("service", {}).get("action") or {}).values():
        if not isinstance(details, dict):
            continue
        probes = details.get("portProbeDetails") or [details]
        for probe in probes:
            address = (probe.get("remoteIpDetails") or {}).get("ipAddressV4")
            if address and address not in found:
                found.append(address)
    return found


def block_addresses(addresses: list[str], ip_set: str, client=None) -> str:
    """Add addresses to a WAF IP set."""
    client = client or boto3.client("wafv2")
    name, set_id, scope = ip_set.split("|")
    current = client.get_ip_set(Name=name, Id=set_id, Scope=scope)
    known = current["IPSet"]["Addresses"]
    new = [f"{item}/32" for item in addresses if f"{item}/32" not in known]
    if not new:
        return "The address was blocked already."
    client.update_ip_set(
        Name=name,
        Id=set_id,
        Scope=scope,
        Addresses=[*known, *new],
        LockToken=current["LockToken"],
    )
    return f"Blocked {', '.join(addresses)}."


def disable_key(finding: dict, client=None) -> str | None:
    """Switch off a long-lived access key. Returns what was done."""
    details = finding.get("resource", {}).get("accessKeyDetails") or {}
    key, user = details.get("accessKeyId", ""), details.get("userName", "")
    # Temporary credentials start with ASIA and can't be switched off like this.
    if details.get("userType") != "IAMUser" or not key.startswith("AKIA"):
        return None
    client = client or boto3.client("iam")
    client.update_access_key(UserName=user, AccessKeyId=key, Status="Inactive")
    return f"Switched off the access key {key} of {user}."


def respond(finding: dict) -> list[str]:
    """Do what the settings allow. Returns a line for every step."""
    steps = []
    severity = severity_name(float(finding.get("severity", 0)))
    addresses = remote_addresses(finding)
    ip_set = os.environ.get("BLOCK_IP_SET", "")
    if addresses and severity in {"high", "critical"}:
        if ip_set:
            try:
                steps.append(block_addresses(addresses, ip_set))
            except Exception as error:
                logger.exception("Blocking failed")
                steps.append(f"Blocking {', '.join(addresses)} failed: {error}")
        else:
            steps.append(f"Would block {', '.join(addresses)}. BLOCK_IP_SET isn't set.")
    if str(finding.get("type", "")).startswith(STOLEN_KEY_FINDINGS):
        if os.environ.get("DISABLE_KEYS", "").lower() == "true":
            try:
                steps += filter(None, [disable_key(finding)])
            except Exception as error:
                logger.exception("Switching off the access key failed")
                steps.append(f"Switching off the access key failed: {error}")
        elif finding.get("resource", {}).get("accessKeyDetails"):
            steps.append("Left the access key on. DISABLE_KEYS isn't true.")
    return steps


def notify(finding: dict, steps: list[str], client=None) -> bool:
    """Tell people through SNS."""
    topic = os.environ.get("ALERT_TOPIC_ARN", "")
    if not topic:
        return False
    severity = severity_name(float(finding.get("severity", 0)))
    title = finding.get("title") or finding.get("type") or "GuardDuty finding"
    message = "\n".join(
        [
            title,
            "",
            f"Severity: {severity}",
            f"Account: {finding.get('accountId', 'unknown')}",
            f"Region: {finding.get('region', 'unknown')}",
            f"Addresses: {', '.join(remote_addresses(finding)) or 'none'}",
            "",
            finding.get("description", ""),
            "",
            "What was done:",
            *(steps or ["Nothing. This finding needs a person."]),
        ]
    )
    client = client or boto3.client("sns")
    subject = f"[{severity}] {title}".encode("ascii", "replace").decode()[:100]
    client.publish(TopicArn=topic, Subject=subject, Message=message)
    return True


def lambda_handler(event, context):
    """Handle one GuardDuty event from EventBridge."""
    finding = event.get("detail") or {}
    steps = respond(finding)
    told = notify(finding, steps)
    result = {"type": finding.get("type"), "steps": steps, "notified": told}
    logger.info(json.dumps(result))
    return result
