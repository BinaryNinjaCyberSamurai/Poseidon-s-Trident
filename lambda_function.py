"""AWS Lambda: check requests to an API Gateway with Trident's detection rules.

Put it behind a route with a proxy integration. It answers 403 to requests that
look like an attack and tells people through the SNS topic in ALERT_TOPIC_ARN.
``make lambda-package`` builds the archive, which also holds ids.py and its rules.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from urllib.parse import urlencode

import boto3

from ids import IDS, SEVERITIES, Alert, Event

logger = logging.getLogger()
logger.setLevel(logging.INFO)

RULES = IDS.from_config(Path(__file__).with_name("ids_config.yaml"))
BLOCK_FROM = "medium"


def inspect(event: dict) -> tuple[str, list[Alert]]:
    """Return the visitor's address and the rules that the request sets off."""
    identity = event.get("requestContext", {}).get("identity", {})
    address = identity.get("sourceIp", "")
    headers = {
        key.lower(): value for key, value in (event.get("headers") or {}).items()
    }
    query = urlencode(event.get("queryStringParameters") or {})
    request = (
        f"{event.get('httpMethod', 'GET')} {event.get('path', '/')}?{query} "
        f"{headers.get('user-agent', '')}"
    )
    return address, RULES.inspect(Event("http", request, address or None))


def notify_security_team(address: str, alerts: list[Alert], client=None) -> bool:
    """Send one message about everything that was found."""
    topic = os.environ.get("ALERT_TOPIC_ARN", "")
    if not topic:
        return False
    client = client or boto3.client("sns")
    lines = [f"{alert.severity}: {alert.title}. {alert.detail}" for alert in alerts]
    client.publish(
        TopicArn=topic,
        Subject=f"Blocked a request from {address}"[:100],
        Message="\n".join(lines),
    )
    return True


def lambda_handler(event, context):
    """Answer 403 to attacks and 200 to everything else."""
    address, alerts = inspect(event)
    serious = [
        alert
        for alert in alerts
        if SEVERITIES.index(alert.severity) >= SEVERITIES.index(BLOCK_FROM)
    ]
    headers = {"Content-Type": "application/json"}
    if not serious:
        body = {"message": "Access granted."}
        return {"statusCode": 200, "headers": headers, "body": json.dumps(body)}
    logger.warning("Blocked %s: %s", address, [alert.rule_id for alert in serious])
    try:
        notify_security_team(address, serious)
    except Exception:
        logger.exception("The alert couldn't be sent")
    body = {"message": "This request was blocked."}
    return {"statusCode": 403, "headers": headers, "body": json.dumps(body)}
