"""The AWS Lambda functions, against recorded answers from AWS."""

import json

import pytest

boto3 = pytest.importorskip("boto3")
from botocore.stub import ANY, Stubber  # noqa: E402

import guardduty_handler  # noqa: E402
import lambda_function  # noqa: E402

FINDING = {
    "accountId": "111122223333",
    "region": "us-east-1",
    "type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
    "severity": 8,
    "title": "API called from a malicious address",
    "resource": {
        "accessKeyDetails": {
            "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
            "userName": "backup",
            "userType": "IAMUser",
        }
    },
    "service": {
        "action": {
            "actionType": "AWS_API_CALL",
            "awsApiCallAction": {"remoteIpDetails": {"ipAddressV4": "203.0.113.5"}},
        }
    },
}


@pytest.fixture
def aws(monkeypatch):
    """Hand out stubbed clients, so nothing leaves this machine."""
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    stubs, create = {}, boto3.client

    def client(name, **options):
        if name not in stubs:
            made = create(name, **options)
            stubs[name] = (made, Stubber(made))
            stubs[name][1].activate()
        return stubs[name][0]

    monkeypatch.setattr(boto3, "client", client)

    def stub(name):
        client(name)
        return stubs[name][1]

    yield stub
    for _, stubber in stubs.values():
        stubber.assert_no_pending_responses()


def test_nothing_is_changed_by_default(aws):
    result = guardduty_handler.lambda_handler({"detail": FINDING}, None)
    assert result["notified"] is False
    assert result["steps"] == [
        "Would block 203.0.113.5. BLOCK_IP_SET isn't set.",
        "Left the access key on. DISABLE_KEYS isn't true.",
    ]


def test_full_response(aws, monkeypatch):
    monkeypatch.setenv("BLOCK_IP_SET", "attackers|set-1|REGIONAL")
    monkeypatch.setenv("DISABLE_KEYS", "true")
    monkeypatch.setenv("ALERT_TOPIC_ARN", "arn:aws:sns:us-east-1:111122223333:alerts")
    which = {"Name": "attackers", "Id": "set-1-" + "0" * 30, "Scope": "REGIONAL"}
    monkeypatch.setenv("BLOCK_IP_SET", f"attackers|{which['Id']}|REGIONAL")
    waf = aws("wafv2")
    waf.add_response(
        "get_ip_set",
        {
            "IPSet": {
                "Name": "attackers",
                "Id": which["Id"],
                "ARN": "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/x",
                "IPAddressVersion": "IPV4",
                "Addresses": ["198.51.100.1/32"],
            },
            "LockToken": "11111111-1111-1111-1111-111111111111",
        },
        which,
    )
    waf.add_response(
        "update_ip_set",
        {"NextLockToken": "22222222-2222-2222-2222-222222222222"},
        which
        | {
            "Addresses": ["198.51.100.1/32", "203.0.113.5/32"],
            "LockToken": "11111111-1111-1111-1111-111111111111",
        },
    )
    aws("iam").add_response(
        "update_access_key",
        {},
        {
            "UserName": "backup",
            "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
            "Status": "Inactive",
        },
    )
    aws("sns").add_response(
        "publish",
        {"MessageId": "1"},
        {
            "TopicArn": ANY,
            "Subject": "[high] API called from a malicious address",
            "Message": ANY,
        },
    )
    result = guardduty_handler.lambda_handler({"detail": FINDING}, None)
    assert result["notified"] is True
    assert result["steps"] == [
        "Blocked 203.0.113.5.",
        "Switched off the access key AKIAIOSFODNN7EXAMPLE of backup.",
    ]


def test_a_failed_step_is_reported_not_hidden(aws, monkeypatch):
    monkeypatch.setenv("BLOCK_IP_SET", "attackers|" + "0" * 36 + "|REGIONAL")
    aws("wafv2").add_client_error("get_ip_set", "WAFNonexistentItemException")
    result = guardduty_handler.lambda_handler({"detail": FINDING}, None)
    assert result["steps"][0].startswith("Blocking 203.0.113.5 failed")


def test_temporary_credentials_are_left_alone():
    key = {"accessKeyId": "ASIAIOSFODNN7EXAMPLE", "userType": "AssumedRole"}
    assert (
        guardduty_handler.disable_key({"resource": {"accessKeyDetails": key}}) is None
    )


def test_port_probes_and_severity():
    probes = [
        {"remoteIpDetails": {"ipAddressV4": "203.0.113.1"}},
        {"remoteIpDetails": {"ipAddressV4": "203.0.113.2"}},
    ]
    action = {
        "actionType": "PORT_PROBE",
        "portProbeAction": {"portProbeDetails": probes},
    }
    finding = {"service": {"action": action}}
    assert guardduty_handler.remote_addresses(finding) == ["203.0.113.1", "203.0.113.2"]
    assert guardduty_handler.remote_addresses({}) == []
    names = [guardduty_handler.severity_name(score) for score in (1, 4, 7, 9.5)]
    assert names == ["low", "medium", "high", "critical"]


def request(path, query=None, agent="Mozilla/5.0"):
    return {
        "httpMethod": "GET",
        "path": path,
        "queryStringParameters": query,
        "headers": {"User-Agent": agent},
        "requestContext": {"identity": {"sourceIp": "203.0.113.5"}},
    }


def test_gateway_lets_visitors_in_and_keeps_attacks_out(aws, monkeypatch):
    handle = lambda_function.lambda_handler
    assert handle(request("/shop", {"q": "rope"}), None)["statusCode"] == 200
    assert handle(request("/.env"), None)["statusCode"] == 200  # minor, only logged
    monkeypatch.setenv("ALERT_TOPIC_ARN", "arn:aws:sns:us-east-1:111122223333:alerts")
    aws("sns").add_response(
        "publish",
        {"MessageId": "1"},
        {
            "TopicArn": ANY,
            "Subject": "Blocked a request from 203.0.113.5",
            "Message": ANY,
        },
    )
    answer = handle(request("/shop", {"id": "1' OR '1'='1"}), None)
    assert answer["statusCode"] == 403
    assert json.loads(answer["body"]) == {"message": "This request was blocked."}
    aws("sns").add_client_error("publish", "InternalError")
    assert handle(request("/", agent="sqlmap/1.9"), None)["statusCode"] == 403
