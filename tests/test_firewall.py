import pytest
from firewall import Firewall


@pytest.fixture
def firewall_instance():
    """Fixture to initialize the firewall with example rules."""
    rules = ["ALLOW tcp 80", "DENY udp 53"]
    return Firewall(rules)


def test_firewall_allow_and_deny(firewall_instance):
    """Test that ALLOW and DENY rules work correctly."""
    assert firewall_instance.is_allowed("tcp", 80) is True
    assert firewall_instance.is_allowed("udp", 53) is False


def test_firewall_default_deny(firewall_instance):
    """Unspecified ports/protocols should be denied by default."""
    assert firewall_instance.is_allowed("tcp", 22) is False
    assert firewall_instance.is_allowed("udp", 9999) is False


def test_firewall_invalid_rule_format():
    """Invalid rule formats should raise ValueError."""
    fw = Firewall()
    with pytest.raises(ValueError):
        fw.add_rule("ALLOW tcp")  # Missing port
    with pytest.raises(ValueError):
        fw.add_rule("PERMIT tcp 80")  # Invalid action


def test_firewall_dynamic_rule_addition():
    """Test that adding new rules dynamically updates firewall behavior."""
    fw = Firewall()
    fw.add_rule("ALLOW udp 8080")
    assert fw.is_allowed("udp", 8080) is True
    fw.add_rule("DENY udp 8080")
    assert fw.is_allowed("udp", 8080) is False


def test_firewall_simulated_traffic(firewall_instance):
    """
    Simulate traffic and verify behavior.
    This mimics sending packets with various protocols/ports.
    """
    simulated_packets = [
        {"protocol": "tcp", "port": 80, "expected": True},
        {"protocol": "udp", "port": 53, "expected": False},
        {"protocol": "tcp", "port": 443, "expected": False},
    ]

    for pkt in simulated_packets:
        result = firewall_instance.is_allowed(pkt["protocol"], pkt["port"])
        assert result == pkt["expected"], f"Failed for {pkt}"


def test_most_specific_rule_wins():
    fw = Firewall(["DENY tcp 22", "ALLOW tcp 22 from 10.0.0.0/8"])
    fw.add_rule("DENY tcp 22 from 10.1.0.0/16")
    assert fw.is_allowed("tcp", 22, "10.2.3.4") is True
    assert fw.is_allowed("tcp", 22, "10.1.3.4") is False
    assert fw.is_allowed("tcp", 22, "8.8.8.8") is False
    assert fw.is_allowed("tcp", 22) is False


def test_blocked_addresses_come_first():
    fw = Firewall(["ALLOW tcp 443"])
    fw.blocked = ["203.0.113.0/24", "2001:db8::/32"]
    allowed, reason = fw.decide("tcp", 443, "203.0.113.7")
    assert allowed is False and "blocked list" in reason
    assert fw.is_allowed("tcp", 443, "2001:db8::1") is False
    assert fw.is_allowed("tcp", 443, "198.51.100.1") is True


def test_rules_can_be_listed_and_removed():
    fw = Firewall(["ALLOW tcp 80", "ALLOW tcp 22 from 192.168.1.7/24"])
    assert fw.get_rules() == ["ALLOW tcp 22 from 192.168.1.0/24", "ALLOW tcp 80"]
    assert fw.remove_rule("allow TCP 80") is True
    assert fw.remove_rule("ALLOW tcp 80") is False


@pytest.mark.parametrize(
    "rule", ["ALLOW icmp 1", "ALLOW tcp 0", "ALLOW tcp 70000", "ALLOW tcp 80 from home"]
)
def test_more_invalid_rules(rule):
    with pytest.raises(ValueError):
        Firewall([rule])
