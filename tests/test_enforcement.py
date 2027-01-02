"""Loads firewall rules into a real kernel, inside a network of its own."""

import os
import shutil
import subprocess
import sys

import pytest

from conftest import ROOT
from firewall import Enforcer, Firewall, FirewallError, nftables_ruleset

SCENARIO = """
import subprocess, sys, time
sys.path.insert(0, {root!r})
from firewall import Enforcer, Firewall, nftables_ruleset

def table():
    shown = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True)
    return shown.stdout

fw = Firewall(["ALLOW tcp 443", "ALLOW tcp 22 from 10.0.0.0/8", "DENY udp 53"])
fw.blocked = ["203.0.113.9", "198.51.100.0/24", "2001:db8::/32"]
other = "add table inet other; add chain inet other keep"
subprocess.run(["nft", other], check=True)
enforcer = Enforcer("nftables")
enforcer.CONFIRM_SECONDS = 0.6
enforcer.apply(nftables_ruleset(fw, [5000]))
loaded = table()
for part in ("203.0.113.9", "198.51.100.0/24", "2001:db8::/32", "tcp dport 443 accept",
             "tcp dport 5000 accept", "ip saddr 10.0.0.0/8 tcp dport 22 accept",
             "udp dport 53 drop", "policy drop"):
    assert part in loaded, part + " is missing from " + loaded
assert enforcer.state == "waiting"
time.sleep(1)
assert enforcer.state == "off" and "trident" not in table(), "not rolled back"
enforcer.apply(nftables_ruleset(fw))
enforcer.confirm()
time.sleep(1)
assert enforcer.state == "on" and "trident" in table(), "confirmed rules were removed"
fw.blocked.append("192.0.2.77")
enforcer.update(nftables_ruleset(fw))
assert "192.0.2.77" in table(), "a new block was not loaded"
enforcer.remove()
assert "trident" not in table() and "table inet other" in table()
print("enforced")
"""


@pytest.mark.skipif(
    not hasattr(os, "geteuid")
    or os.geteuid() != 0
    or not shutil.which("nft")
    or not shutil.which("unshare"),
    reason="needs root, nftables and unshare",
)
def test_rules_reach_the_kernel_and_roll_back():
    result = subprocess.run(
        ["unshare", "--net", sys.executable, "-c", SCENARIO.format(root=str(ROOT))],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.stdout.strip() == "enforced", result.stderr


def test_nothing_is_enforced_unless_switched_on():
    enforcer = Enforcer("none")
    assert enforcer.unavailable_reason()
    with pytest.raises(FirewallError):
        enforcer.apply(nftables_ruleset(Firewall(["ALLOW tcp 443"])))
    assert enforcer.state == "off"
