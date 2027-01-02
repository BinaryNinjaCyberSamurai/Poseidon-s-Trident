"""Lists of known-bad addresses, domains, links and files."""

import pytest
import requests

import threat_intelligence
from database import Feed
from threat_intelligence import (
    IntelError,
    ThreatIntelligence,
    check_public_url,
    classify,
    download,
    parse_feed,
)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("203.0.113.5", ("ip", "203.0.113.5")),
        ("203.0.113.5/24", ("network", "203.0.113.0/24")),
        ("2001:DB8::1", ("ip", "2001:db8::1")),
        ("Evil[.]Example.", ("domain", "evil.example")),
        ("hxxps://Evil.example/A?b=1", ("url", "https://evil.example/A?b=1")),
        (
            "44D88612FEA8A8F36DE82E1278ABB02F",
            ("hash", "44d88612fea8a8f36de82e1278abb02f"),
        ),
    ],
)
def test_classify(value, expected):
    assert classify(value) == expected


@pytest.mark.parametrize("value", ["", "hello world", "localhost", "x" * 600, "1.2.3"])
def test_unknown_things_are_refused(value):
    with pytest.raises(IntelError):
        classify(value)


def test_matching():
    intel = ThreatIntelligence()
    assert intel.update(["10.9.0.0/16", "evil.example", "nonsense!"]) == 2
    assert intel.is_known_bad("10.9.255.1") and not intel.is_known_bad("10.10.0.1")
    assert intel.match("a.b.evil.example")[0]["indicator"] == "evil.example"
    assert intel.match("http://evil.example:8080/x")
    assert not intel.match("notevil.example") and not intel.match("example.org")
    assert intel.get_threat_indicators() == {"10.9.0.0/16", "evil.example"}


def test_feed_formats():
    feed = (
        '{"cidr":"1.10.16.0/20","sblid":"SBL1"}\n{"type":"metadata"}\n'
        "# comment\n; comment\n0.0.0.0 bad.example\n9.9.9.9 # note\n8.8.8.8,high\n\n"
    )
    assert parse_feed(feed) == [
        ("1.10.16.0/20", "network"),
        ("bad.example", "domain"),
        ("9.9.9.9", "ip"),
        ("8.8.8.8", "ip"),
    ]


def test_refreshing_replaces_only_that_feed(engine):
    intel = engine.intel
    intel.add("203.0.113.99", "by hand")
    assert intel.refresh_feed("ipsum", lambda url: "203.0.113.1\n203.0.113.2\n") == 2
    assert intel.refresh_feed("ipsum", lambda url: "203.0.113.3\n") == 1
    assert intel.is_known_bad("203.0.113.3") and not intel.is_known_bad("203.0.113.1")
    assert intel.match("203.0.113.3")[0]["sources"] == ["IPsum"]
    intel.turn_off_feed("ipsum")
    assert not intel.is_known_bad("203.0.113.3") and intel.is_known_bad("203.0.113.99")


def test_a_broken_feed_keeps_the_old_entries(engine):
    intel = engine.intel
    intel.refresh_feed("ipsum", lambda url: "203.0.113.1\n")

    def offline(_url):
        raise requests.ConnectionError

    for broken in (offline, lambda url: "<html>sorry</html>"):
        with pytest.raises(IntelError):
            intel.refresh_feed("ipsum", broken)
    assert intel.is_known_bad("203.0.113.1")
    with engine.db.session() as session:
        assert session.get(Feed, "ipsum").last_error


@pytest.mark.parametrize(
    "url",
    [
        "http://feeds.example/list",
        "https://127.0.0.1/list",
        "https://[::1]/list",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/list",
        "file:///etc/passwd",
    ],
)
def test_feeds_cannot_reach_private_networks(url):
    with pytest.raises(IntelError):
        check_public_url(url)


def test_redirects_are_checked_too(monkeypatch):
    class Redirect:
        is_redirect, status_code = True, 302
        headers = {"Location": "https://169.254.169.254/"}

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

    asked = []
    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        lambda url, **_: asked.append(url) or Redirect(),
    )

    def check(url):
        if "169.254" in url:
            raise IntelError("private")

    with pytest.raises(IntelError, match="private"):
        download("https://feeds.example/list", check)
    assert asked == ["https://feeds.example/list"]
