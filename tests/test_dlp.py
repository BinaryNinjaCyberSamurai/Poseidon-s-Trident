"""Finding and masking sensitive data."""

import pytest

from dlp import DLP, main
from security_policy import SecurityPolicy, password_problems


def kinds(text):
    return [match.kind for match in DLP().scan(text).matches]


@pytest.mark.parametrize(
    "text, kind",
    [
        ("card 4111 1111 1111 1111", "payment_card"),
        ("card 5500-0000-0000-0004", "payment_card"),
        ("amex 378282246310005", "payment_card"),
        ("ssn 219-09-9999", "us_ssn"),
        ("sin 130 692 544", "ca_sin"),
        ("iban GB82 WEST 1234 5698 7654 32", "iban"),
        ("mail asha.k+x@mail.example.com", "email"),
        ("call (780) 555-0142", "phone"),
        ("call +1 780-555-0142", "phone"),
        ("key AKIAIOSFODNN7EXAMPLE", "aws_key"),
        ("token ghp_" + "a1B2" * 9, "access_token"),
        ("password: hunter22", "password"),
        ("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", "private_key"),
    ],
)
def test_sensitive_data_is_found_and_masked(text, kind):
    report = DLP().scan(text)
    assert [match.kind for match in report.matches] == [kind]
    secret = text.split(" ", 1)[-1]
    assert secret not in report.redacted and secret not in report.matches[0].preview


@pytest.mark.parametrize(
    "text",
    [
        "order 1234-5678-9012-3456",  # fails the card checksum
        "ssn 000-12-3456",  # never issued
        "sin 123 456 789",  # fails the SIN checksum
        "version 10.20.30.40 of 2026-12-30",
        "password: ********",
        "password=${DB_PASSWORD}",
        "iban GB00 WEST 1234 5698 7654 32",
        "0000 0000 0000 0000",
    ],
)
def test_lookalikes_are_left_alone(text):
    report = DLP().scan(text)
    assert report.matches == [] and report.redacted == text


def test_positions_and_masks():
    report = DLP().scan("one\ntwo 4111111111111111 x\nmail a@b.example\n")
    assert [(m.line, m.column) for m in report.matches] == [(2, 5), (3, 6)]
    assert report.redacted == "one\ntwo ************1111 x\nmail a***@b.example\n"


def test_command_line(tmp_path, capsys):
    path = tmp_path / "customers.csv"
    path.write_text("name,card\nAsha,4111 1111 1111 1111\n")
    assert main([str(path)]) == 1
    output = capsys.readouterr().out
    assert ":2:6: high" in output and "4111 1111" not in output
    path.write_text("nothing here")
    assert main([str(path)]) == 0


def test_security_policy_masks_the_value_not_the_word():
    assert (
        SecurityPolicy().enforce("password=secret123") == "password=[password removed]"
    )
    assert SecurityPolicy().enforce("") is None


@pytest.mark.parametrize(
    "password, problem",
    [
        ("short", "at least 12"),
        ("password12345", "easy to guess"),
        ("Trident-123456", "easy to guess"),
        ("trident-trident", "easy to guess"),
        ("MyPassword2027!", "easy to guess"),
        ("admin-welcome-qwerty", "easy to guess"),
        ("849302718465", "only numbers"),
        ("the-captain-sails", "user name"),
        ("aaaaaaaaaaaaaaaa", "easy to guess"),
    ],
)
def test_weak_passwords(password, problem):
    assert problem in " ".join(password_problems(password, "captain"))


@pytest.mark.parametrize(
    "password",
    [
        "Tide-pool-lantern-7",
        "gX7!pq2Lz9@w",
        "ветер-парус-волна",
        "68f3-2161-600a-73b2",
        "summer-sailing-boat",
    ],
)
def test_good_passwords(password):
    assert password_problems(password, "captain") == []
