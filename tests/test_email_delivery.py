from email.message import EmailMessage
from types import SimpleNamespace

import pytest

from app.services.email_delivery import EmailDeliveryError, send_email


def config(**overrides):
    values = {
        "AXIS_EMAIL_SMTP_HOST": "smtp.example.invalid",
        "AXIS_EMAIL_SMTP_PORT": 587,
        "AXIS_EMAIL_SMTP_USERNAME": "axis",
        "AXIS_EMAIL_SMTP_PASSWORD": "secret",
        "AXIS_EMAIL_FROM": "AXIS <no-reply@example.invalid>",
        "AXIS_EMAIL_USE_SSL": False,
        "AXIS_EMAIL_USE_STARTTLS": True,
        "AXIS_EMAIL_TIMEOUT_SECONDS": 10,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_smtp_starttls_authenticates_and_sends(monkeypatch):
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            calls.append(("connect", host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def ehlo(self):
            calls.append(("ehlo",))

        def starttls(self, context):
            calls.append(("starttls", context))

        def login(self, username, password):
            calls.append(("login", username, password))

        def send_message(self, message):
            assert isinstance(message, EmailMessage)
            assert message["To"] == "person@example.invalid"
            assert message["Subject"] == "Verify your AXIS account"
            calls.append(("send",))

    monkeypatch.setattr("app.services.email_delivery.smtplib.SMTP", FakeSMTP)
    send_email(
        config(),
        recipient="person@example.invalid",
        subject="Verify your AXIS account",
        text_body="Use the secure link to verify your address.",
    )
    assert [call[0] for call in calls] == [
        "connect", "ehlo", "starttls", "ehlo", "login", "send"
    ]


def test_missing_provider_configuration_fails_closed():
    with pytest.raises(EmailDeliveryError, match="not configured"):
        send_email(
            config(AXIS_EMAIL_SMTP_HOST=None),
            recipient="person@example.invalid",
            subject="Subject",
            text_body="Body",
        )


def test_smtp_requires_exactly_one_tls_mode():
    with pytest.raises(EmailDeliveryError, match="exactly one"):
        send_email(
            config(AXIS_EMAIL_USE_SSL=True),
            recipient="person@example.invalid",
            subject="Subject",
            text_body="Body",
        )


def test_header_injection_is_rejected():
    with pytest.raises(EmailDeliveryError, match="line breaks"):
        send_email(
            config(),
            recipient="person@example.invalid",
            subject="Hello\\r\\nBcc: attacker@example.invalid",
            text_body="Body",
        )


def test_partial_smtp_credentials_are_rejected():
    with pytest.raises(EmailDeliveryError, match="configured together"):
        send_email(
            config(AXIS_EMAIL_SMTP_PASSWORD=None),
            recipient="person@example.invalid",
            subject="Subject",
            text_body="Body",
        )
