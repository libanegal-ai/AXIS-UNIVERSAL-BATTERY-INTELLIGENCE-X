"""Secure outbound email transport for identity and platform notifications.

This module sends mail only. It does not create verification/recovery tokens,
decide account state, or claim delivery until the SMTP server accepts a message.
"""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage
from typing import Any


class EmailDeliveryError(RuntimeError):
    """Email transport is unavailable or rejected the message."""


def send_email(
    config: Any,
    *,
    recipient: str,
    subject: str,
    text_body: str,
    html_body: str | None = None,
) -> None:
    """Send one email over authenticated TLS SMTP; raise a safe transport error."""
    if any(not isinstance(value, str) or not value.strip()
           for value in (recipient, subject, text_body)):
        raise EmailDeliveryError("Recipient, subject and text body are required")
    if any("\r" in value or "\n" in value for value in (recipient, subject)):
        raise EmailDeliveryError("Email address and subject must not contain line breaks")

    host = getattr(config, "AXIS_EMAIL_SMTP_HOST", None)
    sender = getattr(config, "AXIS_EMAIL_FROM", None)
    username = getattr(config, "AXIS_EMAIL_SMTP_USERNAME", None)
    password = getattr(config, "AXIS_EMAIL_SMTP_PASSWORD", None)
    use_ssl = bool(getattr(config, "AXIS_EMAIL_USE_SSL", False))
    use_starttls = bool(getattr(config, "AXIS_EMAIL_USE_STARTTLS", True))
    port = int(getattr(config, "AXIS_EMAIL_SMTP_PORT", 587))
    timeout = float(getattr(config, "AXIS_EMAIL_TIMEOUT_SECONDS", 10.0))

    if not host or not sender:
        raise EmailDeliveryError("Email transport is not configured")
    if bool(username) != bool(password):
        raise EmailDeliveryError("SMTP username and password must be configured together")
    if use_ssl == use_starttls:
        raise EmailDeliveryError("Configure exactly one SMTP TLS mode: SSL or STARTTLS")
    if not 1 <= port <= 65535 or not 1 <= timeout <= 60:
        raise EmailDeliveryError("SMTP port or timeout is outside the permitted range")

    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(text_body)
    if html_body:
        message.add_alternative(html_body, subtype="html")

    context = ssl.create_default_context()
    try:
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as smtp:
                if username:
                    smtp.login(username, password)
                smtp.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
                if username:
                    smtp.login(username, password)
                smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailDeliveryError("SMTP server did not accept the email") from exc
