# AXIS outbound email transport

**Status: implemented transport foundation; provider configuration and account workflows remain outstanding.**

## Included

- SMTP delivery over either implicit TLS (AXIS_EMAIL_USE_SSL=true) or STARTTLS (AXIS_EMAIL_USE_STARTTLS=true), with exactly one mode required.
- Default certificate verification through Python's system TLS trust configuration.
- Optional SMTP authentication; username and password must be supplied together.
- Bounded connection timeout and port validation.
- Plain-text body with optional HTML alternative.
- Header-injection checks for recipient and subject.
- Fail-closed behavior when provider configuration is absent.
- Unit tests using a fake SMTP transport; no real provider credentials or live delivery are used in CI.

## Configuration

Set these values through the deployment secret manager or protected environment variables:

| Variable | Purpose |
|---|---|
| AXIS_EMAIL_SMTP_HOST | SMTP provider hostname |
| AXIS_EMAIL_SMTP_PORT | Provider port; default 587 |
| AXIS_EMAIL_SMTP_USERNAME | Optional SMTP username |
| AXIS_EMAIL_SMTP_PASSWORD | Optional secret; never commit |
| AXIS_EMAIL_FROM | Approved sender address |
| AXIS_EMAIL_USE_SSL | Implicit TLS mode |
| AXIS_EMAIL_USE_STARTTLS | STARTTLS mode; default true |
| AXIS_EMAIL_TIMEOUT_SECONDS | Network timeout, 1–60 seconds |

Configure exactly one TLS mode. Production credentials must be stored in a managed secret store, rotated, and scoped to outbound mail only. Use a verified sender domain with SPF, DKIM and DMARC configured by the email provider.

## Explicit limitations

This transport does not implement account email verification, invitation delivery, password recovery, token issuance/consumption, anti-enumeration responses, abuse throttling, bounce processing, suppression lists, or delivery monitoring. A successful SMTP submission means only that the SMTP server accepted the message; it does not prove inbox delivery or user verification.

Do not enable customer registration as verified-email registration until those identity workflows and their tests are implemented. The current identity runtime remains SQLite; this transport does not migrate identity data or change the production-readiness gate.
