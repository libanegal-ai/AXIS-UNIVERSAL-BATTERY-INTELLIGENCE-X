"""Minimal first-party account-action pages for verification and recovery."""
from __future__ import annotations

import secrets

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import HTMLResponse

router = APIRouter(tags=["Account pages"])


def _page(*, title: str, heading: str, description: str, form: str, script: str) -> HTMLResponse:
    nonce = secrets.token_urlsafe(18)
    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<title>{title} · AXIS</title>
<style>
:root {{ font-family: Inter, ui-sans-serif, system-ui, sans-serif; color: #172033; background: #f4f6fa; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; }}
main {{ width: min(100%, 440px); background: white; border: 1px solid #e2e7ef; border-radius: 18px; padding: 32px; box-shadow: 0 16px 48px #15213a12; }}
.brand {{ font-size: 13px; font-weight: 800; letter-spacing: .16em; color: #52617a; }}
h1 {{ font-size: 25px; margin: 22px 0 8px; }}
p {{ color: #58657a; line-height: 1.55; }}
label {{ display: block; margin: 20px 0 7px; font-weight: 650; font-size: 14px; }}
input {{ width: 100%; border: 1px solid #cbd3df; border-radius: 9px; padding: 12px; font: inherit; }}
button {{ width: 100%; margin-top: 20px; border: 0; border-radius: 9px; padding: 13px; background: #172b4d; color: white; font: inherit; font-weight: 700; cursor: pointer; }}
button:disabled {{ opacity: .55; cursor: wait; }}
#status {{ min-height: 24px; margin-top: 16px; font-size: 14px; }}
</style>
</head>
<body>
<main>
<div class="brand">AXIS</div>
<h1>{heading}</h1>
<p>{description}</p>
{form}
<p id="status" role="status" aria-live="polite"></p>
</main>
<script nonce="{nonce}">{script}</script>
</body>
</html>"""
    response = HTMLResponse(html)
    response.headers["Cache-Control"] = "no-store, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        f"default-src 'none'; script-src 'nonce-{nonce}'; "
        "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'; connect-src 'self'"
    )
    return response


@router.get("/verify-email", response_class=HTMLResponse)
async def verify_email_page(token: str = Query(min_length=20, max_length=256)):
    form = '<button id="submit" type="button">Verify email address</button>'
    script = """
const token = new URLSearchParams(location.search).get("token");
history.replaceState(null, "", location.pathname);
const button = document.getElementById("submit");
const status = document.getElementById("status");
button.addEventListener("click", async () => {
  button.disabled = true;
  status.textContent = "Verifying your email…";
  try {
    const response = await fetch("/api/v1/identity/email-verification/confirm", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({token})
    });
    if (!response.ok) throw new Error("This link is invalid, expired, or already used.");
    status.textContent = "Your email address has been verified. You may return to AXIS.";
    button.hidden = true;
  } catch (error) {
    status.textContent = error.message || "Verification could not be completed.";
    button.disabled = false;
  }
});
"""
    return _page(
        title="Verify email",
        heading="Verify your email",
        description="Confirm that this email address belongs to you. The secure link can be used once.",
        form=form,
        script=script,
    )


@router.get("/reset-password", response_class=HTMLResponse)
async def reset_password_page(token: str = Query(min_length=20, max_length=256)):
    form = """
<form id="reset-form">
<label for="password">New password</label>
<input id="password" name="password" type="password" minlength="12" maxlength="256"
       autocomplete="new-password" required>
<label for="confirm-password">Confirm new password</label>
<input id="confirm-password" name="confirm-password" type="password" minlength="12"
       maxlength="256" autocomplete="new-password" required>
<button id="submit" type="submit">Set new password</button>
</form>
"""
    script = """
const token = new URLSearchParams(location.search).get("token");
history.replaceState(null, "", location.pathname);
const form = document.getElementById("reset-form");
const button = document.getElementById("submit");
const status = document.getElementById("status");
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = document.getElementById("password").value;
  const confirmation = document.getElementById("confirm-password").value;
  if (password !== confirmation) {
    status.textContent = "The passwords do not match.";
    return;
  }
  button.disabled = true;
  status.textContent = "Updating your password…";
  try {
    const response = await fetch("/api/v1/identity/password-reset/confirm", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({token, new_password: password})
    });
    if (!response.ok) throw new Error("This link is invalid, expired, or already used, or the password does not meet policy.");
    status.textContent = "Your password has been changed and existing sessions revoked. You can sign in again.";
    form.hidden = true;
  } catch (error) {
    status.textContent = error.message || "Password reset could not be completed.";
    button.disabled = false;
  }
});
"""
    return _page(
        title="Reset password",
        heading="Choose a new password",
        description="Set a new password for your AXIS account. Existing sessions will be revoked.",
        form=form,
        script=script,
    )
