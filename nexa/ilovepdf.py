"""iLovePDF accounts: verify before selling, transfer by changing
the account email to the buyer's email — the same "auto email
change and sell" pattern as render.py.

REVERSE-ENGINEERED FROM THE LIVE SITE (2026-12-06, throwaway test
account; no user account touched):

LOGIN + VERIFY — REQUESTS (works, verified live just now):
  GET https://www.ilovepdf.com/login -> CSRF token (_csrf-ilovepdf)
  + session cookies (incl. the Cloudflare __cf_bm cookie).
  POST /login, form LoginForm[email] / LoginForm[password] + CSRF.
  Success = redirected to the homepage (https://www.ilovepdf.com/).
  Wrong password = stays on /login with the help-block text
  "Incorrect username or password."
  GET /user/info -> the full user record (JSON; sometimes
  double-encoded — a JSON string containing JSON — so both shapes
  are parsed). Fields: id, name, email, active (0 = email not
  verified), avatar, mode, premium (bool), country, loginkey (a
  credential — never logged, never kept in the record), can_trial,
  current_subscription, team_role, token (JWT — never kept),
  sus_rbt, custom_avatar, signatures_left, sms_left,
  certificates_left, intelligence_left, limits (44 per-tool
  {mb, files} caps).
  NOTE: POST /auth (the AJAX login endpoint) returns 403 from a
  fresh client (Cloudflare) — the form POST /login is the working
  path, so it is used, not /auth. active == 0 is NOT a rejection:
  the account logs in fine with an unverified email — it is
  recorded as a warning ("email not verified"), never a reject.

EMAIL CHANGE — BROWSER ONLY (requests is BLOCKED, confirmed live):
  Profile page GET /user/profile has two forms, both POST to
  /user/profile. The email-change form (id w1) is:
    UpdateEmailForm[password]  (current password, required)
    UpdateEmailForm[email]     (new email)
    UpdateEmailForm[email_repeat]
    UpdateEmailForm[verifyCode] (hidden — the reCAPTCHA v2 token)
  The submit is gated by Google reCAPTCHA v2 (sitekey
  6LfQ2EUUAAAAAFA9KAjHtEVjX80N606C0Vxwj55q). POSTing the change
  with no captcha token returns HTTP 200 with the profile page
  re-rendered and the validation error "The verification code is
  incorrect." So the transfer MUST go through a browser (fill the
  form, click the reCAPTCHA checkbox, submit) — exactly like
  Render's browser fallback. The exact endpoint IS implemented
  for requests as change_email_requests() (same payload, outcome
  classification, tests) — it accepts an optional browser-minted
  captcha_token, but is deliberately NOT wired into the live
  transfer: without a token it deterministically returns
  'captcha'.
  UNCONFIRMED: what happens after a SUCCESSFUL submit (a
  confirmation email with a link? an instant change?) — it needs a
  valid captcha token to observe, which the requests path cannot
  produce. The confirmation step therefore handles a plain GET
  token link (requests with the logged-in session cookies, else
  browser) and always finishes with a login verification
  (verify_ilovepdf_transfer) that reads the LIVE account email.
  The already-registered error text for iLovePDF is likewise NOT
  yet known — the code detects the generic shapes ("already
  registered", "already exists", "associated with") and the admin
  is told to report the exact wording if a new one appears.

FLOW (same as Render, corrected): buyer pays (crypto) -> bot asks
for THEIR email -> bot changes the account email to the buyer's
email (browser, via the proxy) -> confirmation email arrives ->
bot asks the buyer to PASTE the confirmation link (never click it)
-> the BOT opens it authenticated -> bot LOGS IN and verifies the
live account email -> transfer complete, buyer gets the password +
full capture. If the buyer's email is already an iLovePDF account,
tell them to send a different email (do not retry the same one).
If the transfer FAILS for any reason, give the buyer the OLD email
+ password (the original working credentials) and notify the ADMIN
with the exact reason. 15-minute watcher if the buyer never sends
the link -> same fallback.

The account password is stored ONLY so the transfer can log in —
never logged, never echoed, shown ONLY to the buyer after payment.
"""
import asyncio
import json
import logging
import os
import re

log = logging.getLogger(__name__)

from render import (
    BrowserDriver,
    BrowserUnavailableError,
    PlaywrightDriver,
    _nexa_admin_id,
    make_driver,
    parse_render_accounts,
    parse_single_credential,
    render_proxy,
)

# NEXA PORT (2026-12-06): adapted to the Nexa Style Shop base —
# config comes from nexa `config.py` (ILOVEPDF_CAPTURE_DIR,
# OWNER_ID / ADMIN_IDS); the admin add / bulk-add / buyer
# transfer-link flows live here as importable helpers
# (handle_ilovepdf_add, verify_ilovepdf_and_report,
# run_ilovepdf_bulk, start_ilovepdf_transfer,
# handle_ilovepdf_buyer_email, handle_ilovepdf_buyer_link,
# deliver_ilovepdf_fallback) for the wiring step to call from the
# bot handlers. DB access is duck-typed (see DB CONTRACT in the
# flow section); the DDL lives in accounts_schema.sql. The browser
# transfer runs through render.make_driver(), which already points
# at the sandboxed Chromium (/opt/hatch/bin/hatch-chromium-sandbox)
# with the egress proxy.
#
# NO PLAN PROMPT (hard rule): after the admin sends email:password
# the bot confirms receipt and starts background verification
# IMMEDIATELY. The bot reads the REAL plan itself (Premium/Free
# from /user/info). NEVER ask for a plan.
#
# PROXY FIX (nexa port): _ilovepdf_httpx_proxy() used to return
# only the proxy server WITHOUT its credentials, so requests
# through an authenticated egress proxy failed; it now delegates
# to render._render_httpx_proxy(), which rebuilds the full
# user:password@host URL.

ILP_BASE = "https://www.ilovepdf.com"
ILP_LOGIN_URL = ILP_BASE + "/login"
ILP_PROFILE_URL = ILP_BASE + "/user/profile"
ILP_USER_INFO_URL = ILP_BASE + "/user/info"
ILP_RECAPTCHA_SITEKEY = "6LfQ2EUUAAAAAFA9KAjHtEVjX80N606C0Vxwj55q"
ILP_USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")

# Every field a verification record must carry (missing -> None,
# rendered "—"). The test asserts this exact list is present.
ILOVEPDF_VERIFICATION_FIELDS = [
    ("user_id", "User ID"),
    ("name", "Name"),
    ("email", "Email"),
    ("active", "Email verified"),
    ("premium", "Premium"),
    ("plan", "Plan"),
    ("country", "Country"),
    ("mode", "Mode"),
    ("current_subscription", "Subscription"),
    ("team_role", "Team role"),
    ("can_trial", "Can trial"),
    ("signatures_left", "Signatures left"),
    ("sms_left", "SMS left"),
    ("certificates_left", "Certificates left"),
    ("intelligence_left", "Intelligence left"),
    ("limits_summary", "Tool limits"),
    ("limits", "Limits (detail)"),
    ("checked_at", "Checked at"),
]


def _order_buyer_id(order):
    """The buyer (Telegram user id) for an order dict. The nexa
    store's orders table uses `user_id`; the old selling-bot schema
    (which this module was ported from) used `buyer_id`. Using
    order["buyer_id"] directly raised KeyError and killed the whole
    iLovePDF transfer at the ack. Accept either key."""
    if not order:
        return None
    return order.get("buyer_id") or order.get("user_id")


def ilovepdf_capture_base_dir() -> str:
    """The base dir for iLovePDF verification captures: nexa
    config.ILOVEPDF_CAPTURE_DIR, else $ILOVEPDF_CAPTURE_DIR, else
    <this dir>/ilovepdf_captures."""
    try:
        import config as nexa_config
        base = getattr(nexa_config, "ILOVEPDF_CAPTURE_DIR", None)
        if base:
            return str(base)
    except Exception:
        pass
    env = (os.environ.get("ILOVEPDF_CAPTURE_DIR") or "").strip()
    if env:
        return env
    return ILP_CAPTURE_DIR


def ilovepdf_capture_dir(account_id) -> str:
    """The per-account capture dir (one subdir per account id)."""
    return os.path.join(ilovepdf_capture_base_dir(), str(account_id))


def ilovepdf_capture_paths(account_id) -> tuple:
    """(dashboard screenshot path, all-fields details image path)
    for an account id."""
    cap_dir = ilovepdf_capture_dir(account_id)
    return (os.path.join(cap_dir, "capture.png"),
            os.path.join(cap_dir, "details.png"))

# Failures where the browser would fail identically — no browser
# attempt is wasted on them (verification).
_ILP_VERIFY_TERMINAL_REASONS = ("wrong_password", "captcha",
                                "account_suspended")
# The link itself is bad (invalid/expired token) — retrying it or
# sending it to the browser changes nothing.
_ILP_CONFIRM_TERMINAL_REASONS = ("invalid_link", "link_expired")
# A definitive login failure during a re-check (the account itself
# is broken) — the watcher falls back instead of retrying forever.
_ILP_DEFINITIVE_CHECK_FAILURES = ("wrong_password", "captcha",
                                  "account_suspended")


def ilovepdf_proxy():
    """The Playwright proxy dict for ALL iLovePDF browser calls —
    the same proxy the sandbox uses (env vars, never logged)."""
    return render_proxy()


def _ilovepdf_httpx_proxy():
    """The same proxy as an httpx proxy URL (or None) — WITH its
    credentials. Delegates to render._render_httpx_proxy(), which
    rebuilds the full user:password@host URL; the old version here
    returned only the server and broke authenticated proxies.
    Never logged."""
    try:
        from render import _render_httpx_proxy
        return _render_httpx_proxy()
    except Exception:
        return None


def _ilp_headers(referer: str | None = None) -> dict:
    headers = {"User-Agent": ILP_USER_AGENT,
               "Accept": "text/html,application/xhtml+xml,application/xml;"
                         "q=0.9,*/*;q=0.8",
               "Accept-Language": "en-US,en;q=0.9"}
    if referer:
        headers["Referer"] = referer
    return headers


def empty_ilovepdf_record() -> dict:
    """A verification record with every field present, all None."""
    record = {key: None for key, _label in ILOVEPDF_VERIFICATION_FIELDS}
    record["capture_path"] = None
    record["details_path"] = None
    return record


def _format_record_value(key: str, value, masked: bool = False) -> str:
    """One record value as display text. None/empty -> "—"
    (checked, not missing). Masked: the account email and raw IDs
    are hidden until after payment."""
    if value is None or value == "":
        return "—"
    if key == "active":
        return "verified" if value in (1, True, "1") else "not verified"
    if key == "premium":
        return "Yes — Premium" if value in (1, True, "1") else "No — Free"
    if key == "email" and masked:
        return "hidden until purchase"
    if key == "user_id" and masked:
        text = str(value)
        return f"usr••••{text[-4:]}" if len(text) > 4 else "••••"
    if key == "limits" and isinstance(value, dict):
        return f"{len(value)} tools"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) if value else "—"
    return str(value)


def ilovepdf_verification_text(record: dict, masked: bool = False) -> str:
    """The full verification record as text — every field, in
    order, "—" when unfetchable. `masked=True` is the pre-purchase
    buyer proof (email hidden, raw IDs shortened)."""
    record = record or {}
    lines = []
    for key, label in ILOVEPDF_VERIFICATION_FIELDS:
        lines.append(f"{label}: "
                     f"{_format_record_value(key, record.get(key), masked)}")
    return "\n".join(lines)


def ilovepdf_verification_image(record: dict, path: str) -> str | None:
    """A details image for the verification record (the iLovePDF
    equivalent of the Telegram info.png): every field as a row, so
    the capture SHOWS all of it even when the dashboard screenshot
    does not. Returns the path on success, None on failure."""
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return None
    try:
        rows = [(label, _format_record_value(key, (record or {}).get(key)))
                for key, label in ILOVEPDF_VERIFICATION_FIELDS]
        try:
            font = ImageFont.truetype(
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 20)
            font_b = ImageFont.truetype(
                "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 20)
            font_h = ImageFont.truetype(
                "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 26)
        except Exception:
            font = ImageFont.load_default()
            font_b = font
            font_h = font
        width = 900
        row_h = 34
        height = 90 + row_h * len(rows) + 20
        img = Image.new("RGB", (width, height), (24, 24, 28))
        draw = ImageDraw.Draw(img)
        draw.text((24, 24), "iLovePDF account — verification",
                  fill=(255, 255, 255), font=font_h)
        checked = (record or {}).get("checked_at") or "—"
        draw.text((24, 58), f"Checked: {checked}",
                  fill=(150, 150, 160), font=font)
        y = 96
        for label, value in rows:
            draw.text((24, y), label, fill=(140, 180, 255), font=font_b)
            draw.text((330, y), str(value)[:60],
                      fill=(235, 235, 235), font=font)
            y += row_h
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".",
                    exist_ok=True)
        img.save(path, "PNG")
        return path if os.path.exists(path) else None
    except Exception as exc:
        log.warning("iLovePDF verification image failed: %s", exc)
        return None


def _limits_summary(limits: dict | None) -> str | None:
    """The per-tool limits as one short line (merge 100MB/25
    files, split 100MB/1 file, compress 200MB/2 files, …). The
    full dict stays in the record under "limits"."""
    if not isinstance(limits, dict) or not limits:
        return None
    parts = []
    for tool in ("merge", "split", "compress", "officepdf", "wordpdf",
                 "powerpointpdf", "excelpdf", "pdfoffice", "pdfword"):
        entry = limits.get(tool)
        if isinstance(entry, dict):
            parts.append(f"{tool} {entry.get('mb')}MB/"
                         f"{entry.get('files')} files")
    return ", ".join(parts) if parts else f"{len(limits)} tools"


def _record_from_user_info(user: dict) -> dict:
    """The verification record from a /user/info user dict. The
    password, loginkey and token are NEVER copied into the record
    (credentials — never logged, never shown)."""
    record = empty_ilovepdf_record()
    record["user_id"] = str(user.get("id")) if user.get("id") else None
    record["name"] = user.get("name") or None
    record["email"] = user.get("email") or None
    record["active"] = user.get("active")
    record["premium"] = user.get("premium")
    record["plan"] = ("Premium" if user.get("premium") else "Free")
    record["country"] = user.get("country") or None
    record["mode"] = user.get("mode")
    record["current_subscription"] = user.get("current_subscription")
    record["team_role"] = user.get("team_role")
    record["can_trial"] = user.get("can_trial")
    record["signatures_left"] = user.get("signatures_left")
    record["sms_left"] = user.get("sms_left")
    record["certificates_left"] = user.get("certificates_left")
    record["intelligence_left"] = user.get("intelligence_left")
    limits = user.get("limits") if isinstance(user.get("limits"), dict) \
        else None
    record["limits"] = limits
    record["limits_summary"] = _limits_summary(limits)
    import datetime as _dt
    record["checked_at"] = _dt.datetime.now(
        _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return record


def parse_ilovepdf_accounts(text: str):
    """Bulk-add lines (email:password, one per line). Same parser
    as Render's — the format is identical."""
    return parse_render_accounts(text)


# --- Verify: requests (login + /user/info) ---------------------------------
def _parse_user_info(text: str) -> dict | None:
    """The /user/info body as the user dict, or None. The endpoint
    returns JSON, sometimes double-encoded (a JSON string holding
    JSON) — both shapes are accepted."""
    try:
        data = json.loads(text or "")
    except Exception:
        return None
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except Exception:
            return None
    if isinstance(data, dict):
        user = data.get("user")
        return user if isinstance(user, dict) else None
    return None


async def _login_requests_attempt(client, email: str,
                                 password: str) -> dict:
    """One requests login attempt: GET /login (CSRF + cookies) ->
    POST /login (LoginForm) -> GET /user/info. Returns the result
    dict. Raises on transport failures (the caller retries those).
    The password is only ever sent to ilovepdf.com — never logged,
    never returned."""
    login_page = await client.get(ILP_LOGIN_URL,
                                  headers=_ilp_headers())
    if login_page.status_code != 200:
        return {"ok": False, "reason": "network_error",
                "detail": f"GET /login returned HTTP "
                          f"{login_page.status_code}"}
    match = re.search(r'name="_csrf-ilovepdf" value="([^"]+)"',
                      login_page.text or "")
    csrf = match.group(1) if match else None
    if not csrf:
        return {"ok": False, "reason": "unknown",
                "detail": "the login page carries no CSRF token"}
    response = await client.post(
        ILP_LOGIN_URL,
        data={"_csrf-ilovepdf": csrf,
              "LoginForm[email]": email,
              "LoginForm[password]": password},
        headers={**_ilp_headers(ILP_LOGIN_URL),
                 "Content-Type": "application/x-www-form-urlencoded"})
    text = response.text or ""
    final_url = str(getattr(response, "url", "") or "")
    if "Incorrect username or password." in text:
        return {"ok": False, "reason": "wrong_password",
                "detail": "iLovePDF says: Incorrect username or password."}
    if "captcha" in text.lower() and "/login" in final_url:
        return {"ok": False, "reason": "captcha",
                "detail": "iLovePDF asks for a captcha on login"}
    if "/login" in final_url and "ilovepdf.com" in final_url:
        # Still on the login page with no explicit error — the login
        # did not take effect.
        return {"ok": False, "reason": "wrong_password",
                "detail": "login did not complete (still on the login "
                          "page)"}
    info = await client.get(ILP_USER_INFO_URL,
                            headers=_ilp_headers(ILP_BASE + "/"))
    user = _parse_user_info(info.text or "")
    if user is None:
        return {"ok": False, "reason": "unknown",
                "detail": "/user/info did not return a user record "
                          "after login"}
    if str(user.get("email") or "").strip().lower() \
            != (email or "").strip().lower():
        return {"ok": False, "reason": "account_mismatch",
                "detail": "logged in, but the account is not the one "
                          "that was added"}
    record = _record_from_user_info(user)
    result = {"ok": True, "record": record,
              "plan": record["plan"], "premium": record["premium"],
              "checked_at": record["checked_at"]}
    if record["active"] in (0, False, "0"):
        # The email was never verified — the account still logs in
        # and works, so this is a WARNING for the admin, not a
        # rejection.
        result["warnings"] = ["the account email is not verified "
                              "(active=0)"]
    return result


async def verify_ilovepdf_account_requests(
        email: str, password: str, http_client=None,
        max_attempts: int = 3,
        backoff_seconds=(2.0, 4.0)) -> dict:
    """Verify an iLovePDF account via requests (no browser): POST
    /login -> GET /user/info. Up to 3 attempts; a credential
    failure (wrong_password / captcha / account_mismatch) is
    terminal — the browser would fail identically. Returns
    {"ok": True, "record": {...}, "path": "requests", "attempts": n}
    or {"ok": False, "reason": ..., "detail": ..., "path":
    "requests", "attempts": n}."""
    own_client = http_client is None
    client = http_client
    attempts = 0
    last = {"ok": False, "reason": "unknown",
            "detail": "no attempt ran"}
    try:
        if client is None:
            import httpx
            client = httpx.AsyncClient(
                proxy=_ilovepdf_httpx_proxy(), timeout=30.0,
                follow_redirects=True,
                headers=_ilp_headers())
        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            try:
                result = await _login_requests_attempt(
                    client, email, password)
            except Exception as exc:
                result = {"ok": False, "reason": "network_error",
                          "detail": f"{type(exc).__name__}: "
                                    f"{str(exc)[:200]}"}
            if result.get("ok"):
                result["path"] = "requests"
                result["attempts"] = attempts
                log.info("ilovepdf verify (requests): succeeded on "
                         "attempt %d/%d", attempts, max_attempts)
                return result
            last = result
            log.warning("ilovepdf verify (requests): attempt %d/%d "
                        "failed: %s — %s", attempt, max_attempts,
                        result.get("reason"),
                        (result.get("detail") or "")[:120])
            if result.get("reason") in _ILP_VERIFY_TERMINAL_REASONS \
                    or result.get("reason") == "account_mismatch":
                break  # the browser would fail identically
            if attempt < max_attempts:
                delay = 0
                if backoff_seconds:
                    delay = backoff_seconds[min(
                        attempt - 1, len(backoff_seconds) - 1)]
                if delay:
                    await asyncio.sleep(delay)
        last = dict(last)
        last["path"] = "requests"
        last["attempts"] = attempts
        return last
    finally:
        if own_client and client is not None:
            try:
                await client.aclose()
            except Exception:
                pass


def _detect_ilp_failure(text: str) -> str | None:
    """The failure reason from a browser page's text, or None."""
    low = (text or "").lower()
    if "incorrect username or password" in low:
        return "wrong_password"
    if "captcha" in low or "verify you are human" in low:
        return "captcha"
    if "suspended" in low or "banned" in low \
            or "account has been disabled" in low:
        return "account_suspended"
    if "verification code is incorrect" in low:
        return "captcha"
    if "already registered" in low or "already exists" in low \
            or "account already exists" in low \
            or "associated with a different" in low \
            or "email already in use" in low:
        return "email_in_use"
    return None


async def _login_ilovepdf_browser(driver: BrowserDriver, email: str,
                                  password: str) -> dict:
    """Log into ilovepdf.com in the browser (through the proxy):
    goto /login, fill Email + Password, click "Log in". Returns
    {"ok": True} or {"ok": False, "reason", "detail"}."""
    await driver.goto(ILP_LOGIN_URL)
    await asyncio.sleep(1)
    await driver.fill_label("Email", email)
    await driver.fill_label("Password", password)
    try:
        await driver.click_button("Log in")
    except Exception:
        await driver.click_button("Login")
    await asyncio.sleep(2)
    text = await driver.page_text() or ""
    failure = _detect_ilp_failure(text)
    if failure:
        return {"ok": False, "reason": failure,
                "detail": f"login failed: {failure}"}
    return {"ok": True}


def _parse_ilovepdf_profile_text(text: str) -> dict:
    """The verification record from the logged-in profile page's
    visible text (browser path). Only what the page shows is kept
    — the rest stays None ("—")."""
    record = empty_ilovepdf_record()
    import datetime as _dt
    record["checked_at"] = _dt.datetime.now(
        _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    email = re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text or "")
    if email:
        record["email"] = email.group(0)
    name = re.search(r"(?:Name|name)[:\s]+([^\n]{1,60})", text or "")
    if name:
        record["name"] = name.group(1).strip()
    if re.search(r"\bpremium\b", text or "", re.IGNORECASE):
        record["premium"] = True
        record["plan"] = "Premium"
    else:
        record["premium"] = False
        record["plan"] = "Free"
    return record


async def _verify_ilovepdf_account_browser(
        email: str, password: str, driver: BrowserDriver | None = None,
        on_progress=None, capture_path: str | None = None,
        details_path: str | None = None) -> dict:
    """The browser verification: log in (proxy), open the profile,
    take the dashboard screenshot + the all-fields details image,
    read the account state from the page. Returns {"ok": True,
    "record", "plan", "premium", "checked_at"} or {"ok": False,
    "reason", "detail"}."""
    own_driver = driver is None
    driver = driver or make_driver()
    try:
        if on_progress is not None:
            await on_progress("logging into iLovePDF…")
        login = await _login_ilovepdf_browser(driver, email, password)
        if not login.get("ok"):
            return login
        if on_progress is not None:
            await on_progress("reading the account…")
        await driver.goto(ILP_PROFILE_URL)
        await asyncio.sleep(2)
        text = await driver.page_text() or ""
        failure = _detect_ilp_failure(text)
        if failure and failure != "email_in_use":
            return {"ok": False, "reason": failure,
                    "detail": f"profile read failed: {failure}"}
        record = _parse_ilovepdf_profile_text(text)
        record["email"] = record["email"] or email
        if capture_path:
            shot = await driver.screenshot(capture_path)
            record["capture_path"] = shot
        if details_path:
            record["details_path"] = ilovepdf_verification_image(
                record, details_path)
        return {"ok": True, "record": record, "plan": record["plan"],
                "premium": record["premium"],
                "checked_at": record["checked_at"],
                "warnings": []}
    except BrowserUnavailableError as exc:
        return {"ok": False, "reason": "browser_unavailable",
                "detail": str(exc)}
    except Exception as exc:
        return {"ok": False, "reason": "unknown", "detail": str(exc)}
    finally:
        if own_driver:
            await driver.close()


async def verify_ilovepdf_account(
        email: str, password: str, driver: BrowserDriver | None = None,
        on_progress=None, capture_path: str | None = None,
        details_path: str | None = None, http_client=None,
        max_attempts: int = 3,
        backoff_seconds=(2.0, 4.0)) -> dict:
    """Verify an iLovePDF account — REQUESTS FIRST (POST /login ->
    GET /user/info, up to 3 attempts), browser only as a
    last-resort fallback (the sandboxed Chromium, proxy). Pass
    driver=<BrowserDriver> (and no http_client) to skip requests
    and use the browser directly (tests do this). Requests down +
    no browser -> {"ok": False, "reason":
    "verification_unavailable", "detail": "...could not reach
    iLovePDF to verify this account (requests failed: <reason>; no
    browser available:...). Retry later — the login was NOT
    blamed."} — an environment failure, never a credential blame.
    On requests success the PIL details image IS generated;
    capture_path stays None (no dashboard screenshot without a
    browser)."""
    if http_client is None and driver is not None:
        return await _verify_ilovepdf_account_browser(
            email, password, driver, on_progress, capture_path,
            details_path)
    req = await verify_ilovepdf_account_requests(
        email, password, http_client=http_client,
        max_attempts=max_attempts, backoff_seconds=backoff_seconds)
    if req.get("ok"):
        record = req.get("record") or {}
        if details_path:
            record["details_path"] = ilovepdf_verification_image(
                record, details_path)
            req["details_path"] = record["details_path"]
        req["capture_path"] = record.get("capture_path")
        return req
    if req.get("reason") in _ILP_VERIFY_TERMINAL_REASONS \
            or req.get("reason") == "account_mismatch":
        return req
    log.warning("ilovepdf verify: requests path failed after %d "
                "attempts (%s) — falling back to the browser",
                req.get("attempts"), req.get("reason"))
    if on_progress is not None:
        try:
            await on_progress("the quick check failed — retrying in "
                              "the browser…")
        except Exception:
            pass
    try:
        result = await _verify_ilovepdf_account_browser(
            email, password, driver, on_progress, capture_path,
            details_path)
    except BrowserUnavailableError as exc:
        result = {"ok": False, "reason": "browser_unavailable",
                  "detail": str(exc)}
    except Exception as exc:
        result = {"ok": False, "reason": "unknown", "detail": str(exc)}
    if not result.get("ok") \
            and result.get("reason") == "browser_unavailable":
        return {"ok": False, "reason": "verification_unavailable",
                "detail": "could not reach iLovePDF to verify this "
                          "account (requests failed: "
                          f"{req.get('reason')}; no browser available: "
                          f"{result.get('detail')}). Retry later — the "
                          "login was NOT blamed.",
                "requests_attempts": req.get("attempts"),
                "requests_error": req.get("reason")}
    if result.get("ok"):
        result["path"] = "browser"
        result["requests_error"] = req.get("reason")
        result["requests_attempts"] = req.get("attempts")
    return result


# --- Email change: the captured endpoint (requests) + the live transfer -----
# The endpoint (POST /user/profile, form w1) is implemented for
# requests below (change_email_requests) and classified + tested —
# but the LIVE transfer stays browser-only: the server demands a
# valid reCAPTCHA v2 token that only a browser can mint (see the
# module docstring). Wiring the requests attempt into the live
# transfer would only add a POST that deterministically fails
# with "captcha".
# "unknown" is terminal here on purpose: the submit may already
# have happened, so a blind resubmit could double-submit the
# form. Only a transport failure (no submit reached the server)
# is retried.
_ILP_CHANGE_TERMINAL_REASONS = ("wrong_password", "captcha",
                                "email_in_use", "account_mismatch",
                                "unknown")


def _parse_ilp_profile_csrf(html: str) -> str | None:
    """The _csrf-ilovepdf token from a /user/profile page, or
    None."""
    match = re.search(r'name="_csrf-ilovepdf" value="([^"]+)"',
                      html or "")
    return match.group(1) if match else None


def _classify_ilp_change_response(text: str) -> dict:
    """Classify a POST /user/profile response (the email-change
    submit). Order matters: the specific Yii error is checked
    before the generic "captcha" substring (the re-rendered
    profile page itself contains the word "captcha" in the widget
    markup), and success phrases are checked before the generic
    captcha mention for the same reason."""
    low = (text or "").lower()
    if "verification code is incorrect" in low:
        return {"ok": False, "reason": "captcha",
                "detail": "iLovePDF says: The verification code is "
                          "incorrect. (The email-change form needs a "
                          "valid reCAPTCHA v2 token.)"}
    if "already registered" in low or "already exists" in low \
            or "account already exists" in low \
            or "associated with a different" in low \
            or "email already in use" in low:
        return {"ok": False, "reason": "email_in_use",
                "detail": "the new email already has an iLovePDF "
                          "account (or is otherwise rejected)"}
    if "incorrect username or password" in low:
        return {"ok": False, "reason": "wrong_password",
                "detail": "iLovePDF says: Incorrect username or "
                          "password."}
    if "confirmation" in low or "verification email" in low \
            or "check your inbox" in low or "verify your email" in low:
        return {"ok": True, "status": "email_sent",
                "detail": "verification email sent to the new address"}
    if "pending" in low and ("email" in low or "verif" in low):
        return {"ok": True, "status": "pending",
                "detail": "the email change is pending verification"}
    if "captcha" in low:
        return {"ok": False, "reason": "captcha",
                "detail": "iLovePDF asks for a captcha on the "
                          "email change"}
    return {"ok": False, "reason": "unknown",
            "detail": "the email was submitted but iLovePDF did not "
                      "confirm a verification email was sent"}


async def _change_email_requests_attempt(client, email: str,
                                         password: str, new_email: str,
                                         captcha_token=None) -> dict:
    """One requests email-change attempt: log in (POST /login) ->
    GET /user/profile (CSRF) -> POST /user/profile (the w1
    UpdateEmailForm). Raises on transport failures. The password
    is only ever sent to ilovepdf.com — never logged, never
    returned."""
    login = await _login_requests_attempt(client, email, password)
    if not login.get("ok"):
        return login
    profile = await client.get(ILP_PROFILE_URL,
                               headers=_ilp_headers(ILP_BASE + "/"))
    if profile.status_code != 200:
        return {"ok": False, "reason": "network_error",
                "detail": f"GET /user/profile returned HTTP "
                          f"{profile.status_code}"}
    csrf = _parse_ilp_profile_csrf(profile.text or "")
    if not csrf:
        return {"ok": False, "reason": "unknown",
                "detail": "the profile page carries no CSRF token"}
    response = await client.post(
        ILP_PROFILE_URL,
        data={"_csrf-ilovepdf": csrf,
              "UpdateEmailForm[password]": password,
              "UpdateEmailForm[email]": new_email,
              "UpdateEmailForm[email_repeat]": new_email,
              "UpdateEmailForm[verifyCode]": captcha_token or ""},
        headers={**_ilp_headers(ILP_PROFILE_URL),
                 "Content-Type": "application/x-www-form-urlencoded"})
    return _classify_ilp_change_response(response.text or "")


async def change_email_requests(
        email: str, password: str, new_email: str,
        captcha_token=None, http_client=None,
        max_attempts: int = 3,
        backoff_seconds=(2.0, 4.0)) -> dict:
    """Change an iLovePDF account email via REQUESTS — the exact
    endpoint captured live (2026-12-06, authenticated session on
    account #1): POST https://www.ilovepdf.com/user/profile,
    form w1 (UpdateEmailForm[password] / [email] / [email_repeat]
    / [verifyCode] + _csrf-ilovepdf).

    `captcha_token` is the Google reCAPTCHA v2 token for the
    profile widget (sitekey 6LfQ2EUUAAAAAFA9KAjHtEVjX80N606C0Vxwj55q).
    WITHOUT a token the server returns HTTP 200 with "The
    verification code is incorrect." — that is the LIVE behaviour
    (probed with the current email as the new email, a no-op):
    a token cannot be minted via requests, so on the real site
    this function deterministically returns {"ok": False,
    "reason": "captcha"} unless a browser-minted token is passed
    in. It is therefore NOT wired into the live transfer (the
    browser path mints the token by clicking the checkbox); it
    exists so the endpoint, payload and outcome classification
    are implemented and tested, not just documented.

    Returns {"ok": True, "status": "email_sent"|"pending",
    "path": "requests", "attempts": n} or {"ok": False,
    "reason": <email_in_use|captcha|wrong_password|network_error|
    unknown>, "detail": ..., "path": "requests", "attempts": n}.
    Up to 3 attempts; a credential/captcha/registered failure is
    terminal (retrying changes nothing), and so is "unknown" (the
    submit may already have happened — never resubmit blindly).
    Only a transport failure is retried."""
    own_client = http_client is None
    client = http_client
    attempts = 0
    last = {"ok": False, "reason": "unknown",
            "detail": "no attempt ran"}
    try:
        if client is None:
            import httpx
            client = httpx.AsyncClient(
                proxy=_ilovepdf_httpx_proxy(), timeout=30.0,
                follow_redirects=True,
                headers=_ilp_headers())
        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            try:
                result = await _change_email_requests_attempt(
                    client, email, password, new_email,
                    captcha_token=captcha_token)
            except Exception as exc:
                result = {"ok": False, "reason": "network_error",
                          "detail": f"{type(exc).__name__}: "
                                    f"{str(exc)[:200]}"}
            if result.get("ok"):
                result["path"] = "requests"
                result["attempts"] = attempts
                log.info("ilovepdf change-email (requests): succeeded "
                         "on attempt %d/%d", attempts, max_attempts)
                return result
            last = result
            log.warning("ilovepdf change-email (requests): attempt "
                        "%d/%d failed: %s — %s", attempt, max_attempts,
                        result.get("reason"),
                        (result.get("detail") or "")[:120])
            if result.get("reason") in _ILP_CHANGE_TERMINAL_REASONS:
                break  # retrying a captcha/credential verdict helps
                       # nothing
            if attempt < max_attempts:
                delay = 0
                if backoff_seconds:
                    delay = backoff_seconds[min(
                        attempt - 1, len(backoff_seconds) - 1)]
                if delay:
                    await asyncio.sleep(delay)
        last = dict(last)
        last["path"] = "requests"
        last["attempts"] = attempts
        return last
    finally:
        if own_client and client is not None:
            try:
                await client.aclose()
            except Exception:
                pass


# --- Transfer: BROWSER ONLY (requests is reCAPTCHA-blocked) -----------------
async def transfer_ilovepdf_account(
        account: dict, buyer_email: str,
        driver: BrowserDriver | None = None,
        on_progress=None) -> dict:
    """Transfer an iLovePDF account to the buyer's email — BROWSER
    ONLY. The email-change submit is gated by Google reCAPTCHA v2
    ("The verification code is incorrect." without a token): the
    exact endpoint is implemented for requests as
    change_email_requests(), but the token can only be minted by a
    browser, so the live transfer logs in (proxy), opens
    /user/profile, opens the email-change form, fills the current
    password + new email + repeat, clicks the reCAPTCHA checkbox,
    submits, and reads what iLovePDF says.

    Returns {"ok": True, "status": "email_sent"} (the confirmation
    email was sent — the buyer then PASTES the link, the bot
    confirms it) or {"ok": False, "reason": <email_in_use|captcha|
    wrong_password|account_suspended|unknown>, "detail": ...}.
    The success text after a valid submit is UNCONFIRMED (it needs
    a real captcha token to observe) — "confirmation" / "verification
    email" / "check your inbox" in the page text counts as sent;
    anything else explicit counts as a failure. The stored password
    is only ever typed into iLovePDF's forms — never logged, never
    returned."""
    own_driver = driver is None
    driver = driver or make_driver()
    try:
        if on_progress is not None:
            await on_progress("transfer started — logging into "
                              "iLovePDF…")
        login = await _login_ilovepdf_browser(driver, account["email"],
                                              account["password"])
        if not login.get("ok"):
            return login
        if on_progress is not None:
            await on_progress("logged in — opening the profile…")
        await driver.goto(ILP_PROFILE_URL)
        await asyncio.sleep(1)
        # Reveal the email-change form (the "Change" button next to
        # the email; the account form has one too, so use the id).
        try:
            await driver.click_selector("#email-change-btn")
        except Exception:
            pass  # the form may already be visible
        await asyncio.sleep(1)
        await driver.fill_label("Password", account["password"])
        await driver.fill_label("New Email", buyer_email)
        await driver.fill_label("Re-enter the new email", buyer_email)
        if on_progress is not None:
            await on_progress("solving the captcha check…")
        try:
            await driver.click_recaptcha()
        except Exception as exc:
            return {"ok": False, "reason": "captcha",
                    "detail": "the reCAPTCHA checkbox could not be "
                              f"clicked: {exc}"}
        try:
            await driver.click_selector("#save-btn")
        except Exception:
            await driver.click_button("Save")
        await asyncio.sleep(2)
        text = await driver.page_text() or ""
        failure = _detect_ilp_failure(text)
        if failure == "email_in_use":
            return {"ok": False, "reason": "email_in_use",
                    "detail": "the buyer's email already has an "
                              "iLovePDF account (or is otherwise "
                              "rejected)"}
        if failure:
            return {"ok": False, "reason": failure,
                    "detail": f"email change failed: {failure}"}
        low = text.lower()
        if "confirmation" in low or "verification email" in low \
                or "check your inbox" in low or "verify your email" in low:
            if on_progress is not None:
                await on_progress("verification email sent to the "
                                  "buyer…")
            return {"ok": True, "status": "email_sent",
                    "path": "browser",
                    "detail": "verification email sent to the buyer's "
                              "inbox"}
        # No explicit confirmation text — the change may still have
        # gone through; report it as uncertain, not failed.
        return {"ok": False, "reason": "unknown",
                "detail": "the email was submitted but iLovePDF did "
                          "not confirm a verification email was sent"}
    except BrowserUnavailableError as exc:
        return {"ok": False, "reason": "browser_unavailable",
                "detail": str(exc)}
    except Exception as exc:
        return {"ok": False, "reason": "unknown", "detail": str(exc)}
    finally:
        if own_driver:
            await driver.close()


# --- Confirmation link: the buyer pastes it, the BOT clicks it -------------
_ILP_LINK_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def extract_ilovepdf_confirmation_link(text: str) -> str | None:
    """The first URL in the buyer's message that looks like an
    iLovePDF confirmation link: an ilovepdf.com URL carrying a
    token (or a verify/confirm path). Returns the URL, or None.
    The buyer pastes it — they must NOT click it; the bot opens it
    authenticated."""
    import urllib.parse

    for url in _ILP_LINK_RE.findall(text or ""):
        url = url.rstrip(").,")
        try:
            parsed = urllib.parse.urlparse(url)
        except ValueError:
            continue
        host = (parsed.hostname or "").lower()
        if host != "ilovepdf.com" and host != "www.ilovepdf.com" \
                and not host.endswith(".ilovepdf.com"):
            continue
        haystack = (parsed.path + "?" + parsed.query).lower()
        if "token" in haystack or "verify" in haystack \
                or "confirm" in haystack:
            return url
    return None


def _ilp_link_token(link: str) -> str | None:
    import urllib.parse

    try:
        query = urllib.parse.parse_qs(
            urllib.parse.urlparse(link or "").query)
    except ValueError:
        return None
    values = query.get("token") or []
    return (values[0] or "").strip() or None


def _ilp_confirm_link_error_reason(message: str) -> str:
    text = (message or "").lower()
    if "expir" in text:
        return "link_expired"
    if "invalid" in text or "not found" in text \
            or "no longer valid" in text:
        return "invalid_link"
    if "already" in text:
        return "already_verified"
    return "unknown"


async def confirm_ilovepdf_email_change_requests(
        account: dict, buyer_email: str, link: str,
        http_client=None, on_progress=None, max_attempts: int = 3,
        backoff_seconds=(2.0, 4.0)) -> dict:
    """Confirm an iLovePDF email change via requests: log in (POST
    /login, session cookies) -> GET the pasted link with those
    cookies (follow redirects) -> verify by login (the LIVE email
    read). Same retry policy as the transfer (3 attempts), except
    a bad link (invalid/expired token) is never retried. NOTE: the
    exact confirmation mechanism is UNCONFIRMED — it needs a valid
    captcha token to observe a real change. This handles a plain
    GET token link; anything else falls back to the browser.
    Returns the result with "path": "requests"."""
    own_client = http_client is None
    client = http_client
    attempts = 0
    last = {"ok": False, "reason": "unknown",
            "detail": "no attempt ran"}
    try:
        if client is None:
            import httpx
            client = httpx.AsyncClient(
                proxy=_ilovepdf_httpx_proxy(), timeout=30.0,
                follow_redirects=True,
                headers=_ilp_headers())
        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            try:
                result = await _confirm_ilp_requests_attempt(
                    client, account, buyer_email, link, on_progress)
            except Exception as exc:
                result = {"ok": False, "reason": "network_error",
                          "detail": f"{type(exc).__name__}: "
                                    f"{str(exc)[:200]}"}
            if result.get("ok"):
                result["path"] = "requests"
                result["attempts"] = attempts
                log.info("ilovepdf confirm (requests): succeeded on "
                         "attempt %d/%d", attempts, max_attempts)
                return result
            last = result
            log.warning("ilovepdf confirm (requests): attempt %d/%d "
                        "failed: %s — %s", attempt, max_attempts,
                        result.get("reason"),
                        (result.get("detail") or "")[:120])
            if result.get("reason") in _ILP_CONFIRM_TERMINAL_REASONS:
                break  # a bad token never becomes good by retrying
            if attempt < max_attempts:
                delay = 0
                if backoff_seconds:
                    delay = backoff_seconds[min(
                        attempt - 1, len(backoff_seconds) - 1)]
                if delay:
                    await asyncio.sleep(delay)
        last = dict(last)
        last["path"] = "requests"
        last["attempts"] = attempts
        return last
    finally:
        if own_client and client is not None:
            try:
                await client.aclose()
            except Exception:
                pass


async def _confirm_ilp_requests_attempt(client, account: dict,
                                        buyer_email: str, link: str,
                                        on_progress=None) -> dict:
    """One requests confirmation attempt: log in (POST /login) ->
    GET the pasted link authenticated -> verify by login (LIVE
    email read, buyer email first). Raises on transport failures."""
    login = await _login_requests_attempt(
        client, account["email"], account["password"])
    if not login.get("ok"):
        return login
    if on_progress is not None:
        await on_progress("confirming the link with iLovePDF…")
    response = await client.get(link, headers=_ilp_headers(ILP_BASE + "/"))
    text = response.text or ""
    low = text.lower()
    if "expir" in low and ("token" in low or "link" in low):
        return {"ok": False, "reason": "link_expired",
                "detail": "iLovePDF says the confirmation link has "
                          "expired"}
    if "invalid" in low and "token" in low:
        return {"ok": False, "reason": "invalid_link",
                "detail": "iLovePDF says the confirmation link is "
                          "invalid"}
    # The login verification (step 6): read the LIVE current email
    # with a fresh requests session state (the same client is
    # logged in — but the login email may have changed, so check
    # with the buyer email first, then the old one).
    verify = await verify_ilovepdf_transfer(
        account, buyer_email,
        check_fn=lambda em, pw: _check_ilp_requests(client, em, pw))
    if verify.get("verified"):
        return {"ok": True, "status": "verified",
                "current_email": verify.get("current_email"),
                "path": "requests",
                "detail": "confirmation link opened authenticated; "
                          "the live account email is now the buyer's"}
    if verify.get("current_email") is not None:
        return {"ok": False, "reason": "not_verified",
                "detail": "the link was opened but the account email "
                          "is still the old one",
                "current_email": verify.get("current_email")}
    return {"ok": False, "reason": verify.get("reason") or "unknown",
            "detail": verify.get("detail") or ""}


async def _check_ilp_requests(client, email: str,
                              password: str) -> dict:
    """The login+read primitive over requests: log in as `email`
    and read the current email from /user/info. Returns {"ok":
    True, "current_email": ...} or {"ok": False, "reason",
    "detail"}. Used by verify_ilovepdf_transfer on the requests
    path (the buyer email first, then the old one)."""
    try:
        result = await _login_requests_attempt(client, email, password)
    except Exception as exc:
        return {"ok": False, "reason": "network_error",
                "detail": f"{type(exc).__name__}: {str(exc)[:200]}"}
    if not result.get("ok"):
        return {"ok": False, "reason": result.get("reason") or "unknown",
                "detail": result.get("detail") or ""}
    record = result.get("record") or {}
    return {"ok": True, "current_email": record.get("email")}


async def _confirm_ilovepdf_browser(account: dict, buyer_email: str,
                                    link: str,
                                    driver: BrowserDriver | None = None,
                                    on_progress=None) -> dict:
    """The browser confirmation: log in with the account's stored
    credentials (the OLD email — still the login while the change
    is pending), open the pasted confirmation link in that
    AUTHENTICATED session, then read the account's LIVE current
    email. Returns {"ok": True, "status": "verified",
    "current_email": ...} or {"ok": False, "reason": ..., "detail":
    ...}."""
    own_driver = driver is None
    driver = driver or make_driver()
    try:
        if on_progress is not None:
            await on_progress("confirming the link in the browser…")
        login = await _login_ilovepdf_browser(driver, account["email"],
                                              account["password"])
        if not login.get("ok"):
            return login
        await driver.goto(link)
        await asyncio.sleep(2)
        text = await driver.page_text() or ""
        low = text.lower()
        if "expir" in low:
            return {"ok": False, "reason": "link_expired",
                    "detail": "iLovePDF says the confirmation link "
                              "has expired"}
        if "invalid" in low and "token" in low:
            return {"ok": False, "reason": "invalid_link",
                    "detail": "iLovePDF says the confirmation link "
                              "is invalid"}
        # Step 6: read the LIVE current email (logged in).
        verify = await verify_ilovepdf_transfer(
            account, buyer_email,
            check_fn=lambda em, pw: _check_ilp_browser(driver, em, pw))
        if verify.get("verified"):
            return {"ok": True, "status": "verified",
                    "current_email": verify.get("current_email"),
                    "path": "browser",
                    "detail": "confirmation link opened authenticated; "
                              "the live account email is now the buyer's"}
        if verify.get("current_email") is not None:
            if "invalid" in low and "token" in low:
                return {"ok": False, "reason": "invalid_link",
                        "detail": "iLovePDF rejected the confirmation "
                                  "link and the account email is still "
                                  "the old one",
                        "current_email": verify.get("current_email")}
            return {"ok": False, "reason": "not_verified",
                    "detail": "the link was opened but the account "
                              "email is still the old one",
                    "current_email": verify.get("current_email")}
        return {"ok": False, "reason": verify.get("reason") or "unknown",
                "detail": verify.get("detail") or ""}
    except BrowserUnavailableError as exc:
        return {"ok": False, "reason": "browser_unavailable",
                "detail": str(exc)}
    except Exception as exc:
        return {"ok": False, "reason": "unknown", "detail": str(exc)}
    finally:
        if own_driver:
            await driver.close()


async def _check_ilp_browser(driver: BrowserDriver, email: str,
                             password: str) -> dict:
    """The login+read primitive over the browser: log in as
    `email`, open /user/profile, read the current email from the
    "New Email" field's value (fallback: the first email in the
    page text)."""
    login = await _login_ilovepdf_browser(driver, email, password)
    if not login.get("ok"):
        return {"ok": False, "reason": login.get("reason") or "unknown",
                "detail": login.get("detail") or ""}
    await driver.goto(ILP_PROFILE_URL)
    await asyncio.sleep(1)
    current = await driver.read_input_value("New Email")
    if current:
        return {"ok": True, "current_email": current}
    text = await driver.page_text() or ""
    match = re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text)
    if match:
        return {"ok": True, "current_email": match.group(0)}
    return {"ok": False, "reason": "email_not_found",
            "detail": "logged in but the profile shows no email"}


async def confirm_ilovepdf_email_change(
        account: dict, buyer_email: str, link: str,
        driver: BrowserDriver | None = None,
        on_progress=None, http_client=None, max_attempts: int = 3,
        backoff_seconds=(2.0, 4.0)) -> dict:
    """Confirm an iLovePDF email change from the buyer's pasted
    link. REQUESTS FIRST (login -> GET the link authenticated ->
    verify by login), up to 3 attempts; on a non-link failure fall
    back to the browser (login -> open the link authenticated ->
    verify by login). A bad link (invalid/expired token) is NEVER
    retried and NEVER sent to the browser. The result carries
    "path": "requests" or "browser" (plus "requests_attempts" /
    "requests_error" when the browser ran after requests failed).
    Pass driver=<BrowserDriver> (and no http_client) to use the
    browser directly."""
    if http_client is None and driver is not None:
        result = await _confirm_ilovepdf_browser(
            account, buyer_email, link, driver, on_progress)
        result["path"] = "browser"
        return result
    req = await confirm_ilovepdf_email_change_requests(
        account, buyer_email, link, http_client=http_client,
        on_progress=on_progress, max_attempts=max_attempts,
        backoff_seconds=backoff_seconds)
    if req.get("ok"):
        return req
    if req.get("reason") in _ILP_CONFIRM_TERMINAL_REASONS:
        log.warning("ilovepdf confirm: %s — no browser fallback, the "
                    "link itself is bad", req.get("reason"))
        return req
    log.warning("ilovepdf confirm: requests path failed after %d "
                "attempts (%s) — falling back to the browser",
                req.get("attempts"), req.get("reason"))
    if on_progress is not None:
        try:
            await on_progress("the quick confirmation failed — "
                              "retrying in the browser…")
        except Exception:
            pass
    result = await _confirm_ilovepdf_browser(
        account, buyer_email, link, driver, on_progress)
    result["path"] = "browser"
    result["requests_error"] = req.get("reason")
    result["requests_attempts"] = req.get("attempts")
    return result


async def verify_ilovepdf_transfer(account: dict, buyer_email: str,
                                   check_fn=None) -> dict:
    """Step 6 of the transfer, standalone: LOG IN and READ the
    account's LIVE current email — never trust that a confirmation
    link was clicked. The login email depends on whether the change
    took effect: once confirmed, the account's login IS the buyer's
    email (the old email stops working), so try the BUYER's email
    first; if that login fails (the change has not taken effect
    yet) log in with the OLD email and read what it shows.

    Returns {"verified": True, "current_email": ...} or
    {"verified": False, "current_email": ...} (the change has not
    taken effect) or {"verified": False, "reason": ..., "detail":
    ...} when NEITHER login works (the OLD login's failure decides:
    a definitive failure means the account cannot be checked; a
    transient one means retry later — the new-email login failing
    is EXPECTED while the change is pending). `check_fn(email,
    password)` is the login+read primitive (default: requests via
    _check_ilp_requests with a fresh client); injectable for tests.
    Used by the confirmation step and by the 15-minute watcher."""
    if check_fn is None:
        async def check_fn(email, password):
            import httpx
            async with httpx.AsyncClient(
                    proxy=_ilovepdf_httpx_proxy(), timeout=30.0,
                    follow_redirects=True,
                    headers=_ilp_headers()) as client:
                return await _check_ilp_requests(client, email, password)
    password = account["password"]
    old_email = account["email"]
    buyer = (buyer_email or "").strip()
    try:
        new_result = await check_fn(buyer, password)
    except Exception as exc:
        new_result = {"ok": False, "reason": "unknown",
                      "detail": str(exc)[:200]}
    if new_result.get("ok"):
        current = (new_result.get("current_email") or "").strip().lower()
        if current == buyer.lower():
            return {"ok": True, "verified": True,
                    "current_email": current}
        return {"ok": True, "verified": False,
                "current_email": current}
    try:
        old_result = await check_fn(old_email, password)
    except Exception as exc:
        old_result = {"ok": False, "reason": "unknown",
                      "detail": str(exc)[:200]}
    if old_result.get("ok"):
        current = (old_result.get("current_email") or "").strip().lower()
        if current == buyer.lower():
            return {"ok": True, "verified": True,
                    "current_email": current}
        return {"ok": True, "verified": False,
                "current_email": current}
    return {"ok": False, "verified": False,
            "reason": old_result.get("reason")
            or new_result.get("reason") or "unknown",
            "detail": old_result.get("detail")
            or new_result.get("detail") or ""}


# --- Buyer delivery + 15-minute verification watcher ------------------------
def _load_record(account: dict):
    try:
        record = json.loads(account.get("verification") or "null")
        return record if isinstance(record, dict) else {}
    except Exception:
        return {}


def ilovepdf_delivery_message(account: dict, buyer_email: str,
                              order_id: int) -> str:
    """The buyer delivery, sent ONLY after the buyer pasted the
    confirmation link, the bot opened it authenticated, and the bot
    LOGGED IN and verified the account's live email is now the
    buyer's (verify_ilovepdf_transfer).

    AUTOMATIC, no admin confirmation: the admin already approved
    the account when it entered stock. The message gives the buyer
    EVERYTHING: the transfer status (VERIFIED — the new email is
    now ACTIVE, checked by login), the NEW email + the account
    PASSWORD (log in with the new email + this password right now),
    the FULL account summary (unmasked: the buyer has paid). NO
    confirmation-link instruction: the buyer already pasted the
    link and the bot confirmed it — there is nothing left for the
    buyer to click. Buyer-only: never send this to anyone but the
    buyer."""
    account = account or {}
    full = ilovepdf_full_proof(account)
    password = account.get("password") or "—"
    return (
        f"✅ Transfer complete — {buyer_email} is now the email on "
        "your iLovePDF account!\n\n"
        "📬 Transfer status: verified — the bot logged in and "
        "confirmed the account's live email is now yours.\n\n"
        "🔐 Your login (works right now):\n"
        f"Email: {buyer_email}\n"
        f"Password: {password}\n\n"
        "Log into ilovepdf.com with that email + password and the "
        "account is yours.\n\n"
        f"Order #{int(order_id)} — thank you!\n\n"
        f"{full}")


def _parse_ts(value):
    """An ISO-8601 UTC timestamp (or epoch seconds) as epoch
    seconds, or None."""
    import time as _time
    import datetime as _dt

    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    try:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        return int(_dt.datetime.fromisoformat(text).timestamp())
    except Exception:
        try:
            return int(float(value))
        except Exception:
            return None


class VerificationWatcher:
    """The 15-minute verification watcher (same pattern as the
    Render watcher and the crypto PaymentWatcher: a background
    asyncio task polling the DB, never blocking the bot's
    handlers).

    After a transfer is initiated (verification email sent), the
    buyer has 15 minutes to PASTE the confirmation link into the
    bot chat (they do NOT click it — the bot opens it
    authenticated). Every poll, transfers sitting in status
    "email_sent" for longer than the window get checked with
    verify_ilovepdf_transfer: log in with the BUYER's email first
    (the login once the change took effect), then the OLD email,
    and read the account's LIVE current email.
      - email now the BUYER's -> status "verified", buyer notified
        "transfer done, your new email is active".
      - email still the OLD one -> status "fallback_delivered": the
        buyer gets the OLD email + password (the original working
        credentials) so they can log in right away and change the
        email themselves later.
      - the check itself fails transiently (network, unknown) ->
        left for the next poll. A DEFINITIVE login failure
        (password changed / captcha / suspended) -> the fallback
        path too, plus an admin notification.
    The outcome is recorded on the transfer row (verified /
    fallback_delivered). `check_fn(email, password)` is the
    login+read primitive, injectable for tests; the default is the
    requests primitive (see verify_ilovepdf_transfer)."""

    def __init__(self, db, bot, check_fn=None,
                 poll_interval: int = 60,
                 window_seconds: int = 15 * 60):
        self.db = db
        self.bot = bot
        self.check_fn = check_fn
        self.poll_interval = poll_interval
        self.window_seconds = window_seconds
        self._running = False

    async def poll_once(self) -> dict:
        """One poll cycle. Returns {"verified": [...transfer ids...],
        "fallback": [...], "pending": n}."""
        import time as _time

        verified = []
        fallback = []
        now = int(_time.time())
        pending = self.db.list_ilovepdf_transfers(status="email_sent")
        for transfer in pending:
            updated = _parse_ts(transfer.get("updated_at"))
            if updated is not None and now - updated < self.window_seconds:
                continue  # still inside the 15-minute window
            account = self.db.get_ilovepdf_account(
                transfer["ilovepdf_account_id"])
            order = self.db.get_order(transfer["order_id"])
            if account is None or order is None:
                continue
            buyer_id = _order_buyer_id(order)
            buyer_email = transfer["buyer_email"]
            try:
                verify = await verify_ilovepdf_transfer(
                    account, buyer_email, check_fn=self.check_fn)
            except Exception as exc:
                log.warning("ilovepdf email check failed for transfer "
                            "%s: %s", transfer["id"], exc)
                continue
            if verify.get("verified"):
                self.db.set_ilovepdf_transfer_status(
                    transfer["id"], "verified",
                    "buyer sent the confirmation link; the bot "
                    "confirmed it and the live email is now the "
                    "buyer's",
                    verified=True)
                verified.append(transfer["id"])
                try:
                    await self.bot.send_message(
                        buyer_id,
                        "✅ Transfer done — your new email is now "
                        f"active on the iLovePDF account!\n\n"
                        f"Log into ilovepdf.com with {buyer_email} "
                        "and your password. Enjoy!")
                except Exception as exc:
                    log.warning("could not notify buyer %s: %s",
                                buyer_id, exc)
                continue
            if verify.get("current_email") is not None:
                await self._deliver_fallback(
                    transfer, account, order,
                    "the 15 minutes passed without the buyer sending "
                    "the confirmation link")
                fallback.append(transfer["id"])
                continue
            reason = verify.get("reason") or "unknown"
            if reason in _ILP_DEFINITIVE_CHECK_FAILURES:
                await self._deliver_fallback(
                    transfer, account, order,
                    f"the account could not be re-checked ({reason})")
                fallback.append(transfer["id"])
                try:
                    await self.bot.send_message(
                        self._admin_id(),
                        f"⚠️ iLovePDF transfer #{transfer['id']} could "
                        f"not be re-checked ({reason}: "
                        f"{verify.get('detail') or ''}) — the buyer "
                        "was given the original credentials as a "
                        "fallback. Check the account manually.")
                except Exception:
                    pass
            else:
                log.warning(
                    "ilovepdf email check for transfer %s failed "
                    "transiently (%s) — retrying next poll",
                    transfer["id"], reason)
        return {"verified": verified, "fallback": fallback,
                "pending": len(pending)}

    async def _deliver_fallback(self, transfer, account, order,
                                why: str) -> None:
        """15 minutes passed (or the account can no longer be
        checked): send the buyer the ORIGINAL working credentials
        so they can log in right away."""
        buyer_id = _order_buyer_id(order)
        self.db.set_ilovepdf_transfer_status(
            transfer["id"], "fallback_delivered",
            f"not verified in time — original credentials sent ({why})",
            verified=False, fallback_delivered=True)
        try:
            await self.bot.send_message(
                buyer_id,
                "⏰ You didn't confirm in time — the 15 minutes "
                "passed without you sending the iLovePDF confirmation "
                "link, so the email change did not go through.\n\n"
                "Here are the ORIGINAL working credentials — log in "
                "with these right now and the account is yours:\n"
                f"Email: {account['email']}\n"
                f"Password: {account['password']}\n\n"
                "Log into ilovepdf.com with the email + password "
                "above. You can change the email to your own later "
                "from your profile (iLovePDF will send you a new "
                "confirmation link).\n\n"
                f"Order #{order['id']}")
        except Exception as exc:
            log.warning("could not send fallback credentials to buyer "
                        "%s: %s", buyer_id, exc)

    def _admin_id(self):
        # Nexa config: OWNER_ID (else the lowest ADMIN_IDS entry).
        return _nexa_admin_id()

    async def check_transfer_now(self, transfer_id: int) -> dict:
        """On-demand check for ONE transfer (immediate, no waiting
        for the window): returns {"state": "verified"|"fallback"|
        "pending"|"not_found"|"not_waiting", ...}."""
        transfer = None
        for row in self.db.list_ilovepdf_transfers():
            if row["id"] == int(transfer_id):
                transfer = row
                break
        if transfer is None:
            return {"state": "not_found"}
        if transfer.get("status") != "email_sent":
            return {"state": "not_waiting", "transfer": transfer}
        old_window = self.window_seconds
        self.window_seconds = 0
        try:
            result = await self.poll_once()
        finally:
            self.window_seconds = old_window
        if transfer["id"] in result["verified"]:
            return {"state": "verified", "transfer": transfer}
        if transfer["id"] in result["fallback"]:
            return {"state": "fallback", "transfer": transfer}
        return {"state": "pending", "transfer": transfer}

    async def run_forever(self):
        """The background task the bot starts on launch: poll,
        sleep, never die on a failed poll."""
        import asyncio as _asyncio

        self._running = True
        while self._running:
            try:
                await self.poll_once()
            except Exception as exc:
                log.warning("ilovepdf verification watcher poll failed: "
                            "%s", exc)
            await _asyncio.sleep(self.poll_interval)

    def stop(self):
        self._running = False


# --- Shop helpers -------------------------------------------------------------
def ilovepdf_price(account: dict, default: float) -> float:
    """The admin-set price, else the default. A Premium account
    with no price is flagged valuable (the admin should set a
    custom price) — never silently sold at the default."""
    price = account.get("price") if account else None
    return float(price) if price is not None else float(default)


def ilovepdf_is_valuable(account: dict) -> bool:
    """Premium / trial-eligible / high tool limits -> the admin
    should set a custom price (never auto-price a Premium account
    at the default)."""
    if not account:
        return False
    record = _load_record(account)
    if record.get("premium") in (1, True, "1"):
        return True
    if (account.get("plan") or "").lower() == "premium":
        return True
    return False


def ilovepdf_shop_label(account: dict) -> str:
    """The shop label: plan + Premium state. NEVER the email or
    password."""
    record = _load_record(account)
    plan = record.get("plan") or account.get("plan") or "Free"
    premium = record.get("premium")
    if premium in (1, True, "1"):
        return f"iLovePDF Premium — {plan}"
    return f"iLovePDF {plan}"


def ilovepdf_buyer_proof(account: dict) -> str:
    """The pre-purchase proof shown to the buyer: the full
    verification record, MASKED (email hidden, raw IDs shortened).
    """
    record = _load_record(account)
    if not record:
        return "Not verified yet."
    return ilovepdf_verification_text(record, masked=True)


def ilovepdf_full_proof(account: dict) -> str:
    """The full unmasked verification record (admin + post-payment
    buyer)."""
    record = _load_record(account)
    if not record:
        return "Not verified yet."
    return ilovepdf_verification_text(record, masked=False)


# --- Nexa flow helpers: admin add / bulk-add / buyer transfer ----------
# Importable helpers the wiring step (bot.py) calls from its
# handlers — the iLovePDF mirror of render.py's flow section.
# `bot` only needs `await bot.send_message(chat_id, text)` and
# `await bot.send_photo(chat_id, photo=fileobj, caption=...)`;
# `db` is duck-typed (see DB CONTRACT below). Long work runs as
# asyncio tasks the caller creates (handle_ilovepdf_add /
# handle_ilovepdf_buyer_* create the task themselves and return
# it, so the bot never blocks for other users while a verification
# or transfer runs).
#
# DB CONTRACT (same method names/signatures as
# sellingdb_ref.SellingDB; the wiring step's store must provide
# them — the DDL is in accounts_schema.sql):
#   add_ilovepdf_account(email, password, plan=None, premium=False,
#                        limits=None, price=None,
#                        status="verifying") -> dict row
#   get_ilovepdf_account(id) -> dict | None
#   set_ilovepdf_status(id, status) -> bool
#   set_ilovepdf_verification(id, verification_json) -> bool
#   record_ilovepdf_transfer(order_id, ilovepdf_account_id,
#                            buyer_email, status="pending") -> dict row
#   list_ilovepdf_transfers(order_id=None, status=None) -> [dict]
#   set_ilovepdf_transfer_status(id, status, notes=None,
#                                verified=None,
#                                fallback_delivered=None) -> bool
#   get_order(id) -> dict | None        (order: id, buyer_id)
#   mark_order_delivered(id) -> bool    (optional — guarded)
#   get_ilovepdf_order_awaiting_email(buyer_id) -> dict | None
#                                        (optional — guarded)
#   get_ilovepdf_order_awaiting_link(buyer_id)
#       -> (order, transfer) | (None, None)   (optional — guarded)
# Optional: set_ilovepdf_listing_fields(id, plan=None, premium=None,
#   limits_json=None) — when present, the verified plan/premium/
#   limits are written to the listing columns as well as the
#   verification JSON; when absent the verification JSON is the
#   source of truth.
#
# NO PLAN PROMPT (hard rule): none of these helpers ever asks the
# admin (or the buyer) for a plan — verification reads the real
# plan itself (Premium/Free from /user/info).
#
# TRANSFER IS BROWSER-ONLY: the email-change submit is gated by
# Google reCAPTCHA v2, so transfer_ilovepdf_account runs in the
# browser (sandboxed Chromium via render.make_driver(), through
# the egress proxy). The confirmation step is requests-first
# (login -> GET the link authenticated -> verify by login) with a
# browser fallback.

ILOVEPDF_BULK_MAX = 100

ILOVEPDF_ADD_FORMATS = (
    "Send email:password in one message (e.g. you@example.com:secret)"
    " — or a bare email and then the password.")

_ILP_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def ilovepdf_add_ack_text(email: str, account_id) -> str:
    """The add acknowledgement: receipt confirmed, background
    verification started. It states the plan is read by the bot —
    it NEVER asks for one."""
    return (
        f"📕 Got it — {email} + password received.\n\n"
        f"iLovePDF account #{account_id} — verifying it in the "
        "background now (logging into ilovepdf.com…). I will read the "
        "real plan automatically — no need to tell me. I will tell "
        "you the real plan/Premium/limits when the check finishes. "
        "The account is NOT listed until it passes.")


def _store_ilovepdf_listing_fields(db, account_id, result,
                                   record) -> None:
    """Write the verified plan/premium/limits to the listing
    columns when the db offers set_ilovepdf_listing_fields; a
    no-op otherwise (the verification JSON carries them)."""
    setter = getattr(db, "set_ilovepdf_listing_fields", None)
    if setter is None:
        return
    try:
        setter(int(account_id),
               plan=result.get("plan"),
               premium=bool(result.get("premium"))
               if result.get("premium") is not None else None,
               limits_json=json.dumps(record.get("limits"))
               if record.get("limits") else None)
    except Exception as exc:
        log.warning("could not store iLovePDF listing fields: %s", exc)


async def _send_ilovepdf_captures(bot, chat_id, record, account_id,
                                  what: str) -> None:
    """Send the dashboard screenshot + the all-fields details image
    (each only when the file exists). A failed send never fails
    the caller."""
    for path, caption in (
            ((record or {}).get("capture_path"),
             f"📕 iLovePDF account #{account_id} — dashboard capture"
             + (f" ({what})" if what else "")),
            ((record or {}).get("details_path"),
             f"📕 iLovePDF account #{account_id} — verification details"
             + (f" ({what})" if what else ""))):
        if path and os.path.exists(path):
            try:
                with open(path, "rb") as fh:
                    await bot.send_photo(chat_id, photo=fh,
                                         caption=caption)
            except Exception as exc:
                log.warning("could not send iLovePDF capture %s: %s",
                            path, exc)


async def verify_ilovepdf_and_report(bot, db, admin_id: int,
                                     account: dict, verify_fn=None,
                                     capture_dir: str | None = None,
                                     claimed: dict | None = None) -> dict:
    """Background verification for a newly added iLovePDF account
    (never blocks the bot): log in (POST /login -> GET /user/info
    via requests), read the REAL account state (plan, Premium,
    limits), take the dashboard CAPTURE + the all-fields details
    image, and show them to the admin BEFORE the account goes
    live. Success -> the account flips to 'available' with its
    verification record (the buyer-facing proof). Failure -> the
    account is REJECTED (status dead, never listed) and the admin
    is told exactly why. verification_unavailable (the ENVIRONMENT
    failed, not the login) -> the account stays 'verifying'
    (never listed, never rejected) until the admin retries it with
    /recheck_ilovepdf. `verify_fn(email, password, capture_path,
    details_path)` is injectable for tests; the default is
    verify_ilovepdf_account. Returns {"status":
    "verified"|"rejected"|"unverified", ...}."""
    claimed = claimed or {"plan": None}
    cap_dir = capture_dir or ilovepdf_capture_dir(account["id"])
    capture_path, details_path = (os.path.join(cap_dir, "capture.png"),
                                  os.path.join(cap_dir, "details.png"))
    if verify_fn is None:
        async def verify_fn(email, password, capture_path=None,
                            details_path=None):
            return await verify_ilovepdf_account(
                email, password, capture_path=capture_path,
                details_path=details_path)
    result = await verify_fn(account["email"], account["password"],
                             capture_path=capture_path,
                             details_path=details_path)
    if not result.get("ok"):
        if result.get("reason") == "verification_unavailable":
            await bot.send_message(
                admin_id,
                f"⚠️ iLovePDF account #{account['id']} could NOT be "
                f"verified right now.\n\n"
                f"Reason: verification unavailable\n"
                f"Detail: {result.get('detail')}\n\n"
                "The account is NOT listed and NOT rejected — the "
                "login was NOT blamed. Retry it with "
                f"/recheck_ilovepdf {account['id']} once iLovePDF is "
                "reachable.")
            return {"status": "unverified",
                    "reason": result.get("reason"),
                    "detail": result.get("detail")}
        db.set_ilovepdf_status(account["id"], "dead")
        await bot.send_message(
            admin_id,
            f"❌ iLovePDF account #{account['id']} REJECTED — not listed.\n\n"
            f"Reason: {result.get('reason')}\n"
            f"Detail: {result.get('detail')}\n\n"
            "Fix the login (wrong password / captcha / suspended) "
            "and add it again.")
        return {"status": "rejected",
                "reason": result.get("reason"),
                "detail": result.get("detail")}
    record = result.get("record") or {}
    db.set_ilovepdf_verification(account["id"], json.dumps(record))
    # The account was inserted as 'verifying' — only a passed check
    # puts it live in stock.
    db.set_ilovepdf_status(account["id"], "available")
    _store_ilovepdf_listing_fields(db, account["id"], result, record)
    corrections = []
    if result.get("plan") and claimed.get("plan") \
            and result["plan"] != str(claimed["plan"]).lower() \
            and result["plan"].lower() not in ("unknown",):
        corrections.append(
            f"plan: you said {claimed['plan']}, iLovePDF says "
            f"{result['plan']}")
    fresh = db.get_ilovepdf_account(account["id"]) or account
    if ilovepdf_is_valuable(fresh) and account.get("price") is None:
        corrections.append(
            "this account looks valuable (Premium) — set a custom "
            "price with "
            f"/setilovepdfprice {account['id']} <price>")
    text = (f"✅ iLovePDF account #{account['id']} VERIFIED and listed.\n\n"
            f"{ilovepdf_verification_text(record)}\n")
    text += ("\n📌 Transfer rule: this account can only be transferred "
             "to an email that does NOT already have an iLovePDF "
             "account — an already-registered email is refused and "
             "the buyer is asked for a different one.\n"
             "📌 Transfer needs a BROWSER: the email change is "
             "protected by reCAPTCHA, so the transfer runs in the "
             "browser (the bot machine needs a Chromium it can "
             "launch).")
    if corrections:
        text += "\n⚠️ The listing was corrected to the REAL values:\n" \
                + "\n".join(f"• {c}" for c in corrections)
    if result.get("warnings"):
        text += "\n⚠️ " + "\n".join(result["warnings"])
    if not record.get("capture_path"):
        # Requests-path verification: no browser, so no dashboard
        # screenshot — the details image is the proof.
        text += ("\n📷 Dashboard screenshot: not available — verified "
                 "via the iLovePDF site (no browser on this machine). "
                 "The details image above has every field the site "
                 "exposes.")
    await _send_ilovepdf_captures(bot, admin_id, record, account["id"],
                                  "")
    await bot.send_message(admin_id, text)
    return {"status": "verified", "record": record,
            "plan": result.get("plan"), "corrections": corrections}


async def recheck_ilovepdf_and_report(bot, db, admin_id: int,
                                      account: dict, verify_fn=None,
                                      capture_dir: str | None = None) -> dict:
    """Admin: /recheck_ilovepdf <id> — re-verify an iLovePDF
    account in stock. If it now fails, it is pulled from the shop
    (dead) and the admin is told why. verification_unavailable
    pulls nothing and blames no login. Returns {"status":
    "verified"|"rejected"|"unverified", ...}."""
    cap_dir = capture_dir or ilovepdf_capture_dir(account["id"])
    capture_path, details_path = (os.path.join(cap_dir, "capture.png"),
                                  os.path.join(cap_dir, "details.png"))
    if verify_fn is None:
        async def verify_fn(email, password, capture_path=None,
                            details_path=None):
            return await verify_ilovepdf_account(
                email, password, capture_path=capture_path,
                details_path=details_path)
    result = await verify_fn(account["email"], account["password"],
                             capture_path=capture_path,
                             details_path=details_path)
    if not result.get("ok"):
        if result.get("reason") == "verification_unavailable":
            await bot.send_message(
                admin_id,
                f"⚠️ iLovePDF account #{account['id']} could NOT be "
                f"re-checked right now.\n\n"
                f"Reason: verification unavailable\n"
                f"Detail: {result.get('detail')}\n\n"
                "It was NOT pulled from the shop and the login was "
                "NOT blamed. Retry later with "
                f"/recheck_ilovepdf {account['id']}.")
            return {"status": "unverified",
                    "reason": result.get("reason"),
                    "detail": result.get("detail")}
        db.set_ilovepdf_status(account["id"], "dead")
        await bot.send_message(
            admin_id,
            f"❌ iLovePDF account #{account['id']} FAILED its re-check and "
            f"was PULLED from the shop.\n\n"
            f"Reason: {result.get('reason')}\n"
            f"Detail: {result.get('detail')}")
        return {"status": "rejected",
                "reason": result.get("reason"),
                "detail": result.get("detail")}
    record = result.get("record") or {}
    db.set_ilovepdf_verification(account["id"], json.dumps(record))
    _store_ilovepdf_listing_fields(db, account["id"], result, record)
    if account.get("status") == "dead":
        db.set_ilovepdf_status(account["id"], "available")
    await _send_ilovepdf_captures(bot, admin_id, record, account["id"],
                                  "re-check")
    await bot.send_message(
        admin_id,
        f"✅ iLovePDF account #{account['id']} re-checked OK — still in "
        f"stock.\n\n{ilovepdf_verification_text(record)}")
    return {"status": "verified", "record": record}


async def _accept_ilovepdf_add(bot, db, admin_id: int, email: str,
                               password: str, verify_fn=None,
                               capture_dir: str | None = None,
                               schedule: bool = True) -> dict:
    """Insert the account as 'verifying' and start background
    verification IMMEDIATELY — no plan question, no price question.
    Returns {"status": "accepted", "account": ..., "message": ack,
    "verify_task": Task|coroutine}."""
    account = db.add_ilovepdf_account(email, password, plan=None,
                                      price=None, status="verifying")
    ack = ilovepdf_add_ack_text(email, account["id"])
    await bot.send_message(admin_id, ack)
    coro = verify_ilovepdf_and_report(bot, db, admin_id, account,
                                      verify_fn=verify_fn,
                                      capture_dir=capture_dir)
    task = asyncio.create_task(coro) if schedule else coro
    return {"status": "accepted", "email": email, "account": account,
            "message": ack, "verify_task": task}


async def handle_ilovepdf_add(bot, db, admin_id: int, text: str,
                              verify_fn=None,
                              capture_dir: str | None = None,
                              schedule: bool = True) -> dict:
    """Admin add flow, ONE message: `email:password` (split on the
    FIRST colon — the password may itself contain colons),
    `email password` (space-separated), or a bare email (the
    password comes next — the caller keeps the email and calls
    handle_ilovepdf_add_password with the next message).

    Returns:
      {"status": "invalid", "message": <formats message>}
      {"status": "need_password", "email": ..., "message": <ask for
        the password>}
      {"status": "accepted", ...} — the account is inserted as
        'verifying' and background verification is already running;
        the ack message was sent. NO plan question anywhere."""
    email, password = parse_single_credential(text or "")
    if email is None:
        message = ("That does not look like an email. "
                   + ILOVEPDF_ADD_FORMATS)
        return {"status": "invalid", "message": message}
    if password is None:
        message = (
            "Now send the iLovePDF login PASSWORD for this account.\n\n"
            "⚠️ I will delete this message after storing it, and the "
            "password is never shown anywhere — it is only used to log "
            "into iLovePDF for the verification and the transfer.")
        return {"status": "need_password", "email": email,
                "message": message}
    return await _accept_ilovepdf_add(bot, db, admin_id, email, password,
                                      verify_fn=verify_fn,
                                      capture_dir=capture_dir,
                                      schedule=schedule)


async def handle_ilovepdf_add_password(bot, db, admin_id: int,
                                       email: str, password: str,
                                       verify_fn=None,
                                       capture_dir: str | None = None,
                                       schedule: bool = True) -> dict:
    """The password half of the add flow (after a bare email):
    straight to background verification — no plan question."""
    return await _accept_ilovepdf_add(bot, db, admin_id, email, password,
                                      verify_fn=verify_fn,
                                      capture_dir=capture_dir,
                                      schedule=schedule)


async def run_ilovepdf_bulk(bot, db, admin_id: int, entries,
                            verify_fn=None,
                            capture_dir: str | None = None) -> dict:
    """Bulk verify+capture, one account at a time (sequential
    logins — iLovePDF rate-limits parallel logins from one IP).
    Each account gets its own capture + details image; the admin
    gets a per-account line and a final summary. `entries` is a
    list of (email, password). Returns {"live": [...], "rejected":
    [...], "unverified": [...]} (emails only — passwords are never
    put in a message)."""
    live = []
    rejected = []
    unverified = []
    for email, password in entries:
        account = db.add_ilovepdf_account(email, password,
                                          status="verifying")
        cap_dir = capture_dir or ilovepdf_capture_dir(account["id"])
        capture_path = os.path.join(cap_dir, "capture.png")
        details_path = os.path.join(cap_dir, "details.png")
        if verify_fn is None:
            result = await verify_ilovepdf_account(
                email, password, capture_path=capture_path,
                details_path=details_path)
        else:
            result = await verify_fn(email, password,
                                     capture_path=capture_path,
                                     details_path=details_path)
        if not result.get("ok"):
            if result.get("reason") == "verification_unavailable":
                unverified.append((email, result.get("detail") or ""))
                await bot.send_message(
                    admin_id,
                    f"⚠️ iLovePDF #{account['id']} ({email}) could NOT "
                    f"be verified right now (verification "
                    f"unavailable) — NOT rejected, NOT listed. "
                    f"Retry it later with "
                    f"/recheck_ilovepdf {account['id']}.")
                continue
            db.set_ilovepdf_status(account["id"], "dead")
            rejected.append((email, result.get("reason") or "unknown",
                             result.get("detail") or ""))
            await bot.send_message(
                admin_id,
                f"❌ iLovePDF #{account['id']} ({email}) REJECTED — "
                f"{result.get('reason')}: {result.get('detail')}")
            continue
        record = result.get("record") or {}
        db.set_ilovepdf_verification(account["id"], json.dumps(record))
        db.set_ilovepdf_status(account["id"], "available")
        _store_ilovepdf_listing_fields(db, account["id"], result,
                                       record)
        live.append((account["id"], email, result.get("plan")))
        await _send_ilovepdf_captures(bot, admin_id, record,
                                      account["id"], "")
        await bot.send_message(
            admin_id,
            f"✅ iLovePDF #{account['id']} ({email}) VERIFIED and listed.\n\n"
            f"{ilovepdf_verification_text(record)}")
    summary = (f"📕 iLovePDF bulk-add done.\n\n"
               f"✅ Verified + live: {len(live)}\n"
               f"❌ Rejected: {len(rejected)}\n"
               f"⚠️ Could not verify (retry later): {len(unverified)}\n")
    if live:
        summary += "\nLive:\n" + "\n".join(
            f"• #{i} — {e} — {p}" for i, e, p in live)
    if rejected:
        summary += "\nRejected:\n" + "\n".join(
            f"• {e} — {r}" for e, r, _d in rejected)
    if unverified:
        summary += "\nCould not verify (NOT rejected — retry with " \
                   "/recheck_ilovepdf <id>):\n" + "\n".join(
                       f"• {e}" for e, _d in unverified)
    await bot.send_message(admin_id, summary)
    return {"live": live, "rejected": rejected,
            "unverified": unverified}


async def handle_ilovepdf_bulk_add(bot, db, admin_id: int, text: str,
                                   verify_fn=None,
                                   capture_dir: str | None = None,
                                   schedule: bool = True) -> dict:
    """Admin bulk-add: `email:password` lines (or a file's text),
    max ILOVEPDF_BULK_MAX (100) per batch. Parses, inserts each as
    'verifying', acks, and runs the per-account verify+capture in
    the background. Returns {"status": "invalid"|"accepted",
    "count": n, "skipped": [line numbers], "capped": bool,
    "message": ack, "bulk_task": Task|coroutine}."""
    parsed = parse_ilovepdf_accounts(text or "")
    entries = parsed["accounts"]
    if not entries:
        return {"status": "invalid",
                "message": "No valid accounts found. Send one "
                           "`email:password` per line (or upload a "
                           ".txt file).",
                "skipped": parsed["skipped"]}
    capped = len(entries) > ILOVEPDF_BULK_MAX
    if capped:
        entries = entries[:ILOVEPDF_BULK_MAX]
    ack = (f"📕 Got {len(entries)} iLovePDF accounts — verifying each "
           f"in the background now (logging into ilovepdf.com…). I "
           f"will read the real plan automatically for each one. "
           f"You will get a per-account summary.")
    if capped:
        ack += (f"\n\n⚠️ {len(parsed['accounts'])} accounts — I take "
                f"the first {ILOVEPDF_BULK_MAX} in this batch, send "
                f"the rest later.")
    await bot.send_message(admin_id, ack)
    coro = run_ilovepdf_bulk(bot, db, admin_id, entries,
                             verify_fn=verify_fn, capture_dir=capture_dir)
    task = asyncio.create_task(coro) if schedule else coro
    return {"status": "accepted", "count": len(entries),
            "skipped": parsed["skipped"], "capped": capped,
            "message": ack, "bulk_task": task}


def find_ilovepdf_order_awaiting_email(db, buyer_id: int):
    """The buyer's most recent PAID iLovePDF order that still needs
    an email (no transfer yet, or the latest transfer failed with
    email_in_use). None when the db does not offer the lookup."""
    fn = getattr(db, "get_ilovepdf_order_awaiting_email", None)
    if fn is None:
        return None
    return fn(int(buyer_id))


def find_ilovepdf_order_awaiting_link(db, buyer_id: int):
    """The buyer's most recent PAID iLovePDF order whose transfer
    is waiting for the confirmation LINK (status email_sent).
    (None, None) when the db does not offer the lookup."""
    fn = getattr(db, "get_ilovepdf_order_awaiting_link", None)
    if fn is None:
        return None, None
    return fn(int(buyer_id))


async def deliver_ilovepdf_fallback(bot, db, order, account,
                                    transfer_id: int, reason: str,
                                    detail: str = "", why: str = "",
                                    buyer_email: str | None = None) -> None:
    """THE GENERAL FAILURE FALLBACK: for ANY failed transfer, the
    buyer gets the OLD email + password — the ORIGINAL working
    credentials — so they can log in and use the account right
    away, and is told the email transfer did not go through and
    they can change the email themselves later. A paid buyer is
    NEVER left with nothing. The failure + fallback delivery are
    recorded in ilovepdf_transfers, and the ADMIN is told the exact
    reason. Sets status="failed" + fallback_delivered=1."""
    buyer_id = _order_buyer_id(order)
    db.set_ilovepdf_transfer_status(
        transfer_id, "failed",
        f"{reason}: {detail} — fallback delivered (original "
        f"credentials sent to the buyer)",
        fallback_delivered=True)
    buyer_text = (
        "⚠️ The email transfer did not go through"
        + (f" — {why}" if why else "") + ".\n\n"
        "Here are the ORIGINAL working credentials — log in with "
        "these right now and the account is yours:\n"
        f"Email: {account['email']}\n"
        f"Password: {account['password']}\n\n"
        "Log into ilovepdf.com with the email + password above. You "
        "can change the email to your own later from your profile "
        "(iLovePDF will send you a new confirmation link).\n\n"
        f"Order #{order['id']}")
    try:
        await bot.send_message(buyer_id, buyer_text)
    except Exception as exc:
        log.warning("could not send iLovePDF fallback credentials to "
                    "buyer %s: %s", buyer_id, exc)
    admin_id = _nexa_admin_id()
    if admin_id is None:
        return
    try:
        await bot.send_message(
            admin_id,
            f"⚠️ iLovePDF transfer FAILED — order #{order['id']}\n"
            f"Buyer: {buyer_id}\n"
            f"Buyer email: {buyer_email or ''}\n"
            f"iLovePDF account id: {account['id']}\n"
            f"Reason: {reason}\n"
            f"Detail: {detail}\n\n"
            "The buyer was given the ORIGINAL email + password as "
            "a fallback (they can log in right now). Fix the "
            "account / transfer manually, or REFUND them.")
    except Exception as exc:
        log.warning("could not notify admin of failed transfer: %s", exc)


async def start_ilovepdf_transfer(bot, db, order, account,
                                  buyer_email: str, transfer_id: int,
                                  transfer_fn=None, verify_fn=None,
                                  capture_dir: str | None = None,
                                  driver=None) -> dict:
    """The background iLovePDF transfer (run inside an asyncio task
    by the caller so the bot stays multi-use):
      1. PRE-TRANSFER RE-TEST: verify the account AGAIN right
         before the transfer. If it fails now, DO NOT transfer —
         pull it from stock, tell the admin exactly why, and give
         the buyer the OLD credentials as a fallback.
      2. Submit the email change IN THE BROWSER (reCAPTCHA — there
         is no requests path for this step).
      3. On success: transfer row -> email_sent, and the buyer is
         asked to PASTE the confirmation link (never click it).
         The password is NOT sent yet and the order is NOT marked
         delivered until the link is confirmed + verified by login.
      4. email_in_use (the buyer's email already belongs to
         ANOTHER iLovePDF account): NEVER retried — the buyer is
         told in Arabic to send a DIFFERENT email, and gets the OLD
         credentials meanwhile. A fresh email restarts the
         transfer.
      5. Any other failure: the GENERAL FALLBACK.
    Returns {"status": "email_sent"|"blocked"|"email_in_use"|
    "failed", ...}."""
    buyer_id = _order_buyer_id(order)

    async def _progress(stage: str):
        try:
            await bot.send_message(buyer_id, f"🎨 {stage}")
        except Exception:
            pass

    # 1. Pre-transfer re-test.
    await _progress("re-testing the account before the transfer…")
    if verify_fn is None:
        retest = await verify_ilovepdf_account(
            account["email"], account["password"])
    else:
        retest = await verify_fn(account["email"], account["password"])
    # The re-test's fresh record becomes the delivery proof.
    if retest.get("ok") and retest.get("record"):
        db.set_ilovepdf_verification(account["id"],
                                     json.dumps(retest["record"]))
    if not retest.get("ok"):
        reason = retest.get("reason") or "unknown"
        detail = retest.get("detail") or ""
        db.set_ilovepdf_status(account["id"], "dead")
        await bot.send_message(
            buyer_id,
            "⏳ The transfer is DELAYED — the account failed its "
            "final check just before the transfer, so I did not move "
            "it.\n\n"
            "Try these ORIGINAL credentials — they may still work:\n"
            f"Email: {account['email']}\n"
            f"Password: {account['password']}\n\n"
            "If they do not work, the admin will fix the account or "
            "refund you — you will hear back shortly.")
        await deliver_ilovepdf_fallback(
            bot, db, order, account, transfer_id,
            f"pre-transfer re-test failed: {reason}", detail,
            why="the account failed its final check",
            buyer_email=buyer_email)
        admin_id = _nexa_admin_id()
        if admin_id is not None:
            try:
                await bot.send_message(
                    admin_id,
                    f"⛔ iLovePDF transfer BLOCKED by the pre-transfer "
                    f"re-test — order #{order['id']}\n"
                    f"Buyer: {buyer_id}\n"
                    f"Buyer email: {buyer_email}\n"
                    f"iLovePDF account id: {account['id']}\n"
                    f"Reason: {reason}\n"
                    f"Detail: {detail}\n\n"
                    "The account was pulled from stock (status dead). "
                    "The buyer HAS ALREADY PAID — the fallback "
                    "credentials were sent to them (they may not work, "
                    "the re-test failed) — fix the account and transfer "
                    "it manually, or REFUND them.")
            except Exception as exc:
                log.warning("could not notify admin of blocked "
                            "transfer: %s", exc)
        return {"status": "blocked", "reason": reason, "detail": detail}

    # 2. Submit the email change (browser — reCAPTCHA).
    if transfer_fn is None:
        result = await transfer_ilovepdf_account(
            account, buyer_email, driver=driver, on_progress=_progress)
    else:
        result = await transfer_fn(account, buyer_email)
    if result.get("ok"):
        db.set_ilovepdf_transfer_status(
            transfer_id, "email_sent",
            "verification email sent — waiting for the buyer to "
            "paste the confirmation link")
        await bot.send_message(
            buyer_id,
            "📬 The verification email was sent to "
            f"{buyer_email} — check your inbox (AND spam).\n\n"
            "⚠️ Do NOT click the link inside it. PASTE the "
            "confirmation link here in this chat and I will confirm "
            "the transfer for you myself.\n\n"
            "You have 15 minutes — if you do not send the link in "
            "time, I will send you the original login details "
            "instead so you can use the account right away.")
        return {"status": "email_sent", "transfer_id": transfer_id}
    reason = result.get("reason") or "unknown"
    detail = result.get("detail") or ""
    if reason == "email_in_use":
        db.set_ilovepdf_transfer_status(
            transfer_id, "failed",
            f"email_in_use: {detail} — buyer must send a different "
            "email; fallback credentials sent",
            fallback_delivered=True)
        try:
            await bot.send_message(
                buyer_id,
                "⚠️ هذا الإيميل لا يمكن استخدامه — لديه حساب iLovePDF "
                "بالفعل، ولا يمكن نقل الحساب إليه.\n\n"
                "أرسل إيميلاً مختلفاً (إيميل ليس لديه حساب iLovePDF) "
                "وسأحوّل الحساب إليه فوراً.\n\n"
                "وفي هذه الأثناء، هذه بيانات الدخول الأصلية "
                "للحساب — يمكنك الدخول بها الآن:\n"
                f"Email: {account['email']}\n"
                f"Password: {account['password']}\n\n"
                f"Order #{order['id']}")
        except Exception as exc:
            log.warning("could not send email_in_use message to "
                        "buyer %s: %s", buyer_id, exc)
        admin_id = _nexa_admin_id()
        if admin_id is not None:
            try:
                await bot.send_message(
                    admin_id,
                    f"⚠️ iLovePDF transfer FAILED (email already an "
                    f"iLovePDF account) — order #{order['id']}\n"
                    f"Buyer: {buyer_id}\n"
                    f"Buyer email: {buyer_email}\n"
                    f"iLovePDF account id: {account['id']}\n"
                    f"Reason: {reason}\n"
                    f"Detail: {detail}\n\n"
                    "The buyer was told (in Arabic) to send a DIFFERENT "
                    "email — a new email restarts the transfer — and was "
                    "given the original credentials as a fallback.")
            except Exception as exc:
                log.warning("could not notify admin of failed "
                            "transfer: %s", exc)
        return {"status": "email_in_use", "reason": reason,
                "detail": detail}
    await deliver_ilovepdf_fallback(
        bot, db, order, account, transfer_id, reason, detail,
        why="the automatic transfer hit a problem",
        buyer_email=buyer_email)
    return {"status": "failed", "reason": reason, "detail": detail}


async def handle_ilovepdf_buyer_email(bot, db, order, account,
                                      buyer_email: str, transfer_fn=None,
                                      verify_fn=None,
                                      capture_dir: str | None = None,
                                      schedule: bool = True,
                                      driver=None) -> dict:
    """The buyer's reply with their email after an iLovePDF payment
    confirmed. Validates the email, records the transfer, and
    starts the transfer as a BACKGROUND task. Returns
    {"status": "invalid_email"|"started", "transfer": ..., "task":
    Task|coroutine, "message": ...}."""
    text = (buyer_email or "").strip()
    if not _ILP_EMAIL_RE.match(text):
        message = ("That does not look like an email address. Send the "
                   "email you want the iLovePDF account transferred to "
                   "(e.g. you@example.com).")
        return {"status": "invalid_email", "message": message}
    transfer = db.record_ilovepdf_transfer(order["id"], account["id"],
                                           text, status="pending")
    ack = (f"📧 Got it — transferring the iLovePDF account to {text}.\n\n"
           "No admin approval needed — this is automatic. I am logging "
           "into iLovePDF now… I will tell you when the verification "
           "email is sent (check your inbox AND spam).")
    await bot.send_message(_order_buyer_id(order), ack)
    coro = start_ilovepdf_transfer(bot, db, order, account, text,
                                   transfer["id"], transfer_fn=transfer_fn,
                                   verify_fn=verify_fn,
                                   capture_dir=capture_dir, driver=driver)
    task = asyncio.create_task(coro) if schedule else coro
    return {"status": "started", "transfer": transfer, "task": task,
            "message": ack}


async def handle_ilovepdf_buyer_link(bot, db, order, account, transfer,
                                     link_text: str,
                                     confirm_fn=None, driver=None,
                                     http_client=None) -> dict:
    """The buyer PASTES the iLovePDF confirmation link (they must
    NOT click it). The bot opens it in an AUTHENTICATED session and
    verifies by logging in. On success: transfer verified, order
    marked delivered, the buyer gets the capture photos + the full
    delivery (password + full account summary). On failure: the
    GENERAL FALLBACK. Returns {"status": "no_link"|"verified"|
    "failed", ...}."""
    buyer_id = _order_buyer_id(order)
    buyer_email = transfer["buyer_email"]
    link = extract_ilovepdf_confirmation_link(link_text or "")
    if not link:
        return {"status": "no_link",
                "message": "That message has no iLovePDF confirmation "
                           "link in it. Paste the link from the "
                           "verification email here (do NOT click it)."}
    await bot.send_message(
        buyer_id,
        "🔗 Got the confirmation link — opening it authenticated "
        "and verifying the transfer now…")
    if confirm_fn is None:
        async def _progress(stage: str):
            try:
                await bot.send_message(buyer_id, f"🎨 {stage}")
            except Exception:
                pass

        result = await confirm_ilovepdf_email_change(
            account, buyer_email, link, driver=driver,
            http_client=http_client, on_progress=_progress)
    else:
        result = await confirm_fn(account, buyer_email, link)
    if result.get("ok"):
        db.set_ilovepdf_transfer_status(
            transfer["id"], "verified",
            "buyer pasted the confirmation link; the bot confirmed "
            f"it ({result.get('path')}) and the live email is now "
            "the buyer's",
            verified=True)
        marker = getattr(db, "mark_order_delivered", None)
        if marker is not None:
            try:
                marker(order["id"])
            except Exception as exc:
                log.warning("could not mark iLovePDF order delivered: "
                            "%s", exc)
        fresh = db.get_ilovepdf_account(account["id"]) or account
        record = _load_record(fresh) or {}
        await _send_ilovepdf_captures(bot, buyer_id, record,
                                      account["id"], "")
        await bot.send_message(
            buyer_id,
            ilovepdf_delivery_message(fresh, buyer_email, order["id"]))
        return {"status": "verified", "transfer_id": transfer["id"]}
    reason = result.get("reason") or "unknown"
    detail = result.get("detail") or ""
    why = {
        "invalid_link": "the confirmation link was invalid",
        "link_expired": "the confirmation link has expired",
        "not_verified": "the confirmation link did not take effect",
    }.get(reason, "the confirmation could not be completed")
    await deliver_ilovepdf_fallback(
        bot, db, order, account, transfer["id"], reason, detail,
        why=why, buyer_email=buyer_email)
    return {"status": "failed", "reason": reason, "detail": detail}
