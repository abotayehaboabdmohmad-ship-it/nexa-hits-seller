"""BetArabia single-account capture (requests-only, no browser).

Scope (Mohamad, 2026-12-13): HIS account only, ONE account at
a time, to see the capture. There is deliberately NO bulk
mode: multi-line / file input with more than one account is
rejected before any login attempt.

Known from BetArabia's own web bundles + anonymous dummy
probes (2026-12-13, no credentials used):
  - Site config apiUrl = https://fe-api.betarabia.com
  - Login: POST /restapi/v1/user/login
    JSON {login, password, pin?} (+ optional seon_id /
    DeviceFingerprint the web app adds; not required for the
    endpoint to answer). Reply envelope
    {Data, Success, Code, Message} (bundle reads it
    lower-cased via an axios interceptor).
    Dummy probe: HTTP 400, Code 422,
    "Username or password are not valid." — definitive
    invalid-credentials verdict, no captcha demanded.
    Bundle branches: Success + data.authenticationRequired
    = 2FA required; Code 9 = userData returned;
    Code 38 = password reset required;
    data.playerLoginRes.registrationId = activation needed.
  - Session cookie session_id is set by fe-api (status call).
  - Capture endpoints (GET, session cookie):
      /restapi/v1/user/status       user/default status
        (anonymous: currency, currency_id, country_code,
        company_id, country_id, is_test; logged-in adds id
        and profile fields — bundle: loggedIn = !!data.id)
      /restapi/v1/user/balances     {realBalance,
        playableBalance, casinoBonusBalance,
        sportBonusBalance, withdrawableBalance,
        lockedBalance} (unauthenticated it tarpits, so it
        is only called after a successful login)
      /restapi/v1/user/login_details  {loginDetails}
      /restapi/v1/user/segments
      /restapi/v1/user/currencies
  - Credentials never go through the scraped free-proxy
    pool — direct egress or CHECKER_PROXY only. The
    password is never output, logged, or stored; no state
    file is kept for BetArabia at all.

Capture fields are only filled from fields BetArabia
actually returns; absent stays empty and renders as —.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone

import classify
import uiformat

TIMEOUT = (10, 30)
IMPERSONATE = "chrome"
BASE = "https://www.betarabia.com"
API = "https://fe-api.betarabia.com"
LOGIN_URL = API + "/restapi/v1/user/login"
STATUS_URL = API + "/restapi/v1/user/status"
BALANCES_URL = API + "/restapi/v1/user/balances"
LOGIN_DETAILS_URL = API + "/restapi/v1/user/login_details"
SEGMENTS_URL = API + "/restapi/v1/user/segments"
CURRENCIES_URL = API + "/restapi/v1/user/currencies"

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
       "AppleWebKit/537.36 (KHTML, like Gecko) "
       "Chrome/137.0.0.0 Safari/537.36")

BULK_MESSAGE = (
    "BetArabia is single-account only — send ONE "
    "user:pass for your own account. Bulk/files with "
    "more than one account are not checked.")


# ------------------------------------------------------------------ parse
def _account_lines(text):
    lines = []
    for raw in (text or "").splitlines():
        line = raw.strip().strip(",;")
        if not line or line.startswith("#"):
            continue
        # numbering / bullets
        line = re.sub(r"^\d+[\.\)]\s*", "", line)
        line = re.sub(r"^[-•*]\s*", "", line)
        if ":" in line or "|" in line:
            lines.append(line)
    return lines


def parse_betarabia_single(data):
    """Parse exactly ONE user:pass / mail:pass.

    Returns {"account": {"login", "password"}} or
    {"error": "bulk"|"no_account", "count": n}. More than
    one account line is rejected — no bulk, ever.
    """
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", "ignore")
    else:
        text = data or ""
    lines = _account_lines(text)
    if not lines:
        return {"error": "no_account", "count": 0}
    if len(lines) > 1:
        return {"error": "bulk", "count": len(lines)}
    line = lines[0]
    # capture tail after a spaced pipe is not part of the pass
    line = re.split(r"\s+\|\s+", line)[0].strip()
    if "|" in line and ":" not in line.split("|")[0]:
        login, _, password = line.partition("|")
    else:
        login, _, password = line.partition(":")
    login, password = login.strip(), password.strip()
    if not login or not password:
        return {"error": "no_account", "count": 0}
    return {"account": {"login": login, "password": password},
            "count": 1}


# ------------------------------------------------------------------ http
def _session():
    """Chrome-TLS session; credentials never via free pool."""
    headers = {
        "Accept": "application/json, text/plain, */*",
        "Origin": BASE,
        "Referer": BASE + "/en/login",
        "content-language": "en",
    }
    proxy = (os.environ.get("CHECKER_PROXY") or "").strip()
    try:
        from curl_cffi import requests as curl_requests
        s = curl_requests.Session(impersonate=IMPERSONATE)
        s.transport = "curl_cffi:%s" % IMPERSONATE
    except Exception:
        import requests
        s = requests.Session()
        headers["User-Agent"] = _UA
        s.transport = "requests-plain"
    egress = proxy or (os.environ.get("HTTPS_PROXY")
                       or os.environ.get("https_proxy") or "").strip()
    if egress:
        try:
            s.proxies.update({"http": egress, "https": egress})
        except Exception:
            pass
        try:
            s.trust_env = False
        except Exception:
            pass
    s.headers.update(headers)
    return s


def _is_timeout(exc):
    name = type(exc).__name__.lower()
    return "timeout" in name or "timed out" in str(exc).lower()


def _json(resp):
    try:
        body = resp.json()
        return body if isinstance(body, dict) else {}
    except Exception:
        return {}


def _envelope(body):
    """Normalise {Data,Success,Code,Message} / lowercase."""
    if not isinstance(body, dict):
        return {}, False, None, ""
    lower = {str(k).lower(): v for k, v in body.items()}
    data = lower.get("data")
    if not isinstance(data, dict):
        data = {}
    success = lower.get("success")
    code = lower.get("code")
    message = lower.get("message") or ""
    return data, bool(success), code, str(message)


def classify_error(status, body_text, code=None, message=""):
    text = ("%s %s" % (body_text or "", message or "")).lower()
    if status == 429 or "too many" in text or "rate limit" in text:
        return "rate_limited"
    if "captcha" in text or "recaptcha" in text:
        return "captcha"
    if code in (422, "422") or "username or password are not valid" in text \
            or "invalid username" in text \
            or "invalid credentials" in text:
        return "wrong_password"
    if status in (401, 403, 406) or "cloudflare" in text \
            or "attention required" in text:
        return "bot_blocked"
    if "geo" in text or "not available in your country" in text \
            or "restricted" in text:
        return "geo_blocked"
    return "login_rejected"


# ------------------------------------------------------------------ capture
def _mask_email(value):
    value = str(value or "").strip()
    if "@" not in value:
        return value or None
    local, _, domain = value.partition("@")
    if len(local) <= 2:
        local = local[:1] + "***"
    else:
        local = local[:1] + "***" + local[-1:]
    return "%s@%s" % (local, domain)


def _mask_phone(value):
    digits = re.sub(r"\D", "", str(value or ""))
    if not digits:
        return None
    if len(digits) <= 4:
        return "***" + digits
    return "***" + digits[-4:]


def _scalar(value):
    if value is None or isinstance(value, (dict, list)):
        return None
    if isinstance(value, str) and not value.strip():
        return None
    return value


def _deep(obj, keys, depth=0):
    """First scalar for any of keys, case-insensitive, nested."""
    if depth > 6 or not isinstance(obj, (dict, list)):
        return None
    wanted = {k.lower() for k in keys}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in wanted:
                got = _scalar(v)
                if got is not None:
                    return got
        for v in obj.values():
            got = _deep(v, keys, depth + 1)
            if got is not None:
                return got
    else:
        for v in obj:
            got = _deep(v, keys, depth + 1)
            if got is not None:
                return got
    return None


def _deep_obj(obj, keys, depth=0):
    if depth > 6 or not isinstance(obj, (dict, list)):
        return None
    wanted = {k.lower() for k in keys}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in wanted and isinstance(v, dict) and v:
                return v
        for v in obj.values():
            got = _deep_obj(v, keys, depth + 1)
            if got:
                return got
    else:
        for v in obj:
            got = _deep_obj(v, keys, depth + 1)
            if got:
                return got
    return None


def _money(value, currency=None):
    if value is None:
        return None
    try:
        amount = float(value)
    except (TypeError, ValueError):
        return _scalar(value)
    text = ("%.2f" % amount).rstrip("0").rstrip(".")
    if currency:
        return "%s %s" % (text, currency)
    return text


def _bool_text(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (int, float)):
        return "Yes" if value else "No"
    text = str(value).strip().lower()
    if text in ("true", "yes", "1", "verified", "active"):
        return "Yes"
    if text in ("false", "no", "0", "unverified", "inactive"):
        return "No"
    return _scalar(value)


CAPTURE_ROWS = [
    ("Username", "username"),
    ("Name", "name"),
    ("First name", "first_name"),
    ("Last name", "last_name"),
    ("Email", "email_masked"),
    ("Email verified", "email_verified"),
    ("Phone", "phone_masked"),
    ("Phone verified", "phone_verified"),
    ("Country", "country"),
    ("City", "city"),
    ("Language", "language"),
    ("Currency", "currency"),
    ("Balance", "balance"),
    ("Playable balance", "playable_balance"),
    ("Casino bonus", "casino_bonus"),
    ("Sport bonus", "sport_bonus"),
    ("Bonus total", "bonus_total"),
    ("Withdrawable", "withdrawable"),
    ("Locked balance", "locked_balance"),
    ("VIP / level", "vip_level"),
    ("Segments", "segments"),
    ("Verified (KYC)", "kyc_verified"),
    ("Account status", "account_status"),
    ("Status", "status"),
    ("Expiry", "expiry"),
    ("Days left", "days_left"),
    ("Auto-renew", "auto_renew"),
    ("On Hold", "on_hold"),
    ("Trial", "trial"),
    ("Bonus expiry", "bonus_expiry"),
    ("VIP expiry", "vip_expiry"),
    ("Can play", "can_play"),
    ("Test account", "is_test"),
    ("Registered", "registered"),
    ("Last login", "last_login"),
    ("Total deposits", "total_deposits"),
    ("Deposit status", "deposit_status"),
    ("Login method", "login_method"),
    ("2FA enabled", "two_factor_enabled"),
    ("Verification status", "verification_status"),
    ("Blacklisted", "blacklisted"),
    ("Must change password", "must_change_password"),
    ("Barcode", "barcode"),
    ("Account ID", "account_id"),
    ("Live check", "live_check"),
    ("Checked at", "checked_at"),
]


def build_capture(login, bodies, live_check=""):
    """bodies: list of dicts (login data, status, balances...)."""
    bodies = [b for b in (bodies or []) if isinstance(b, dict)]

    def deep(*keys):
        for body in bodies:
            got = _deep(body, keys)
            if got is not None:
                return got
        return None

    currency = deep("currency", "currency_code", "currencyCode")
    balances = None
    for body in bodies:
        if _deep(body, ("real_balance", "realBalance")) is not None:
            balances = body
            break

    def bal(*keys):
        if balances is not None:
            got = _deep(balances, keys)
            if got is not None:
                return got
        return deep(*keys)

    casino_bonus = bal("casino_bonus_balance",
                       "casinoBonusBalance", "casino_bonus")
    sport_bonus = bal("sport_bonus_balance",
                      "sportBonusBalance", "sport_bonus")
    bonus_total = bal("bonus_balance", "bonusBalance")
    if bonus_total is None and (casino_bonus is not None
                                or sport_bonus is not None):
        try:
            bonus_total = float(casino_bonus or 0) + float(sport_bonus or 0)
        except (TypeError, ValueError):
            bonus_total = None

    first = deep("firstName", "first_name", "firstname")
    last = deep("lastName", "last_name", "lastname")
    name = deep("fullName", "full_name", "displayName")
    if not name and (first or last):
        name = " ".join(str(x) for x in (first, last) if x)

    segments = None
    for body in bodies:
        raw = body.get("segments") or body.get("Segments")
        if isinstance(raw, list) and raw:
            names = []
            for item in raw:
                if isinstance(item, dict):
                    got = _deep(item, ("name", "title", "segment"))
                    if got is not None:
                        names.append(str(got))
                elif _scalar(item) is not None:
                    names.append(str(item))
            if names:
                segments = ", ".join(names[:10])
                break

    status = deep("accountStatus", "account_status", "playerStatus")
    if status is None:
        disabled = deep("disableUntil", "disabledUntil", "isDisabled",
                        "playerDisabled")
        if disabled:
            status = "Disabled until %s" % disabled
    vip = deep("vipLevel", "vip_level", "vipTier", "loyaltyTier",
               "loyalty_tier", "tier", "level", "vipStatus")

    cap = {
        "username": deep("username", "userName", "login", "name")
        or (login if "@" not in str(login or "") else None),
        "name": name,
        "first_name": first,
        "last_name": last,
        "email_masked": _mask_email(
            deep("email", "emailAddress")
            or (login if "@" in str(login or "") else None)),
        "email_verified": _bool_text(deep(
            "emailVerified", "email_verified", "isEmailVerified")),
        "phone_masked": _mask_phone(deep(
            "phone_number", "phone", "phoneNumber", "mobile",
            "msisdn")),
        "phone_verified": _bool_text(deep(
            "phoneVerified", "phone_verified", "isPhoneVerified",
            "mobileVerified")),
        "country": deep("country_code", "countryCode", "country"),
        "city": deep("city"),
        "language": deep("language", "locale", "lang"),
        "currency": currency,
        "balance": _money(bal("real_balance", "realBalance",
                              "balance", "fullBalance"), currency),
        "playable_balance": _money(bal(
            "playable_balance", "playableBalance"), currency),
        "casino_bonus": _money(casino_bonus, currency),
        "sport_bonus": _money(sport_bonus, currency),
        "bonus_total": _money(bonus_total, currency),
        "withdrawable": _money(bal(
            "withdrawable_balance", "withdrawableBalance"), currency),
        "locked_balance": _money(bal(
            "locked_balance", "lockedBalance"), currency),
        "vip_level": vip,
        "segments": segments,
        "kyc_verified": _bool_text(deep(
            "kycVerified", "isVerified", "verified",
            "identityVerified", "documentVerified")),
        "account_status": status,
        "status": deep("status", "accountStatus",
                       "playerStatus", "state"),
        "expiry": deep("expiry", "expiresAt", "expires_at",
                       "expirationDate", "validUntil",
                       "valid_until", "endDate"),
        "bonus_expiry": deep("bonusExpiry", "bonus_expiry",
                             "bonusExpiresAt",
                             "bonusExpiration"),
        "vip_expiry": deep("vipExpiry", "vip_expiry",
                           "vipExpiresAt", "loyaltyExpiry"),
        "can_play": _bool_text(deep("can_play", "canPlay")),
        "is_test": _bool_text(deep("is_test", "isTest")),
        "registered": deep("date_created", "registrationDate",
                           "registeredAt", "createdAt",
                           "created_at", "regDate",
                           "registration_date"),
        "last_login": deep("last_login_at", "lastLogin",
                           "last_login", "lastLoginAt",
                           "lastActivity"),
        "total_deposits": deep("total_deposit_count",
                               "totalDepositCount",
                               "total_deposits", "depositCount"),
        "deposit_status": deep("DepositStatus", "deposit_status"),
        "login_method": deep("login_method", "loginMethod"),
        "two_factor_enabled": _bool_text(deep(
            "authentication_enabled", "twoFactorEnabled")),
        "verification_status": deep("verification_status",
                                    "validator_status"),
        "blacklisted": _bool_text(deep("is_blacklisted",
                                       "isBlacklisted")),
        "must_change_password": _bool_text(deep(
            "must_change_password", "PassChangeRequired")),
        "barcode": deep("barcode", "Barcode"),
        "account_id": deep("playerId", "player_id", "userId",
                           "user_id", "id"),
        "live_check": live_check or None,
        "checked_at": datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M UTC"),
    }
    return classify.enrich_capture(cap)


# ------------------------------------------------------------------ check
def check_betarabia_account(login, password, session=None):
    """One login attempt for the owner's own account.

    Returns {alive, verdict, detail, capture}. The password
    is used for the single POST and never returned/stored.
    """
    s = session or _session()
    # Warm the fe-api session cookie like the web app does.
    try:
        s.get(STATUS_URL, timeout=(10, 15))
    except Exception:
        pass
    try:
        resp = s.post(LOGIN_URL,
                      json={"login": login, "password": password},
                      timeout=TIMEOUT)
    except Exception as exc:
        verdict = "network_timeout" if _is_timeout(exc) else "network"
        return {"alive": False, "verdict": verdict,
                "detail": "BetArabia login request failed (%s) — "
                          "password NOT tested."
                          % type(exc).__name__,
                "capture": None}
    body = _json(resp)
    data, success, code, message = _envelope(body)
    status = getattr(resp, "status_code", 0)

    if success and data.get("authenticationRequired"):
        return {"alive": False, "verdict": "two_factor",
                "detail": "BetArabia asked for a 2FA/PIN code — "
                          "password accepted, finish login on "
                          "the site/app.",
                "capture": None}
    if code in (38, "38"):
        return {"alive": False, "verdict": "password_reset",
                "detail": "BetArabia requires a password reset "
                          "for this account.",
                "capture": None}
    player = _deep_obj(data, ("playerLoginRes",)) or {}
    if player.get("registrationId") and not success:
        return {"alive": False, "verdict": "activation_needed",
                "detail": "BetArabia account needs activation "
                          "before login.",
                "capture": None}
    if not success:
        verdict = classify_error(status, getattr(resp, "text", ""),
                                 code, message)
        detail = message or ("BetArabia login HTTP %s" % status)
        return {"alive": False, "verdict": verdict,
                "detail": detail, "capture": None}

    # Logged in: best-effort capture endpoints, session cookie.
    bodies = [data]
    notes = ["login ok"]
    for label, url in (("status", STATUS_URL),
                       ("balances", BALANCES_URL),
                       ("login_details", LOGIN_DETAILS_URL),
                       ("segments", SEGMENTS_URL),
                       ("currencies", CURRENCIES_URL)):
        try:
            r = s.get(url, timeout=(10, 20))
            d, ok, c, _m = _envelope(_json(r))
            notes.append("%s HTTP %s" % (label,
                                         getattr(r, "status_code", 0)))
            if d:
                bodies.append(d)
            elif isinstance(_json(r), dict) and _json(r):
                bodies.append(_json(r))
        except Exception as exc:
            notes.append("%s %s" % (label, type(exc).__name__))
    capture = build_capture(login, bodies, "; ".join(notes))
    return {"alive": True, "verdict": "alive",
            "detail": "BetArabia login OK.",
            "capture": capture}


# ------------------------------------------------------------------ render
def _row_value(cap, key):
    value = (cap or {}).get(key)
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return value


def plain_capture(cap):
    cap = cap or {}
    return "\n".join("%s: %s" % (label, _row_value(cap, key))
                     for label, key in CAPTURE_ROWS
                     if _row_value(cap, key) is not None)


_CARD_GROUPS = [
    ("Account", "user", "👤", (
        "username", "name", "first_name", "last_name",
        "email_masked", "email_verified", "phone_masked",
        "phone_verified", "country", "city", "language",
        "account_id")),
    ("Balance", "card", "💰", (
        "currency", "balance", "playable_balance",
        "casino_bonus", "sport_bonus", "bonus_total",
        "withdrawable", "locked_balance")),
    ("Status", "crown", "👑", (
        "vip_level", "segments", "kyc_verified",
        "account_status", "status", "expiry", "days_left",
        "auto_renew", "on_hold", "trial", "bonus_expiry",
        "vip_expiry", "can_play", "is_test",
        "registered", "last_login", "total_deposits",
        "deposit_status", "login_method",
        "two_factor_enabled", "verification_status",
        "blacklisted", "must_change_password", "barcode")),
    ("Check", "key", "🔑", ("live_check", "checked_at")),
]


def format_betarabia_card(cap, footer=None):
    cap = classify.enrich_capture(cap or {})
    labels = {key: label for label, key in CAPTURE_ROWS}
    sections = []
    for header, slot, fallback, keys in _CARD_GROUPS:
        rows_out = [(labels[k], _row_value(cap, k))

                    for k in keys if k in labels

                    and _row_value(cap, k) is not None]

        if rows_out:

            sections.append({
            "header": header, "slot": slot,
            "fallback": fallback, "rows": rows_out})
    title = "BetArabia capture"
    if cap.get("username"):
        title += " — %s" % cap["username"]
    return uiformat.capture_card(title, sections, footer=footer,
                                 title_slot="success",
                                 title_fallback="🎰")


def format_betarabia_failure(verdict, detail):
    msgs = {
        "wrong_password": "BetArabia rejected the username/password.",
        "two_factor": ("BetArabia accepted the password but "
                       "asked for a 2FA/PIN code."),
        "password_reset": "BetArabia requires a password reset.",
        "activation_needed": "BetArabia account needs activation.",
        "bot_blocked": ("BetArabia bot filter blocked the "
                        "request — password NOT tested."),
        "rate_limited": "BetArabia rate-limited — wait and retry once.",
        "captcha": ("BetArabia asked for a captcha — password "
                    "NOT proven wrong."),
        "geo_blocked": ("BetArabia geo restriction from this IP."),
        "network_timeout": ("BetArabia timed out — password NOT "
                            "tested. Retry once."),
        "network": "Network error reaching BetArabia — password NOT tested.",
        "login_rejected": "BetArabia rejected the login.",
        "bulk": BULK_MESSAGE,
        "no_account": "Send ONE user:pass for your own BetArabia account.",
    }
    bullets = [msgs.get(verdict, "BetArabia check failed.")]
    if detail and detail not in bullets[0]:
        bullets.append(detail)
    return uiformat.capture_card(
        "BetArabia check failed",
        [{"header": "What happened", "slot": "error",
          "fallback": "❌", "bullets": bullets}],
        title_slot="error", title_fallback="🎰")
