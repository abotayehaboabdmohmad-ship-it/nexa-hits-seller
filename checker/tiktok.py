"""TikTok single-account capture (requests-only, no browser).

Scope (Mohamad, 2026-12-13): HIS account only, ONE account at
a time, to see the capture. There is deliberately NO bulk
mode: multi-line / file input with more than one account is
rejected before any login attempt.

Known from public code + anonymous dummy probes (2026-12-13,
no real credentials used in research):
  - Web login: POST https://www.tiktok.com/passport/web/user/login/
    form username/password XOR-5 hex encoded, aid=1988,
    account_sdk_source=web. From this datacenter egress TikTok
    gates it: dummy probe returned error_code 16
    "Application has no permissions", then error_code 7
    "Maximum number of attempts reached" — the flow expects
    browser-generated msToken/verifyFp signing and residential
    IP. App API (api16-*.tiktokv.com/passport/user/login/,
    aid=1233) answered the same error_code 7 unsigned.
    So password login here is honestly classified
    captcha/rate_limited/bot_blocked when gated — password
    NOT proven wrong, captcha never solved.
  - Session import fallback: a sessionid cookie (from his own
    logged-in browser) checks via
    GET /passport/web/account/info/?aid=1988
    (anonymous probe: error_code 13 session_expired — endpoint
    alive). Session cookies: sessionid / sid_tt / uid_tt.
  - Public profile capture: GET https://www.tiktok.com/@<user>
    embedded __UNIVERSAL_DATA_FOR_REHYDRATION__ JSON carries
    user + stats (followers/following/likes/videos, verified,
    private, bio, region...). Proven anonymously 2026-12-13.
    /api/user/detail/ returned empty unsigned, so the profile
    page JSON is the capture source.
  - Credentials/session never go through the scraped
    free-proxy pool — direct egress or CHECKER_PROXY only.
    Password/session values are never output, logged, or
    stored; no state file is kept for TikTok at all.

Capture fields are only filled from fields TikTok actually
returns; absent stays empty and renders as —.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

import classify
import uiformat

TIMEOUT = (10, 30)
IMPERSONATE = "chrome"
BASE = "https://www.tiktok.com"
LOGIN_URL = BASE + "/passport/web/user/login/"
ACCOUNT_INFO_URL = BASE + "/passport/web/account/info/"
# Wallet / level endpoints (shape from Mohamad's uploaded
# Checker.py, read as text 2026-12-15, reimplemented here;
# its hard-coded msToken/X-Bogus/X-Gnarly are NOT used).
WALLET_COINS_URL = ("https://webcast.tiktok.com/webcast/"
                    "wallet_api/diamond_buy/permission/")
CASHIER_INFO_URL = ("https://webcast.tiktok.com/webcast/"
                    "wallet_api/fs/webapp_recharge_cashier/"
                    "cashier_basic_info")
WEBCAST_USER_URL = ("https://webcast31-normal-no1a.tiktokv.eu"
                    "/webcast/user/")

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
       "AppleWebKit/537.36 (KHTML, like Gecko) "
       "Chrome/137.0.0.0 Safari/537.36")

BULK_MESSAGE = (
    "TikTok is single-account only — send ONE user:pass "
    "(or one session cookie) for your own account. "
    "Bulk/files with more than one account are not checked.")

SESSION_COOKIE_NAMES = ("sessionid", "sid_tt", "sessionid_ss",
                        "uid_tt", "uid_tt_ss", "tt_csrf_token",
                        "msToken", "ttwid", "store-idc",
                        "tt-target-idc")


# ------------------------------------------------------------------ parse
def _account_lines(text):
    lines = []
    for raw in (text or "").splitlines():
        line = raw.strip().strip(",;")
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^\d+[\.\)]\s*", "", line)
        line = re.sub(r"^[-•*]\s*", "", line)
        if ":" in line or "|" in line:
            lines.append(line)
    return lines


def _parse_cookies(text):
    """Extract TikTok session cookies from common exports.

    Accepts cookie-header text, Netscape txt, JSON exports,
    and key=value lines. Returns dict or {}.
    """
    cookies = {}
    if not text:
        return cookies
    # JSON export: [{"name":..,"value":..}] or {"sessionid":..}
    stripped = text.strip()
    if stripped.startswith(("[", "{")):
        try:
            data = json.loads(stripped)
        except Exception:
            data = None
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    name = item.get("name") or item.get("Name")
                    value = item.get("value") or item.get("Value")
                    if name in SESSION_COOKIE_NAMES and value:
                        cookies[name] = str(value)
        elif isinstance(data, dict):
            for name in SESSION_COOKIE_NAMES:
                if data.get(name):
                    cookies[name] = str(data[name])
            for item in data.get("cookies") or []:
                if isinstance(item, dict):
                    name = item.get("name")
                    if name in SESSION_COOKIE_NAMES and item.get("value"):
                        cookies[name] = str(item["value"])
        if cookies:
            return cookies
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        # Netscape: domain flag path secure expiry name value
        parts = line.split("\t")
        if len(parts) >= 7 and parts[-2] in SESSION_COOKIE_NAMES:
            cookies[parts[-2]] = parts[-1].strip()
            continue
        # cookie header / key=value pairs separated by ;
        for pair in line.split(";"):
            pair = pair.strip()
            if "=" not in pair:
                continue
            name, _, value = pair.partition("=")
            name, value = name.strip(), value.strip().strip('"')
            if name in SESSION_COOKIE_NAMES and value:
                cookies[name] = value
    return cookies


def parse_tiktok_single(data):
    """Parse exactly ONE user:pass / mail:pass or one session.

    Returns {"account": {...}} or {"session": {cookies}} or
    {"error": "bulk"|"no_account", "count": n}. More than
    one account line is rejected — no bulk, ever.
    """
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", "ignore")
    else:
        text = data or ""
    cookies = _parse_cookies(text)
    if cookies.get("sessionid") or cookies.get("sid_tt"):
        # A session file must not also smuggle account lines.
        return {"session": cookies, "count": 1}
    lines = _account_lines(text)
    if not lines:
        return {"error": "no_account", "count": 0}
    if len(lines) > 1:
        return {"error": "bulk", "count": len(lines)}
    line = lines[0]
    line = re.split(r"\s+\|\s+", line)[0].strip()
    if "|" in line and ":" not in line.split("|")[0]:
        login, _, password = line.partition("|")
    else:
        login, _, password = line.partition(":")
    login, password = login.strip().lstrip("@"), password.strip()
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
        "Referer": BASE + "/login",
    }
    proxy = (os.environ.get("CHECKER_PROXY") or os.environ.get("RESI_PROXY") or "").strip()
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


def xor_hex(text, key=5):
    """TikTok passport field encoding: XOR each char, hex."""
    return "".join("%02x" % (ord(c) ^ key) for c in str(text))


def classify_error(status, body):
    """Verdict from passport error_code/description."""
    data = (body or {}).get("data") or {}
    code = data.get("error_code")
    desc = str(data.get("description") or "").lower()
    captcha = data.get("captcha")
    if code in (1105, 2136) or captcha or "captcha" in desc \
            or "verify" in desc and "human" in desc:
        return "captcha"
    if code == 7 or status == 429 or "too frequently" in desc \
            or "maximum number of attempts" in desc \
            or "rate" in desc:
        return "rate_limited"
    if code == 16 or "no permissions" in desc:
        return "bot_blocked"
    if code in (2046, 2048, 1013, 1006) \
            or "incorrect" in desc or "invalid" in desc \
            or "wrong" in desc or "doesn't match" in desc \
            or "does not match" in desc:
        return "wrong_password"
    if code == 2135 or "two-factor" in desc or "2-step" in desc \
            or "verification code" in desc:
        return "two_factor"
    if code == 13 or "session expired" in desc:
        return "session_expired"
    if status in (401, 403, 406):
        return "bot_blocked"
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
    if depth > 8 or not isinstance(obj, (dict, list)):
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


def _count(value):
    if value is None:
        return None
    try:
        return "{:,}".format(int(value))
    except (TypeError, ValueError):
        return _scalar(value)


def _date_from_ts(value):
    try:
        ts = int(value)
    except (TypeError, ValueError):
        return _scalar(value)
    if ts <= 0:
        return None
    if ts > 10_000_000_000:  # ms
        ts //= 1000
    try:
        return datetime.fromtimestamp(
            ts, timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return None


CAPTURE_ROWS = [
    ("Username", "username"),
    ("Nickname", "nickname"),
    ("User ID", "user_id"),
    ("Verified", "verified"),
    ("Private account", "private"),
    ("Followers", "followers"),
    ("Following", "following"),
    ("Likes (hearts)", "likes"),
    ("Videos", "videos"),
    ("Friends", "friends"),
    ("Bio", "bio"),
    ("Country / region", "country"),
    ("Language", "language"),
    ("Email", "email_masked"),
    ("Phone", "phone_masked"),
    ("Registered", "registered"),
    ("Account status", "account_status"),
    ("Status", "status"),
    ("Plan", "plan"),
    ("Expiry", "expiry"),
    ("Days left", "days_left"),
    ("Auto-renew", "auto_renew"),
    ("On Hold", "on_hold"),
    ("Trial", "trial"),
    ("Commerce / seller", "commerce"),
    ("Coins", "coins"),
    ("Wallet balance", "wallet_balance"),
    ("Payment methods", "payment_methods"),
    ("Level", "level"),
    ("Live check", "live_check"),
    ("Checked at", "checked_at"),
]


def _capture_scopes(bodies):
    """Scope bodies to real user/stats/account objects.

    Deep-searching the whole profile page pollutes capture
    with suggested-user / app-context fields, so only the
    webapp.user-detail userInfo and passport account data
    are used. A status-only user-detail (e.g. 10221
    "user banned") becomes an explicit account status.
    """
    scopes = []
    for body in bodies or []:
        if not isinstance(body, dict):
            continue
        scope = body.get("__DEFAULT_SCOPE__")
        if isinstance(scope, dict):
            detail = scope.get("webapp.user-detail") or {}
            info = detail.get("userInfo") or {}
            if isinstance(info.get("user"), dict):
                scopes.append(info["user"])
            if isinstance(info.get("stats"), dict):
                scopes.append(info["stats"])
            elif isinstance(info.get("statsV2"), dict):
                scopes.append(info["statsV2"])
            code = detail.get("statusCode")
            if code not in (None, 0, "0"):
                msg = detail.get("statusMsg") or ""
                label = {10221: "Banned"}.get(code)
                status = label or ("statusCode %s %s"
                                   % (code, msg)).strip()
                scopes.append({"account_status": status})
            continue
        data = body.get("data")
        if isinstance(data, dict) and data:
            scopes.append(data)
        else:
            scopes.append(body)
    return scopes


def build_capture(login, bodies, live_check="", extra=None):
    bodies = _capture_scopes(
        [b for b in (bodies or []) if isinstance(b, dict)])

    def deep(*keys):
        for body in bodies:
            got = _deep(body, keys)
            if got is not None:
                return got
        return None

    username = deep("uniqueId", "unique_id", "username")
    if not username and login and "@" not in str(login):
        username = str(login).lstrip("@")
    registered = deep("createTime", "create_time",
                      "register_time", "registeredAt")
    cap = {
        "username": ("@" + str(username).lstrip("@"))
        if username else None,
        "nickname": deep("nickname", "nickName", "name"),
        "user_id": deep("user_id", "userId", "uid", "id"),
        "verified": _bool_text(deep("verified", "isVerified",
                                    "is_verified")),
        "private": _bool_text(deep("privateAccount",
                                   "isPrivate", "private")),
        "followers": _count(deep("followerCount",
                                 "follower_count", "fans")),
        "following": _count(deep("followingCount",
                                 "following_count")),
        "likes": _count(deep("heartCount", "heart",
                             "likeCount", "total_favorited")),
        "videos": _count(deep("videoCount", "video_count",
                              "aweme_count")),
        "friends": _count(deep("friendCount", "friend_count")),
        "bio": deep("signature", "bio", "bio_description"),
        "country": deep("region", "country", "country_code",
                        "userRegion"),
        "language": deep("language", "locale"),
        "email_masked": _mask_email(
            deep("email", "emailAddress")
            or (login if login and "@" in str(login) else None)),
        "phone_masked": _mask_phone(deep(
            "mobile", "phone", "phoneNumber", "mobile_number")),
        "registered": _date_from_ts(registered)
        if registered is not None else None,
        "account_status": deep("account_status", "status",
                               "user_status"),
        "commerce": _bool_text(deep("commerceUser",
                                    "isSeller", "seller")),
        "status": deep("subscription_status",
                       "membership_status", "plan_status"),
        "plan": deep("plan", "plan_name", "subscription",
                     "membership", "tier"),
        "expiry": deep("expiry", "expiresAt", "expires_at",
                       "expirationDate", "validUntil",
                       "subscription_end", "endDate"),
        "live_check": live_check or None,
        "checked_at": datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M UTC"),
    }
    # status=0 etc. is noise, not an account status
    if cap["account_status"] in (0, "0"):
        cap["account_status"] = None
    for key in ("coins", "wallet_balance",
                "payment_methods", "level"):
        value = (extra or {}).get(key)
        if value not in (None, "", []):
            cap[key] = value
    return classify.enrich_capture(cap)


def parse_wallet(body):
    """Coins + exchange revenue from diamond_buy/permission."""
    data = (body or {}).get("data") or {}
    coins = data.get("coins")
    revenue = (data.get("exchange") or {}).get("revenue")
    out = {}
    if coins is not None:
        out["coins"] = _count(coins)
    if revenue is not None:
        try:
            out["wallet_balance"] = "%.2f" % (float(revenue) / 100)
        except (TypeError, ValueError):
            pass
    return out


def parse_payment_methods(body):
    """Masked payment identities only, never full numbers."""
    methods = ((body or {}).get("data") or {}).get("methods") or []
    masked = [str(m.get("masked_identity"))
              for m in methods
              if isinstance(m, dict) and m.get("masked_identity")]
    return ", ".join(masked) if masked else None


def parse_level(text):
    match = re.search(r"(?:المستوى رقم|level)\s*[:#]?\s*(\d+)",
                      str(text or ""), re.I)
    return match.group(1) if match else None


def fetch_wallet_capture(session, user_id=None):
    """Best-effort coins/wallet/payment/level for a live
    session. Every leg optional; failures just omit fields."""
    extra, notes = {}, []
    try:
        resp = session.get(
            WALLET_COINS_URL,
            params={"aid": "1988", "device_platform": "web_pc"},
            timeout=TIMEOUT)
        extra.update(parse_wallet(_json(resp)))
        if extra:
            notes.append("wallet ok")
    except Exception:
        pass
    try:
        resp = session.post(
            CASHIER_INFO_URL, params={"aid": "1988", "os": "windows"},
            json={"configuration": {"environment": "live",
                                     "flow": "web"},
                  "pm_show_scene": "cashier"},
            timeout=TIMEOUT)
        methods = parse_payment_methods(_json(resp))
        if methods:
            extra["payment_methods"] = methods
            notes.append("payment ok")
    except Exception:
        pass
    if user_id:
        try:
            resp = session.get(
                WEBCAST_USER_URL,
                params={"aid": "1233", "target_uid": user_id,
                        "device_platform": "android"},
                timeout=TIMEOUT)
            level = parse_level(getattr(resp, "text", ""))
            if level:
                extra["level"] = level
                notes.append("level ok")
        except Exception:
            pass
    return extra, notes


def _profile_bodies(html):
    """Embedded universal-data JSON from a profile page."""
    bodies = []
    if not html:
        return bodies
    for pattern in (
            r'id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>(.*?)</script>',
            r'id="SIGI_STATE"[^>]*>(.*?)</script>'):
        for match in re.findall(pattern, html, re.S):
            try:
                data = json.loads(match)
            except Exception:
                continue
            if isinstance(data, dict):
                bodies.append(data)
    return bodies


def fetch_public_profile(session, username):
    """Public capture bodies for @username (no login needed)."""
    username = str(username or "").strip().lstrip("@")
    if not username or "@" in username or "/" in username:
        return [], "no username for public profile"
    try:
        resp = session.get("%s/@%s" % (BASE, username),
                           timeout=TIMEOUT)
    except Exception as exc:
        return [], "profile %s" % type(exc).__name__
    bodies = _profile_bodies(getattr(resp, "text", "") or "")
    note = "profile HTTP %s" % getattr(resp, "status_code", 0)
    if bodies:
        note += " (embedded JSON)"
    return bodies, note


def _account_info(session):
    try:
        resp = session.get(ACCOUNT_INFO_URL,
                           params={"aid": "1988"},
                           timeout=TIMEOUT)
    except Exception as exc:
        return None, "account/info %s" % type(exc).__name__
    body = _json(resp)
    data = body.get("data") or {}
    if data.get("error_code"):
        return None, "account/info error %s" % data["error_code"]
    return body, "account/info ok"


# ------------------------------------------------------------------ check
def check_tiktok_account(login, password, session=None):
    """One login attempt for the owner's own account.

    Returns {alive, verdict, detail, capture}. On a gated
    verdict (captcha/rate/bot-block) with a username login,
    the public profile capture is still attached so he sees
    the account — clearly labelled password NOT tested.
    """
    s = session or _session()
    try:
        s.get(BASE + "/login", timeout=(10, 20))
    except Exception:
        pass
    is_email = "@" in str(login or "")
    data = {
        "aid": "1988",
        "account_sdk_source": "web",
        "sdk_version": "2.1.8-tiktok",
        "language": "en",
        "password": xor_hex(password),
    }
    data["email" if is_email else "username"] = xor_hex(login)
    try:
        resp = s.post(LOGIN_URL, data=data, timeout=TIMEOUT)
    except Exception as exc:
        verdict = "network_timeout" if _is_timeout(exc) else "network"
        return {"alive": False, "verdict": verdict,
                "detail": "TikTok login request failed (%s) — "
                          "password NOT tested."
                          % type(exc).__name__,
                "capture": None}
    body = _json(resp)
    data_out = body.get("data") or {}
    status = getattr(resp, "status_code", 0)
    error_code = data_out.get("error_code")

    if error_code in (0, None) and (
            data_out.get("user_id") or data_out.get("username")
            or data_out.get("screen_name")):
        bodies = [body]
        notes = ["login ok"]
        info, note = _account_info(s)
        notes.append(note)
        if info:
            bodies.append(info)
        username = (data_out.get("username")
                    or data_out.get("screen_name")
                    or (login if not is_email else None))
        if username:
            prof, note = fetch_public_profile(s, username)
            notes.append(note)
            bodies.extend(prof)
        extra, wnotes = fetch_wallet_capture(
            s, data_out.get("user_id"))
        notes.extend(wnotes)
        capture = build_capture(login, bodies,
                                "; ".join(notes), extra)
        return {"alive": True, "verdict": "alive",
                "detail": "TikTok login OK.",
                "capture": capture}

    verdict = classify_error(status, body)
    detail = str(data_out.get("description")
                 or "TikTok login HTTP %s" % status)
    if error_code is not None:
        detail += " (error_code %s)" % error_code
    capture = None
    if verdict in ("captcha", "rate_limited", "bot_blocked") \
            and not is_email:
        prof, note = fetch_public_profile(s, login)
        if prof:
            capture = build_capture(
                login, prof,
                "password NOT tested (%s); public profile only; %s"
                % (verdict, note))
            detail += (" Public profile capture attached — "
                       "password NOT tested.")
    return {"alive": False, "verdict": verdict,
            "detail": detail, "capture": capture}


def check_tiktok_session(cookies, session=None):
    """Check one imported session (his own logged-in browser)."""
    s = session or _session()
    try:
        for name, value in (cookies or {}).items():
            s.cookies.set(name, value, domain=".tiktok.com")
    except Exception:
        pass
    info, note = _account_info(s)
    if not info:
        verdict = "session_expired" if "error 13" in note \
            else "login_rejected"
        return {"alive": False, "verdict": verdict,
                "detail": "TikTok session not accepted (%s). "
                          "Export a fresh sessionid cookie "
                          "from your logged-in browser." % note,
                "capture": None}
    bodies = [info]
    notes = [note]
    username = _deep(info, ("username", "uniqueId",
                            "screen_name"))
    if username:
        prof, pnote = fetch_public_profile(s, username)
        notes.append(pnote)
        bodies.extend(prof)
    extra, wnotes = fetch_wallet_capture(
        s, _deep(info, ("user_id", "uid", "id")))
    notes.extend(wnotes)
    capture = build_capture(username, bodies,
                            "; ".join(notes), extra)
    return {"alive": True, "verdict": "alive",
            "detail": "TikTok session OK.",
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
    ("Profile", "user", "👤", (
        "username", "nickname", "user_id", "verified",
        "private", "bio", "country", "language")),
    ("Stats", "crown", "📊", (
        "followers", "following", "likes", "videos",
        "friends")),
    ("Account", "card", "🔐", (
        "email_masked", "phone_masked", "registered",
        "account_status", "status", "plan", "expiry",
        "days_left", "auto_renew", "on_hold", "trial",
        "commerce")),
    ("Wallet", "gem", "💰", (
        "coins", "wallet_balance", "payment_methods",
        "level")),
    ("Check", "key", "🔑", ("live_check", "checked_at")),
]


def format_tiktok_card(cap, footer=None):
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
    title = "TikTok capture"
    if cap.get("username"):
        title += " — %s" % cap["username"]
    return uiformat.capture_card(title, sections, footer=footer,
                                 title_slot="success",
                                 title_fallback="🎵")


def format_tiktok_failure(verdict, detail):
    msgs = {
        "wrong_password": "TikTok rejected the username/password.",
        "two_factor": ("TikTok asked for a verification code — "
                       "finish login in the app/browser."),
        "bot_blocked": ("TikTok gates password login from this "
                        "server IP (error 16) — password NOT "
                        "tested. Send a sessionid cookie file "
                        "from your logged-in browser instead."),
        "rate_limited": ("TikTok rate-limited this IP "
                         "(error 7) — password NOT tested. "
                         "Wait, or send a sessionid cookie "
                         "file instead."),
        "captcha": ("TikTok asked for a captcha — password NOT "
                    "proven wrong. Send a sessionid cookie "
                    "file from your logged-in browser."),
        "session_expired": "TikTok session expired — export a fresh one.",
        "network_timeout": ("TikTok timed out — password NOT "
                            "tested. Retry once."),
        "network": "Network error reaching TikTok — password NOT tested.",
        "login_rejected": "TikTok rejected the login.",
        "bulk": BULK_MESSAGE,
        "no_account": ("Send ONE user:pass for your own TikTok "
                       "account, or one session cookie file."),
    }
    bullets = [msgs.get(verdict, "TikTok check failed.")]
    if detail and detail not in bullets[0]:
        bullets.append(detail)
    return uiformat.capture_card(
        "TikTok check failed",
        [{"header": "What happened", "slot": "error",
          "fallback": "❌", "bullets": bullets}],
        title_slot="error", title_fallback="🎵")
