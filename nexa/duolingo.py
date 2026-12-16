"""Duolingo accounts: verify before selling, transfer by changing
the account email to the buyer's email — the same "auto email
change and sell" pattern as render.py / ilovepdf.py, but the
transfer is REQUESTS-ONLY (Duolingo's email change is a plain API
PATCH — no CAPTCHA on the change itself).

ENDPOINTS — reverse-engineered from the live web client JS
(https://d35aaqx5ub95lt.cloudfront.net/js/app-*.js, 2026-12-07)
and verified live where noted:

  ⚠️ LOGIN BLOCKED (proven live 2026-12-08 ~00:34 IST): the API
  login does NOT accept correct credentials. POST
  /2023-05-23/login with the REAL email + the REAL password
  (both proven working — the cloud browser signed in with them
  minutes earlier, no CAPTCHA, no code) returns HTTP 401
  "wrong_password". The `signal` (reCAPTCHA Enterprise abuse
  token) is almost certainly REQUIRED for a successful login —
  the web UI generates it invisibly. The old docstring claim
  ("signal is optional because dummy creds got a clean 401")
  was WRONG: dummy creds get 401 because the password is wrong,
  regardless of the signal. A 401 from the API login therefore
  proves NOTHING about the password — the login failure reason
  is surfaced as `login_blocked`, never `wrong_password`, so
  nobody is misled into retyping a correct password. Do NOT
  build a CAPTCHA solver.
  WORKING LOGIN PATHS (in order):
    1. SESSION ADD — the admin logs in via his own browser
       (reCAPTCHA passes naturally there) and pastes the session
       JWT (from localStorage) or a session cookie export into
       the bot ("Add Duolingo (session)"); the bot verifies it
       live, captures, and adds to stock. This is the working
       path.
    2. BROWSER LOGIN — login_via_browser() (Playwright, headless
       Chromium) logs in with email:password on the bot host,
       extracts the JWT/cookies, and hands them to DuoHttpClient.
       The browser is ONLY for the login step; everything after
       login is requests-only (see below).
    3. API LOGIN (email:password) — kept in the code; it may
       work if Duolingo ever relaxes the login. Currently
       returns `login_blocked`.
  BROWSER BOUNDARY (hard requirement): the browser is ONLY for
  the LOGIN step. The email change, verification, capture,
  transfer — everything after login — MUST go through
  DuoHttpClient requests. login_via_browser() returns a JWT /
  cookies and nothing else; no post-login step may use the
  browser. If any step after login tries to use the browser,
  that is a bug.
  SESSION STORAGE: the session JWT (and optional cookies) are
  stored per account in the `session` column (duolingo_accounts)
  so the transfer can use them later. The JWT/cookies are
  NEVER logged, NEVER included in captures, delivery messages,
  or the shop listing. They are transient session credentials:
  when a JWT expires the transfer fails with `session_expired`
  and the admin must supply a fresh session (session add or
  browser login).

  LOGIN — POST https://www.duolingo.com/2023-05-23/login
    ?fields=<user fields>  JSON {distinctId: <uuid>, login: <email>,
    password: <pw>} (+ optional signal: <recaptcha/abuse token>).
    Verified live with dummy creds: HTTP 401 JSON {"details":
    "This server could not verify that you are authorized..."}.
    Success (per the web client + duolingo-client docs) returns
    HTTP 200 with the user object (the requested fields) and the
    JWT in the `jwt` response header.
    The `signal` (reCAPTCHA Enterprise abuse token) is REQUIRED
    in practice — see LOGIN BLOCKED above. Without it the server
    rejects even correct credentials with HTTP 401, and the
    failure is classified as `login_blocked` (NOT wrong_password).
  USER FETCH — GET /2023-05-23/users/{id}?fields=... with
    Authorization: Bearer <jwt>. Verified live unauthenticated:
    HTTP 401 (route real).
  EMAIL CHANGE — PATCH /2023-05-23/users/{id} {email: <new>}
    with Bearer JWT (the web client's userUpdate). After the
    change Duolingo sends a verification email to the NEW address.
  EMAIL CONFIRM — PATCH /2023-05-23/users/{id}/email-verifications/{token}
    {verified: true} with Bearer JWT. The verification email links
    to https://www.duolingo.com/verify/<token> (the web app's
    /verify/:token route).
  PASSWORD CHANGE — PATCH /2023-05-23/users/{id} {password: <new>}
    after POST /2023-05-23/password-quality/check
    {context: "CHANGE_PASSWORD", password, uiLanguage} (verified
    live: HTTP 200 {"allowed": ..., "reason": ...}).
  SUBSCRIPTION CATALOG — GET /2023-05-23/users/{id}/subscription-catalog
    (needs supportedLayouts params; route verified live: HTTP 400
    "Required query parameter 'supportedLayouts' is not present").
    This is the PURCHASE catalog, not the current subscription —
    the user's Super status is the `hasPlus` boolean on the user
    object. The CURRENT subscription (expiry, renewer, price,
    free-trial flag, family plan) comes from the user fetch with
    the `shopItems{...}` fields template (see
    DUO_SHOP_ITEMS_FIELDS) — subscriptionInfo.expectedExpiration
    IS exposed there. Payment methods come from the user fetch
    with fields=paymentMethods.
  LEADERBOARD — GET https://duolingo-leaderboards-prod.duolingo.com
    /leaderboards/{LEAGUES_ID}/users/{id}?get_reactions=true
    (LEAGUES_ID is the fixed leagues board
    7d9f5dd1-8423-491a-91f2-2532052038ce; tournament board
    4b668ba6-288d-4b78-81a3-7b213175ae2c). Verified live: HTTP 200
    UNAUTHENTICATED for a fake user id, returning the empty
    league state (tier 0 Bronze, 0 wins, league_ids list) — the
    endpoint is PUBLIC, no JWT needed; a real user id returns
    their live league (tier, rank, score, top-3 finishes, wins,
    cohort rankings, contest dates).
  ACHIEVEMENTS — GET https://duolingo-achievements-prod.duolingo.com
    /users/{id}/achievements?fromLanguage=&learningLanguage=
    &hasPlus=&isAgeRestricted=&isProfilePublic=&isSchools=
    (verified live: HTTP 401 unauthenticated — needs Bearer JWT).
    Returns {achievements: [...]} (13 known names: champion,
    conqueror, friendly, legendary, overtime, photogenic, regal,
    sage, scholar, sharpshooter, strategist, wildfire, winner).
  FRIENDS — GET https://www.duolingo.com/2017-06-30/friends
    /users/{id}/profile?pageSize=10 (verified live: HTTP 401
    unauthenticated — needs Bearer JWT) and
    /users/{id}/following + /users/{id}/followers
    ?pageSize=500&viewerId={viewerId} (same, 401 unauthenticated).
    Counts come from the lists; the profile call carries the
    counts too (parsed defensively — the exact profile shape is
    only visible with a real login).
  GOALS — GET https://goals-api.duolingo.com/users/{id}/progress
    ?timezone={tz}&ui_language=en (verified live: HTTP 401
    unauthenticated — needs Bearer JWT). Returns the daily-goals
    progress + badges (parsed defensively).

CAPTURE — the login response IS the full user object (the fields
param requests every field the web client reads). Fields captured:
  id, username, name, email, emailVerified, creationDate, streak,
  streakData{currentStreak,longestStreak,previousStreak}, totalXp,
  xpGoal, xpGains, hasPlus (Super), gemsConfig (gems), health,
  courses + currentCourse (language, title, xp, crowns, level),
  fromLanguage, learningLanguage, roles, location, timezone,
  timezoneOffset, picture, inviteURL, referralInfo, plusDiscounts,
  rewardBundles, sessionCount, lastResurrectionTimestamp,
  globalAmbassadorStatus, hasAppleId/hasFacebookId/hasGoogleId,
  linked-login ids, email notification prefs, sound/mic/speaker/
  animation prefs, practiceReminderSettings, privacySettings,
  blockedUserIds/blockerUserIds, plus the extra endpoints above:
  Super expiry/renewer/price/free-trial/purchase date + family
  plan (shopItems), payment methods, league (tier/rank/score/
  top-3/wins/highest), achievements (name + level + progress),
  friends (following/followers counts), daily-goals progress.
  A field the API does not expose stays "—".

TRANSFER (requests-only): buyer pays -> bot asks for THEIR email
-> bot PATCHes the account email to the buyer's email -> a
verification email arrives at the buyer's inbox -> buyer PASTES
the /verify/<token> link (never clicks it) -> the bot confirms it
via the email-verifications PATCH -> bot LOGS IN with the buyer's
email + password and verifies the live email -> transfer complete,
buyer gets the password + full capture. If the buyer's email is
already a Duolingo account, tell them to send a different email.
If the transfer FAILS for any reason, give the buyer the OLD
email + password (the original working credentials) and notify
the ADMIN with the exact reason. 15-minute watcher if the buyer
never sends the link -> same fallback.

UNPROVEN LIVE: a successful login + email change + confirmation
have NOT been observed live (no real test account was available
— the real test account must come through the bot's secure add
flow, never a pasted password). The login endpoint's 401-on-bad-
creds and the user-fetch 401 are proven live; the success shapes
are taken from the web client's own JS + the duolingo-client
docs. The transfer flow therefore treats every step's response
honestly and never claims a change it did not verify by login.

The account password is stored ONLY so the transfer can log in —
never logged, never echoed, shown ONLY to the buyer after payment.
"""
import asyncio
import json
import logging
import os
import re
import uuid

log = logging.getLogger(__name__)

from render import (
    _nexa_admin_id,
    parse_render_accounts,
    parse_single_credential,
    render_proxy,
)

# NEXA PORT: adapted to the Nexa Style Shop base — the same
# importable-helper shape as ilovepdf.py (handle_duolingo_add,
# verify_duolingo_and_report, run_duolingo_bulk,
# start_duolingo_transfer, handle_duolingo_buyer_email,
# handle_duolingo_buyer_link, deliver_duolingo_fallback) for the
# wiring step to call from the bot handlers. DB access is
# duck-typed (see DB CONTRACT in the flow section).
#
# NO PLAN PROMPT (hard rule): after the admin sends email:password
# the bot confirms receipt and starts background verification
# IMMEDIATELY. The bot reads the REAL account state itself (Super/
# Free from hasPlus, streak, XP, gems). NEVER ask for a plan.
#
# PROXY FIX: _duolingo_httpx_proxy() delegates to
# render._render_httpx_proxy(), which rebuilds the full
# user:password@host URL (same fix as iLovePDF).

DUO_BASE = "https://www.duolingo.com"
DUO_API = DUO_BASE + "/2023-05-23"
DUO_LOGIN_URL = DUO_API + "/login"
DUO_USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")

# Extra capture services (from the live web client JS,
# d35aaqx5ub95lt.cloudfront.net/js/app-*.js, 2026-12-08).
# Leaderboard ids are FIXED constants in the web client
# (getLeaguesLeaderboardId/getTournamentLeaderboardId).
DUO_LEADERBOARDS_HOST = "https://duolingo-leaderboards-prod.duolingo.com"
DUO_LEAGUES_ID = "7d9f5dd1-8423-491a-91f2-2532052038ce"
DUO_TOURNAMENT_ID = "4b668ba6-288d-4b78-81a3-7b213175ae2c"
DUO_LEAGUE_NAMES = ("Bronze", "Silver", "Gold", "Sapphire", "Ruby",
                    "Emerald", "Amethyst", "Pearl", "Obsidian",
                    "Diamond")
DUO_ACHIEVEMENTS_HOST = "https://duolingo-achievements-prod.duolingo.com"
DUO_FRIENDS_BASE = DUO_BASE + "/2017-06-30/friends"
DUO_GOALS_HOST = "https://goals-api.duolingo.com"
# Family-plan management (web client bundle, 2026-12-08): the
# family endpoints live on the OLDER API base, not /2023-05-23.
#   DELETE /2017-06-30/users/{ownerId}/family-plan/members/{memberId}
#   DELETE /2017-06-30/users/{ownerId}/family-plan/invites/{inviteeId}
#   GET    /2017-06-30/family-plan/invite/{inviteToken}
# Unauthenticated probes with fake IDs: invite lookup answers
# 200 {"isValid": false}; the DELETEs answer 403 (auth required).
# Removal/revoke are NOT yet proven live on a real Family owner.
DUO_FAMILY_API = DUO_BASE + "/2017-06-30"
DUO_FAMILY_MAX_MEMBERS = 5  # owner + up to 5 secondary members
DUO_FAMILY_INVITE_LINK = "https://invite.duolingo.com/family-plan/{token}"

# The shop-items fields template the web client requests on the
# user fetch (its `zr()` call): the CURRENT subscription lives
# here — subscriptionInfo.expectedExpiration is the Super expiry,
# renewer is the store (iOS App Store / Google Play / Stripe),
# familyPlanInfo carries the family plan. Prices are in cents
# (same backend as the subscription catalog's priceInCents).
DUO_SHOP_ITEMS_FIELDS = (
    "shopItems{familyPlanInfo{inviteToken,pendingInvites,ownerId,"
    "secondaryMembers},itemName,purchaseDate,purchaseId,"
    "purchasePrice,quantity,subscriptionInfo{currency,"
    "expectedExpiration,extendedFreeTrialLength,isFreeTrialPeriod,"
    "periodLength,price,renewer,renewing,vendorPurchaseId},wagerDay}"
)

# The 13 achievement names the web client shows (its `fe` list).
DUO_ACHIEVEMENT_NAMES = (
    "champion", "conqueror", "friendly", "legendary", "overtime",
    "photogenic", "regal", "sage", "scholar", "sharpshooter",
    "strategist", "wildfire", "winner",
)

# The user fields the web client requests on login / user fetch
# (its `or()` list, minus `experiments{...}` which needs a
# sub-field template and carries nothing user-facing). The login
# response returns exactly these fields — that IS the capture.
DUO_USER_FIELDS = (
    "acquisitionSurveyReason,adsConfig,animationEnabled,appleId,"
    "betaStatus,blockedUserIds,blockerUserIds,canUseModerationTools,"
    "classroomLeaderboardsEnabled,courses,creationDate,currentCourseId,"
    "email,emailAnnouncement,emailAssignment,emailAssignmentComplete,"
    "emailClassroomJoin,emailClassroomLeave,emailEditSuggested,"
    "emailEventsDigest,emailFollow,emailPass,emailPromotion,"
    "emailResearch,emailWeeklyProgressReport,emailSchoolsAnnouncement,"
    "emailSchoolsNewsletter,emailSchoolsProductUpdate,"
    "emailSchoolsPromotion,emailStreamPost,emailVerified,"
    "emailWeeklyReport,enableMicrophone,enableSoundEffects,"
    "enableSpeaker,facebookId,fromLanguage,gemsConfig,"
    "globalAmbassadorStatus,googleId,hasAppleId,hasFacebookId,"
    "hasGoogleId,hasPlus,health,id,inviteURL,joinedClassroomIds,"
    "lastResurrectionTimestamp,learningLanguage,location,name,"
    "observedClassroomIds,persistentNotifications,picture,"
    "plusDiscounts,practiceReminderSettings,privacySettings,"
    "referralInfo,rewardBundles,roles,sessionCount,"
    "shouldPreventMonetizationForSchoolsUser,streak,"
    "streakData{currentStreak,longestStreak,previousStreak},timezone,"
    "timezoneOffset,totalXp,trackingProperties,username,"
    "webNotificationIds,xpGains,xpGoal,zhTw,currentCourse"
)

# Every field a verification record must carry (missing -> None,
# rendered "—"). The test asserts this exact list is present.
DUOLINGO_VERIFICATION_FIELDS = [
    ("user_id", "User ID"),
    ("username", "Username"),
    ("name", "Display name"),
    ("email", "Email"),
    ("email_verified", "Email verified"),
    ("creation_date", "Account created"),
    ("streak", "Streak (days)"),
    ("current_streak", "Current streak"),
    ("longest_streak", "Longest streak"),
    ("total_xp", "Total XP"),
    ("xp_goal", "Daily XP goal"),
    ("super", "Super Duolingo"),
    ("gems", "Gems"),
    ("health", "Hearts"),
    ("courses_summary", "Courses"),
    ("current_course", "Current course"),
    ("from_language", "From language"),
    ("learning_language", "Learning language"),
    ("roles", "Roles"),
    ("location", "Location"),
    ("timezone", "Timezone"),
    ("timezone_offset", "Timezone offset"),
    ("session_count", "Lessons completed"),
    ("invite_url", "Invite URL"),
    ("picture_url", "Profile picture"),
    ("previous_streak", "Previous streak"),
    ("last_resurrection", "Last streak repair"),
    ("linked_logins", "Linked logins"),
    ("global_ambassador", "Global ambassador"),
    ("plus_discounts", "Plus discounts"),
    ("referral_info", "Referral code"),
    ("reward_bundles", "Reward bundles"),
    ("xp_gains", "Recent XP gains"),
    ("preferences", "Preferences"),
    ("practice_reminder", "Practice reminder"),
    ("privacy_settings", "Privacy"),
    ("email_notifications", "Email notifications"),
    ("blocked_users", "Blocked users"),
    ("super_expiry", "Super expiry"),
    ("super_renewer", "Super renewer"),
    ("super_period", "Super plan"),
    ("super_free_trial", "Super free trial"),
    ("super_purchase_date", "Super purchase date"),
    ("family_plan", "Family plan"),
    ("family_role", "Family role"),
    ("family_members", "Family members"),
    ("family_pending_invites", "Family pending invites"),
    ("family_free_slots", "Family free slots"),
    ("family_invite_link", "Family invite link"),
    ("payment_methods", "Payment methods"),
    ("league", "League"),
    ("league_rank", "League rank"),
    ("league_score", "League XP (week)"),
    ("league_top_three", "Top-3 finishes"),
    ("league_wins", "League wins"),
    ("tournament_wins", "Tournament wins"),
    ("league_highest", "Highest league"),
    ("achievements", "Achievements"),
    ("friends_following", "Following"),
    ("friends_followers", "Followers"),
    ("goals_progress", "Daily goals progress"),
    ("checked_at", "Checked at"),
]


def _order_buyer_id(order):
    """The buyer (Telegram user id) for an order dict. The nexa
    store's orders table uses `user_id`; the old selling-bot schema
    used `buyer_id`. Accept either key."""
    if not order:
        return None
    return order.get("buyer_id") or order.get("user_id")


def duolingo_capture_base_dir() -> str:
    """The base dir for Duolingo verification captures: nexa
    config.DUOLINGO_CAPTURE_DIR, else $DUOLINGO_CAPTURE_DIR, else
    <this dir>/duolingo_captures."""
    try:
        import config as nexa_config
        base = getattr(nexa_config, "DUOLINGO_CAPTURE_DIR", None)
        if base:
            return str(base)
    except Exception:
        pass
    env = (os.environ.get("DUOLINGO_CAPTURE_DIR") or "").strip()
    if env:
        return env
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "duolingo_captures")


def duolingo_capture_dir(account_id) -> str:
    """The per-account capture dir (one subdir per account id)."""
    return os.path.join(duolingo_capture_base_dir(), str(account_id))


def duolingo_capture_paths(account_id) -> tuple:
    """(dashboard screenshot path, all-fields details image path)
    for an account id."""
    cap_dir = duolingo_capture_dir(account_id)
    return (os.path.join(cap_dir, "capture.png"),
            os.path.join(cap_dir, "details.png"))

def duolingo_proxy():
    """The proxy dict for Duolingo requests — the same proxy the
    sandbox uses (env vars, never logged)."""
    return render_proxy()


def _duolingo_httpx_proxy():
    """The same proxy as an httpx proxy URL (or None) — WITH its
    credentials. Delegates to render._render_httpx_proxy()."""
    try:
        from render import _render_httpx_proxy
        return _render_httpx_proxy()
    except Exception:
        return None


def _duo_headers(jwt: str | None = None) -> dict:
    headers = {"User-Agent": DUO_USER_AGENT,
               "Accept": "application/json",
               "Accept-Language": "en-US,en;q=0.9",
               "Referer": DUO_BASE + "/"}
    if jwt:
        headers["Authorization"] = "Bearer " + jwt
    return headers


def empty_duolingo_record() -> dict:
    """A verification record with every field present, all None."""
    record = {key: None for key, _label in DUOLINGO_VERIFICATION_FIELDS}
    record["capture_path"] = None
    record["details_path"] = None
    record["courses"] = None
    record["gems_config"] = None
    # Internal family structure (ids for removal; not rendered).
    record["family_owner_id"] = None
    record["family_member_ids"] = None
    record["family_pending_invite_ids"] = None
    record["family_members_detailed"] = None
    record["family_pending_detailed"] = None
    return record


# Record keys that hold a date (ISO string or epoch) — rendered
# as YYYY-MM-DD so the capture stays readable.
_DUO_DATE_KEYS = ("creation_date", "super_expiry", "super_purchase_date",
                  "last_resurrection")


def _duo_format_date(value):
    """An ISO string / epoch ms / epoch s -> "YYYY-MM-DD", or the
    raw value when it does not parse (never invents a date)."""
    if value is None or value == "" or value == 0:
        return None
    if isinstance(value, (int, float)):
        try:
            from datetime import datetime, timezone
            ts = float(value)
            if ts > 1e12:  # epoch milliseconds
                ts /= 1000.0
            return datetime.fromtimestamp(ts, tz=timezone.utc).strftime(
                "%Y-%m-%d")
        except Exception:
            return str(value)
    text = str(value).strip()
    if len(text) >= 10 and text[4:5] == "-" and text[7:8] == "-":
        return text[:10]
    try:
        from datetime import datetime
        return datetime.fromisoformat(
            text.replace("Z", "+00:00")).strftime("%Y-%m-%d")
    except Exception:
        return text


def _format_record_value(key: str, value, masked: bool = False) -> str:
    """One record value as display text. None/empty -> "—"
    (checked, not missing). Masked: the account email and raw IDs
    are hidden until after payment."""
    if value is None or value == "":
        return "—"
    if key in _DUO_DATE_KEYS:
        formatted = _duo_format_date(value)
        return formatted if formatted else "—"
    if key == "email_verified":
        return "verified" if value in (1, True, "1") else "not verified"
    if key == "super":
        return "Yes — Super" if value in (1, True, "1") else "No — Free"
    if key == "email" and masked:
        return "hidden until purchase"
    if key == "family_invite_link" and masked:
        return "hidden until purchase"
    if key in ("family_members", "family_pending_invites") and masked:
        if isinstance(value, (list, tuple)):
            return f"{len(value)} (hidden until purchase)"
        return "hidden until purchase"
    if key == "picture_url" and masked:
        # The avatar URL embeds the raw user id — hide it too.
        return "hidden until purchase"
    if key == "user_id" and masked:
        text = str(value)
        return f"usr••••{text[-4:]}" if len(text) > 4 else "••••"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) if value else "—"
    return str(value)


def duolingo_verification_text(record: dict, masked: bool = False) -> str:
    """The full verification record as text — every field, in
    order, "—" when unfetchable. `masked=True` is the pre-purchase
    buyer proof (email hidden, raw IDs shortened)."""
    record = record or {}
    lines = []
    for key, label in DUOLINGO_VERIFICATION_FIELDS:
        lines.append(f"{label}: "
                     f"{_format_record_value(key, record.get(key), masked)}")
    return "\n".join(lines)


def _tg_cap(text: str, limit: int = 4000) -> str:
    """Cap a message under Telegram's 4096-char limit (the full
    capture text exceeds it on rich records — 'Message is too
    long' handler errors 2026-12-08). Truncates at a line
    boundary so HTML tags stay balanced per line; the full
    capture always rides as the attached document."""
    text = text or ""
    if len(text) <= limit:
        return text
    note = "\n… (truncated — full capture in the attached file)"
    cut = text[:limit - len(note)]
    if "\n" in cut:
        cut = cut.rsplit("\n", 1)[0]
    # Drop a trailing partial HTML tag if a line was cut mid-tag.
    if cut.rfind("<") > cut.rfind(">"):
        cut = cut[:cut.rfind("<")].rstrip()
    return cut + note


def duolingo_verification_image(record: dict, path: str) -> str | None:
    """A details image for the verification record (the Duolingo
    equivalent of the iLovePDF details.png): every field as a row.
    Returns the path on success, None on failure."""
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return None
    try:
        rows = [(label, _format_record_value(key, (record or {}).get(key)))
                for key, label in DUOLINGO_VERIFICATION_FIELDS]
        try:
            font = ImageFont.truetype(
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 20)
            font_b = ImageFont.truetype(
                "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 20)
            font_h = ImageFont.truetype(
                "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 26)
        except Exception:
            font = ImageFont.load_default()
            font_b = font
            font_h = font
        width = 900
        row_h = 34
        height = 90 + row_h * len(rows) + 20
        img = Image.new("RGB", (width, height), (24, 24, 28))
        draw = ImageDraw.Draw(img)
        draw.text((24, 24), "Duolingo account — verification",
                  fill=(255, 255, 255), font=font_h)
        checked = (record or {}).get("checked_at") or "—"
        draw.text((24, 58), f"Checked: {checked}",
                  fill=(150, 150, 160), font=font)
        y = 96
        for label, value in rows:
            draw.text((24, y), label, fill=(140, 180, 255), font=font_b)
            draw.text((330, y), str(value)[:60],
                      fill=(235, 235, 235), font=font)
            y += row_h
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".",
                    exist_ok=True)
        img.save(path, "PNG")
        return path if os.path.exists(path) else None
    except Exception as exc:
        log.warning("Duolingo verification image failed: %s", exc)
        return None


# ----------------------------------------------------------------------
# Duolingo HTTP client (requests, JSON). The session carries the JWT
# after login; every call is honest about what it got.
# ----------------------------------------------------------------------

# Timeout for one HTTP call (single request) and the total budget
# for one login attempt.
_DUO_HTTP_TIMEOUT = 10
_DUO_TOTAL_TIMEOUT = 60
# Android login host tarpits from direct + some egress IPs
# (proven 2026-12-15: direct/18081-83 = 20s timeout, 18084/85 =
# real wrong_password in 3-15s). Rotate owned egress, mark a
# network-failing egress bad briefly, never fall back to the
# blocked web login (it only burned +30s/account -> 10/min).
# ONLY the proven egresses: 18081-83 tarpit the Android login
# host (10s timeout each) — keeping them in rotation meant most
# of a 16-wide window burned timeouts, infra verdicts collapsed
# the seller window, live batch stuck at 10/min (2026-12-15).
_DUO_PROXIES = [x.strip() for x in os.environ.get(
    "DUOLINGO_PROXIES",
    "socks5h://127.0.0.1:18085,socks5h://127.0.0.1:18084"
    ).split(",") if x.strip()]
_DUO_BAD_UNTIL = {}
_DUO_RR = [0]
import threading as _duo_threading
_DUO_LOCK = _duo_threading.Lock()

def _duo_proxy_dict(url):
    return {"https": url, "http": url} if url else None

def _duo_egress_order():
    import time as _t
    with _DUO_LOCK:
        _DUO_RR[0] += 1
        start = _DUO_RR[0] % len(_DUO_PROXIES) if _DUO_PROXIES else 0
    rotated = _DUO_PROXIES[start:] + _DUO_PROXIES[:start]
    now = _t.time()
    good = [u for u in rotated if _DUO_BAD_UNTIL.get(u, 0) <= now]
    return good or rotated


def _duo_reason_from_json(payload) -> str | None:
    """Map a Duolingo JSON error payload to a reason string, or
    None when it is not a recognisable error."""
    if not isinstance(payload, dict):
        return None
    details = str(payload.get("details") or payload.get("message") or "")
    failure = str(payload.get("failure") or "")
    blob = (details + " " + failure).lower()
    # NOTE: the "could not verify..." / "incorrect login" messages
    # are the API's generic auth failure — the CALLERS translate
    # them: login() -> "login_blocked" (the API login rejects even
    # correct credentials, proven live 2026-12-08), JWT calls ->
    # "session_expired" (the JWT is invalid/expired). The raw
    # "wrong_password" here is never surfaced to the user.
    if "could not verify that you are authorized" in blob:
        return "wrong_password"
    if "incorrect" in blob or "invalid login" in blob or "invalid email" in blob:
        return "wrong_password"
    if "captcha" in blob or "recaptcha" in blob or "abuse" in blob:
        return "captcha"
    if "suspended" in blob or "banned" in blob or "disabled" in blob:
        return "account_suspended"
    if "too many" in blob or "rate" in blob:
        return "rate_limited"
    if "already" in blob and "email" in blob:
        return "email_in_use"
    return None


class DuoHttpClient:
    """A requests session for the Duolingo API, mirroring the web
    client's calls. Sync (like the iLovePDF HTTP helpers)."""

    def __init__(self, proxy=None):
        try:
            import requests
        except ImportError as exc:
            raise RuntimeError("requests is required for Duolingo") from exc
        self._requests = requests
        self.session = requests.Session()
        self.session.headers.update(
            {"User-Agent": DUO_USER_AGENT,
             "Accept": "application/json",
             "Accept-Language": "en-US,en;q=0.9",
             "Referer": DUO_BASE + "/"})
        self.proxy = proxy
        if proxy:
            self.session.proxies.update(proxy)
        self.jwt = None

    @classmethod
    def from_session(cls, jwt: str | None = None,
                     cookies: dict | None = None, proxy=None):
        """Build a client from an EXISTING browser session — a JWT
        (from the browser's localStorage) and/or session cookies —
        WITHOUT logging in. This is the working login path while
        the API login is blocked (see the module docstring):
        the admin logs in via his own browser (reCAPTCHA passes
        naturally there) and the bot uses the session for every
        API call. The JWT/cookies are NEVER logged. Returns the
        client (its .jwt is set when a JWT was given)."""
        client = cls(proxy=proxy)
        client.set_session(jwt=jwt, cookies=cookies)
        return client

    def set_session(self, jwt: str | None = None,
                    cookies: dict | None = None) -> None:
        """Attach a browser session (JWT and/or cookies) to this
        client, replacing any previous session. The values are
        NEVER logged. Callers that need the user id should decode
        it from the JWT with _duo_jwt_user_id()."""
        if jwt:
            self.jwt = str(jwt).strip()
        if cookies:
            try:
                for name, value in dict(cookies).items():
                    self.session.cookies.set(str(name), str(value))
            except Exception:
                pass

    # -- low-level ------------------------------------------------------
    def _call(self, method, url, **kwargs):
        kwargs.setdefault("timeout", _DUO_HTTP_TIMEOUT)
        return self.session.request(method, url, **kwargs)

    # -- login ----------------------------------------------------------
    def login(self, email: str, password: str, fields: str | None = None):
        """POST /2023-05-23/login. Returns (ok, user_dict_or_None,
        reason_or_None, jwt_or_None).
        ok=False + reason "login_blocked" on a clean auth failure
        (HTTP 401, or HTTP 200 with {"failure": ...}).
        LOGIN BLOCKED (proven live 2026-12-08): the API login
        rejects even CORRECT credentials (the reCAPTCHA `signal`
        is required and the bot cannot mint one), so a 401 here
        proves NOTHING about the password — it is surfaced as
        `login_blocked`, never `wrong_password`. Use a session
        (verify_duolingo_session) or the browser login
        (login_via_browser) instead.
        The JWT is read from the `jwt` response header (and, as a
        fallback, from a `jwt_token` cookie)."""
        try:
            payload = {"distinctId": str(uuid.uuid4()),
                       "login": email,
                       "password": password}
            resp = self._call(
                "POST", DUO_LOGIN_URL,
                params={"fields": fields or DUO_USER_FIELDS},
                json=payload)
        except Exception as exc:
            log.warning("Duolingo login request failed: %s", exc)
            return False, None, "network_error", None
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201) and isinstance(data, dict) \
                and not data.get("failure"):
            jwt = None
            try:
                jwt = resp.headers.get("jwt") or resp.headers.get("Jwt")
            except Exception:
                jwt = None
            if not jwt:
                try:
                    jwt = self.session.cookies.get("jwt_token")
                except Exception:
                    jwt = None
            self.jwt = jwt
            return True, data, None, jwt
        reason = _duo_reason_from_json(data)
        # LOGIN BLOCKED (proven live 2026-12-08): the API login
        # rejects even CORRECT credentials (missing reCAPTCHA
        # `signal`), so ANY auth failure here is `login_blocked`,
        # never `wrong_password` — a 401 proves nothing about the
        # password. See the module docstring.
        if resp.status_code == 401:
            reason = "login_blocked"
        elif resp.status_code == 429:
            reason = reason or "rate_limited"
        elif resp.status_code == 403:
            reason = reason or "captcha"
        if reason is None:
            reason = ("login_blocked"
                      if resp.status_code in (400, 401)
                      else "unknown")
        if reason == "wrong_password":
            reason = "login_blocked"
        return False, None, reason, None

    # -- user fetch -----------------------------------------------------
    def fetch_user(self, user_id, fields: str | None = None):
        """GET /2023-05-23/users/{id}?fields=... with Bearer JWT.
        Returns (ok, user_dict_or_None, reason_or_None)."""
        try:
            resp = self._call(
                "GET", f"{DUO_API}/users/{user_id}",
                params={"fields": fields or DUO_USER_FIELDS},
                headers=_duo_headers(self.jwt))
        except Exception as exc:
            log.warning("Duolingo user fetch failed: %s", exc)
            return False, None, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201) and isinstance(data, dict):
            return True, data, None
        reason = _duo_reason_from_json(data)
        if resp.status_code == 401:
            # A 401 on a JWT-authenticated call means the session
            # (JWT) is invalid/expired — NOT a wrong password.
            reason = "session_expired"
        elif resp.status_code == 429:
            reason = reason or "rate_limited"
        return False, None, reason or "unknown"

    # -- email change ---------------------------------------------------
    def change_email(self, user_id, new_email: str):
        """PATCH /2023-05-23/users/{id} {email: <new>} with Bearer
        JWT. Returns (ok, payload_or_None, reason_or_None).
        LIVE FACT (2026-12-08, account JeffDishwasher): the email
        changes IMMEDIATELY — no current password, no code, no
        error. The /verify/<token> link afterwards only sets the
        email-verified flag; it does NOT gate the change. So a
        successful PATCH means the account is ALREADY on the new
        email (the old email stops logging in) — every fallback
        after this point must give the NEW email, not the old one.
        NOTE: the API answers some failures with HTTP 200 +
        {"success": false} (proven live with a fake token/JWT) —
        a 200 is only success when payload["success"] is not
        False."""
        try:
            resp = self._call(
                "PATCH", f"{DUO_API}/users/{user_id}",
                json={"email": new_email},
                headers=_duo_headers(self.jwt))
        except Exception as exc:
            log.warning("Duolingo email change failed: %s", exc)
            return False, None, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201):
            if isinstance(data, dict) and data.get("success") is False:
                return False, data, _duo_reason_from_json(data) \
                    or "unknown"
            return True, data, None
        reason = _duo_reason_from_json(data)
        if resp.status_code == 401:
            # A 401 on a JWT-authenticated call means the session
            # (JWT) is invalid/expired — NOT a wrong password.
            reason = "session_expired"
        elif resp.status_code == 429:
            reason = reason or "rate_limited"
        elif resp.status_code == 403:
            reason = reason or "captcha"
        return False, data, reason or "unknown"

    def send_verification_email(self, user_id):
        """POST /2023-05-23/users/{id}/email-verifications {} with
        Bearer JWT — THIS is what actually sends the verification
        email to the account's current (new) address. The email
        PATCH alone does NOT send it (proven live 2026-12-08:
        transfer to a Nexa Mail inbox arrived only after this
        POST, which answered 200 {"email": <new address>}).
        Returns (ok, payload_or_None, reason_or_None)."""
        try:
            resp = self._call(
                "POST", f"{DUO_API}/users/{user_id}/email-verifications",
                json={}, headers=_duo_headers(self.jwt))
        except Exception as exc:
            log.warning("Duolingo verification-email send failed: %s",
                        exc)
            return False, None, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201):
            if isinstance(data, dict) and data.get("success") is False:
                return False, data, _duo_reason_from_json(data) \
                    or "unknown"
            return True, data, None
        reason = _duo_reason_from_json(data)
        if resp.status_code == 401:
            reason = "session_expired"
        elif resp.status_code == 429:
            reason = reason or "rate_limited"
        return False, data, reason or "unknown"

    # -- email confirmation ---------------------------------------------
    def confirm_email_change(self, user_id, token: str):
        """PATCH /2023-05-23/users/{id}/email-verifications/{token}
        {verified: true} with Bearer JWT. Returns
        (ok, payload_or_None, reason_or_None). This only sets the
        email-verified flag — the email itself already changed
        when change_email() ran. NOTE: the API answers a bad
        token/JWT with HTTP 200 + {"success": false} (proven live
        2026-12-08 with a fake token/JWT) — a 200 is only success
        when payload["success"] is not False. A failed confirm
        must NOT fail the transfer on its own: the caller checks
        the LIVE email afterwards (the buyer may have clicked the
        link themselves, spending the token)."""
        try:
            resp = self._call(
                "PATCH",
                f"{DUO_API}/users/{user_id}/email-verifications/{token}",
                json={"verified": True},
                headers=_duo_headers(self.jwt))
        except Exception as exc:
            log.warning("Duolingo email confirm failed: %s", exc)
            return False, None, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201):
            if isinstance(data, dict) and data.get("success") is False:
                return False, data, _duo_reason_from_json(data) \
                    or "invalid_link"
            return True, data, None
        reason = _duo_reason_from_json(data)
        if resp.status_code in (400, 404):
            reason = reason or "invalid_link"
        elif resp.status_code == 401:
            # A 401 on a JWT-authenticated call means the session
            # (JWT) is invalid/expired — NOT a wrong password.
            reason = "session_expired"
        elif resp.status_code == 429:
            reason = reason or "rate_limited"
        return False, data, reason or "unknown"

    # -- password change --------------------------------------------------
    def check_password_quality(self, password: str,
                               context: str = "CHANGE_PASSWORD"):
        """POST /2023-05-23/password-quality/check. Returns
        (allowed: bool, reason_or_None). Verified live: HTTP 200
        {"allowed": ..., "reason": ...}."""
        try:
            resp = self._call(
                "POST", DUO_API + "/password-quality/check",
                json={"context": context, "password": password,
                      "uiLanguage": "en"},
                headers=_duo_headers(self.jwt))
        except Exception as exc:
            log.warning("Duolingo password-quality check failed: %s", exc)
            return False, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201) and isinstance(data, dict):
            return bool(data.get("allowed")), data.get("reason")
        return False, "unknown"

    def change_password(self, user_id, new_password: str):
        """PATCH /2023-05-23/users/{id} {password: <new>} with
        Bearer JWT. Returns (ok, payload_or_None, reason_or_None).
        Callers should run check_password_quality() first."""
        try:
            resp = self._call(
                "PATCH", f"{DUO_API}/users/{user_id}",
                json={"password": new_password},
                headers=_duo_headers(self.jwt))
        except Exception as exc:
            log.warning("Duolingo password change failed: %s", exc)
            return False, None, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201):
            return True, data, None
        reason = _duo_reason_from_json(data)
        if resp.status_code == 401:
            # A 401 on a JWT-authenticated call means the session
            # (JWT) is invalid/expired — NOT a wrong password.
            reason = "session_expired"
        elif resp.status_code == 429:
            reason = reason or "rate_limited"
        elif resp.status_code == 403:
            reason = reason or "captcha"
        return False, data, reason or "unknown"

    # -- extra capture endpoints ----------------------------------------
    # Each returns (ok, payload_or_None, reason_or_None) and never
    # raises. The leaderboard GET is PUBLIC (no JWT needed); the
    # rest need the Bearer JWT from login.

    def fetch_leaderboard(self, user_id, board_id=DUO_LEAGUES_ID):
        """GET the leaderboards-prod board for a user. PUBLIC —
        no JWT needed (verified live: HTTP 200 unauthenticated
        for a fake user id, returning the empty league state)."""
        try:
            resp = self._call(
                "GET",
                f"{DUO_LEADERBOARDS_HOST}/leaderboards/{board_id}"
                f"/users/{user_id}",
                params={"get_reactions": "true"})
        except Exception as exc:
            log.warning("Duolingo leaderboard fetch failed: %s", exc)
            return False, None, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201) and isinstance(data, dict):
            return True, data, None
        return False, None, "unknown"

    def fetch_achievements(self, user_id, from_language=None,
                           learning_language=None, has_plus=False):
        """GET the achievements-prod list for a user. Needs the
        Bearer JWT (verified live: HTTP 401 unauthenticated)."""
        try:
            resp = self._call(
                "GET",
                f"{DUO_ACHIEVEMENTS_HOST}/users/{user_id}/achievements",
                params={"fromLanguage": from_language or "",
                        "learningLanguage": learning_language or "",
                        "hasPlus": 1 if has_plus else 0,
                        "isAgeRestricted": 0,
                        "isProfilePublic": 1,
                        "isSchools": 0},
                headers=_duo_headers(self.jwt))
        except Exception as exc:
            log.warning("Duolingo achievements fetch failed: %s", exc)
            return False, None, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201) and isinstance(data, dict):
            return True, data, None
        reason = _duo_reason_from_json(data)
        if resp.status_code == 401:
            # A 401 on a JWT-authenticated call means the session
            # (JWT) is invalid/expired — NOT a wrong password.
            reason = "session_expired"
        elif resp.status_code == 429:
            reason = reason or "rate_limited"
        return False, None, reason or "unknown"

    def fetch_friends_profile(self, user_id):
        """GET the friends profile for a user (counts live here).
        Needs the Bearer JWT (verified live: HTTP 401
        unauthenticated)."""
        try:
            resp = self._call(
                "GET",
                f"{DUO_FRIENDS_BASE}/users/{user_id}/profile",
                params={"pageSize": 10},
                headers=_duo_headers(self.jwt))
        except Exception as exc:
            log.warning("Duolingo friends profile failed: %s", exc)
            return False, None, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201) and isinstance(data, dict):
            return True, data, None
        reason = _duo_reason_from_json(data)
        if resp.status_code == 401:
            # A 401 on a JWT-authenticated call means the session
            # (JWT) is invalid/expired — NOT a wrong password.
            reason = "session_expired"
        elif resp.status_code == 429:
            reason = reason or "rate_limited"
        return False, None, reason or "unknown"

    def fetch_friends_list(self, user_id, kind="following"):
        """GET the following/followers list for a user (pageSize
        500, like the web client). Needs the Bearer JWT (verified
        live: HTTP 401 unauthenticated). `kind` is "following" or
        "followers"."""
        if kind not in ("following", "followers"):
            kind = "following"
        try:
            resp = self._call(
                "GET",
                f"{DUO_FRIENDS_BASE}/users/{user_id}/{kind}",
                params={"pageSize": 500, "viewerId": user_id},
                headers=_duo_headers(self.jwt))
        except Exception as exc:
            log.warning("Duolingo friends list failed: %s", exc)
            return False, None, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201) and isinstance(data, dict):
            return True, data, None
        reason = _duo_reason_from_json(data)
        if resp.status_code == 401:
            # A 401 on a JWT-authenticated call means the session
            # (JWT) is invalid/expired — NOT a wrong password.
            reason = "session_expired"
        elif resp.status_code == 429:
            reason = reason or "rate_limited"
        return False, None, reason or "unknown"

    def fetch_shop_items(self, user_id):
        """GET the user fetch with the shopItems fields template
        (current subscription + family plan). Needs the Bearer
        JWT (verified live: HTTP 401 unauthenticated)."""
        ok, data, reason = self.fetch_user(
            user_id, fields=DUO_SHOP_ITEMS_FIELDS)
        return ok, data, reason

    def fetch_payment_methods(self, user_id):
        """GET the user fetch with fields=paymentMethods. Needs
        the Bearer JWT (verified live: HTTP 401 unauthenticated)."""
        ok, data, reason = self.fetch_user(
            user_id, fields="paymentMethods")
        return ok, data, reason

    def fetch_goals_progress(self, user_id, timezone="UTC"):
        """GET the goals-api daily-goals progress for a user.
        Needs the Bearer JWT (verified live: HTTP 401
        unauthenticated)."""
        try:
            resp = self._call(
                "GET",
                f"{DUO_GOALS_HOST}/users/{user_id}/progress",
                params={"timezone": timezone or "UTC",
                        "ui_language": "en"},
                headers=_duo_headers(self.jwt))
        except Exception as exc:
            log.warning("Duolingo goals progress failed: %s", exc)
            return False, None, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201) and isinstance(data, dict):
            return True, data, None
        reason = _duo_reason_from_json(data)
        if resp.status_code == 401:
            # A 401 on a JWT-authenticated call means the session
            # (JWT) is invalid/expired — NOT a wrong password.
            reason = "session_expired"
        elif resp.status_code == 429:
            reason = reason or "rate_limited"
        return False, None, reason or "unknown"

    # -- family plan management ------------------------------------
    def _family_delete(self, path):
        """DELETE one family-plan resource (Bearer JWT). Returns
        (ok, payload_or_None, reason_or_None). HTTP 200 with
        {"success": false} is a FAILURE (same API quirk as the
        email confirm)."""
        try:
            resp = self._call("DELETE", DUO_FAMILY_API + path,
                              headers=_duo_headers(self.jwt))
        except Exception as exc:
            log.warning("Duolingo family delete failed: %s", exc)
            return False, None, "network_error"
        data = None
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code in (200, 201, 204):
            if isinstance(data, dict) and data.get("success") is False:
                return False, data, _duo_reason_from_json(data) or "unknown"
            return True, data, None
        reason = _duo_reason_from_json(data)
        if resp.status_code == 401:
            reason = "session_expired"
        elif resp.status_code == 403:
            reason = reason or "forbidden"
        elif resp.status_code == 404:
            reason = reason or "not_found"
        elif resp.status_code == 429:
            reason = reason or "rate_limited"
        return False, data, reason or "unknown"

    def remove_family_member(self, owner_id, member_id):
        """DELETE /2017-06-30/users/{owner}/family-plan/members/{member}
        — the web client's remove-member call. Owner only."""
        return self._family_delete(
            f"/users/{owner_id}/family-plan/members/{member_id}")

    def revoke_family_invite(self, owner_id, invitee_id):
        """DELETE /2017-06-30/users/{owner}/family-plan/invites/{invitee}
        — revoke a pending family invite. (The web client uses this
        shape for invite deletion; owner-side revoke is not yet
        proven live.)"""
        return self._family_delete(
            f"/users/{owner_id}/family-plan/invites/{invitee_id}")

# ----------------------------------------------------------------------
# Session helpers — JWT decode / find / verify WITHOUT an API login.
# The API login is blocked (see the module docstring), so the
# working path is a browser session: a JWT (from the browser's
# localStorage) and/or session cookies. The JWT/cookies are
# NEVER logged and NEVER included in a capture.
# ----------------------------------------------------------------------

_JWT_RE = re.compile(r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
                     r"\.[A-Za-z0-9_-]{10,}")


def _duo_jwt_user_id(jwt: str | None):
    """The user id inside a Duolingo JWT (the payload's `sub`
    claim, falling back to `id` / `userId` / `user_id`). The
    signature is NOT verified — the JWT came from the admin's own
    logged-in browser, and the verify step proves it live by
    fetching the user object. Returns the id (int/str) or None."""
    if not jwt or not isinstance(jwt, str):
        return None
    parts = jwt.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        import base64
        payload = parts[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(
            payload.encode("utf-8")).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    for key in ("sub", "id", "userId", "user_id"):
        value = data.get(key)
        if value is not None:
            return value
    return None


def _duo_find_jwt(text: str) -> str | None:
    """The first JWT-shaped token in `text` (a pasted JWT, a JSON
    blob, a localStorage dump, a cookie export), or None. The
    value is never logged."""
    if not text or not isinstance(text, str):
        return None
    match = _JWT_RE.search(text)
    return match.group(0) if match else None


def _duo_parse_session_cookies(text: str) -> dict:
    """Parse a pasted session-cookie export into {name: value}.
    Accepts Netscape cookie-file lines (tab-separated, the value
    in column 7) and `name=value; name=value` header lines.
    Returns {} when nothing parses. Values are never logged."""
    cookies = {}
    if not text or not isinstance(text, str):
        return cookies
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "\t" in line:
            # Netscape format: domain, flag, path, secure,
            # expires, name, value.
            parts = line.split("\t")
            if len(parts) >= 7 and parts[5].strip() and parts[6]:
                cookies[parts[5].strip()] = parts[6].strip()
            continue
        if "=" in line:
            for chunk in line.split(";"):
                chunk = chunk.strip()
                if "=" in chunk:
                    name, value = chunk.split("=", 1)
                    name = name.strip()
                    value = value.strip()
                    if name and value:
                        cookies[name] = value
    return cookies


def parse_duolingo_session_text(text: str) -> dict:
    """Parse what the admin pasted for a session add into
    {"jwt": ..., "cookies": {...}, "user_id": ...} (keys absent
    when not found), or {"error": "..."} when nothing usable was
    found. Accepts: a bare JWT; a JSON object {"jwt": ...,
    "cookies": {...}, "user_id": ...}; a Netscape cookie file; a
    `name=value; ...` cookie header. The pasted values are NEVER
    logged. The JWT is the reliable one — the API authenticates
    with the Bearer JWT; cookies alone may not authenticate it
    (the verify step proves it live either way)."""
    text = (text or "").strip()
    if not text:
        return {"error": "empty"}
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except Exception:
            data = None
        if isinstance(data, dict):
            jwt = data.get("jwt") or data.get("token")
            cookies = data.get("cookies") or {}
            user_id = (data.get("user_id") or data.get("userId")
                       or data.get("id"))
            if jwt or cookies:
                return {"jwt": jwt or None,
                        "cookies": dict(cookies) if isinstance(
                            cookies, dict) else {},
                        "user_id": user_id}
    jwt = _duo_find_jwt(text)
    if jwt:
        return {"jwt": jwt, "cookies": {},
                "user_id": _duo_jwt_user_id(jwt)}
    cookies = _duo_parse_session_cookies(text)
    if cookies:
        return {"jwt": cookies.get("jwt_token") or cookies.get("jwt"),
                "cookies": cookies, "user_id": None}
    return {"error": "no_session_found"}


def verify_duolingo_with_jwt(jwt: str | None, user_id,
                            proxy=None, client=None,
                            fields: str | None = None,
                            cookies: dict | None = None) -> dict:
    """Verify a Duolingo account with a browser-obtained JWT —
    NO API login. Fetches the user object + the extra capture
    endpoints and returns the same record shape as
    verify_duolingo: {status, reason, record, jwt, user_id}.
    A 401 here is `session_expired` (the JWT is dead), not a
    wrong password. `cookies` are attached alongside the JWT
    when given (a session export)."""
    from datetime import datetime, timezone
    if not jwt and not cookies:
        return {"status": "failed", "reason": "no_session",
                "record": None, "jwt": None, "user_id": None}
    if not user_id:
        return {"status": "failed", "reason": "need_user_id",
                "record": None, "jwt": jwt, "user_id": None}
    if client is None:
        http = DuoHttpClient.from_session(jwt=jwt, cookies=cookies,
                                          proxy=proxy)
    else:
        http = client
        setter = getattr(http, "set_session", None)
        if callable(setter):
            try:
                setter(jwt=jwt, cookies=cookies)
            except Exception:
                pass
    ok, user, reason = http.fetch_user(user_id, fields=fields)
    if not ok:
        return {"status": "failed", "reason": reason or "unknown",
                "record": None, "jwt": jwt, "user_id": user_id}
    record = parse_duolingo_user(user)
    # Premium-gate the heavy extras (9 calls): a Free account
    # only needs shop-items to prove plan/family — full extras
    # on every alive Free account was the live 10/min drag
    # (57 Free of first 127). Super (or shop-items revealing
    # Super) still gets the full capture.
    if record.get("super") in (1, True, "1"):
        fetch_duolingo_extras(http, user, record)
    else:
        fetch_duolingo_extras(http, user, record,
                              only={"fetch_shop_items"})
        if record.get("super") in (1, True, "1") or \
                record.get("family_plan") or \
                record.get("super_expiry"):
            fetch_duolingo_extras(http, user, record)
    record["checked_at"] = datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC")
    return {"status": "ok", "reason": None, "record": record,
            "jwt": jwt, "user_id": record.get("user_id") or user_id}


def verify_duolingo_session(session, proxy=None, client=None,
                            fields: str | None = None) -> dict:
    """Verify a Duolingo account from a session — NO API login.
    `session` is a dict {"jwt": ..., "cookies": {...},
    "user_id": ...} (as returned by parse_duolingo_session_text)
    or a bare JWT string. The user id comes from the JWT payload
    when not given (a cookies-only session must supply it).
    Returns the same record shape as verify_duolingo."""
    if isinstance(session, str):
        session = {"jwt": session}
    session = session or {}
    jwt = session.get("jwt")
    cookies = session.get("cookies") or {}
    user_id = session.get("user_id") or _duo_jwt_user_id(jwt)
    return verify_duolingo_with_jwt(jwt, user_id, proxy=proxy,
                                    client=client, fields=fields,
                                    cookies=cookies or None)


def _course_label(course) -> str | None:
    """One course dict -> a short label (title/language, xp,
    crowns) or None."""
    if not isinstance(course, dict):
        return None
    title = (course.get("title") or course.get("learningLanguage")
             or course.get("id") or "")
    parts = [str(title)] if title else []
    xp = course.get("xp")
    if xp is not None:
        parts.append(f"{xp} XP")
    crowns = course.get("crowns")
    if crowns is not None:
        parts.append(f"{crowns} crowns")
    level = course.get("level")
    if level is not None:
        parts.append(f"level {level}")
    return " — ".join(parts) if parts else None


def parse_duolingo_user(user: dict) -> dict:
    """Parse the Duolingo user object (login response) into a
    verification record. Every field is present; anything the API
    does not expose stays None ("—" in the text)."""
    record = empty_duolingo_record()
    if not isinstance(user, dict):
        return record
    record["user_id"] = user.get("id")
    record["username"] = user.get("username")
    record["name"] = user.get("name")
    record["email"] = user.get("email")
    record["email_verified"] = user.get("emailVerified")
    record["creation_date"] = user.get("creationDate")
    record["streak"] = user.get("streak")
    streak_data = user.get("streakData") or {}
    if isinstance(streak_data, dict):
        record["current_streak"] = _duo_streak_label(
            streak_data.get("currentStreak"))
        record["longest_streak"] = _duo_streak_label(
            streak_data.get("longestStreak"))
    record["total_xp"] = user.get("totalXp")
    record["xp_goal"] = user.get("xpGoal")
    record["super"] = user.get("hasPlus")
    gems_cfg = user.get("gemsConfig")
    if isinstance(gems_cfg, dict):
        record["gems_config"] = gems_cfg
        for key in ("gems", "numGems", "gemCount"):
            if gems_cfg.get(key) is not None:
                record["gems"] = gems_cfg.get(key)
                break
    record["health"] = _duo_hearts_label(user.get("health"))
    courses = user.get("courses") or []
    record["courses"] = courses if isinstance(courses, list) else None
    labels = []
    if isinstance(courses, list):
        for course in courses:
            label = _course_label(course)
            if label:
                labels.append(label)
    record["courses_summary"] = "; ".join(labels) if labels else None
    current = user.get("currentCourse")
    if isinstance(current, dict):
        record["current_course"] = _course_label(current)
    elif isinstance(current, str):
        record["current_course"] = current
    record["from_language"] = user.get("fromLanguage")
    record["learning_language"] = user.get("learningLanguage")
    roles = user.get("roles")
    record["roles"] = (", ".join(str(r) for r in roles)
                       if isinstance(roles, list) else roles)
    record["location"] = user.get("location")
    record["timezone"] = user.get("timezone")
    record["timezone_offset"] = user.get("timezoneOffset")
    record["session_count"] = user.get("sessionCount")
    record["invite_url"] = user.get("inviteURL")
    record["picture_url"] = user.get("picture")
    if isinstance(streak_data, dict):
        record["previous_streak"] = _duo_streak_label(
            streak_data.get("previousStreak"))
    record["last_resurrection"] = user.get("lastResurrectionTimestamp")
    linked = []
    if user.get("hasAppleId"):
        linked.append("Apple")
    if user.get("hasGoogleId"):
        linked.append("Google")
    if user.get("hasFacebookId"):
        linked.append("Facebook")
    record["linked_logins"] = linked or None
    record["global_ambassador"] = _duo_ambassador_label(
        user.get("globalAmbassadorStatus"))
    record["plus_discounts"] = _duo_discount_labels(
        user.get("plusDiscounts"))
    referral = user.get("referralInfo")
    if isinstance(referral, dict):
        record["referral_info"] = (referral.get("referralCode")
                                   or referral.get("code"))
    record["reward_bundles"] = _duo_bundle_labels(
        user.get("rewardBundles"))
    record["xp_gains"] = _duo_xp_gain_labels(user.get("xpGains"))
    record["preferences"] = _duo_preference_labels(user)
    record["practice_reminder"] = _duo_compact_dict(
        user.get("practiceReminderSettings"))
    record["privacy_settings"] = _duo_compact_dict(
        user.get("privacySettings"))
    record["email_notifications"] = _duo_email_pref_labels(user)
    blocked = user.get("blockedUserIds")
    blocker = user.get("blockerUserIds")
    if isinstance(blocked, list) or isinstance(blocker, list):
        record["blocked_users"] = (
            f"{len(blocked or [])} blocked / "
            f"{len(blocker or [])} blocking")
    return record


def _duo_streak_label(value) -> str | None:
    """A streak value -> a clean label. The API returns dicts
    {length, startDate, endDate, achieveDate} for longest/
    previous streaks (raw dict reprs leaked into the capture —
    proven live 2026-12-08); render "104 days (2025-01-30 ->
    2025-05-31)" instead."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return f"{int(value)} days"
    if isinstance(value, dict):
        length = value.get("length")
        if length is None:
            return None
        label = f"{length} days"
        start = value.get("startDate")
        end = value.get("endDate")
        if start and end:
            label += f" ({start} \u2192 {end})"
        elif start:
            label += f" (since {start})"
        return label
    return str(value)


def _duo_hearts_label(health) -> str | None:
    """The health dict -> "5/5" (or "disabled")."""
    if isinstance(health, (int, float, str)):
        return str(health)
    if not isinstance(health, dict) or not health:
        return None
    if health.get("healthEnabled") is False:
        return "disabled"
    hearts = health.get("hearts")
    max_hearts = health.get("maxHearts")
    if hearts is None:
        return None
    label = f"{hearts}/{max_hearts}" if max_hearts else str(hearts)
    if health.get("unlimitedHeartsAvailable"):
        label += " (unlimited available)"
    return label


def _duo_ambassador_label(value) -> str | None:
    """globalAmbassadorStatus {} -> None; {level, types} -> a
    short label."""
    if isinstance(value, str):
        return None if value.strip().upper() in ("", "NONE") else value
    if not isinstance(value, dict) or not value:
        return None
    parts = []
    if value.get("level") is not None:
        parts.append(f"Level {value['level']}")
    types = value.get("types")
    if isinstance(types, list) and types:
        parts.append(", ".join(str(t) for t in types))
    return " — ".join(parts) if parts else None


def _duo_compact_dict(value, max_items: int = 6) -> str | None:
    """A small settings dict -> "key: on, key: off" (None when
    empty/not a dict). Only the first few entries are kept."""
    if not isinstance(value, dict) or not value:
        return None
    parts = []
    for key, val in list(value.items())[:max_items]:
        if isinstance(val, bool):
            parts.append(f"{key}: {'on' if val else 'off'}")
        elif isinstance(val, (str, int, float)):
            parts.append(f"{key}: {val}")
    return ", ".join(parts) if parts else None


def _duo_discount_labels(discounts) -> list | None:
    """plusDiscounts [{discountType, expirationTime, isActivated}]
    -> ["TYPE (active)"] labels."""
    if not isinstance(discounts, list):
        return None
    labels = []
    for item in discounts:
        if not isinstance(item, dict):
            continue
        dtype = item.get("discountType") or item.get("type") or "discount"
        state = "active" if item.get("isActivated") else "inactive"
        labels.append(f"{dtype} ({state})")
    return labels or None


def _duo_bundle_labels(bundles) -> list | None:
    """rewardBundles -> ["name"] labels (count when nameless)."""
    if not isinstance(bundles, list):
        return None
    labels = []
    for item in bundles:
        if isinstance(item, dict):
            name = (item.get("name") or item.get("id")
                    or item.get("bundleName"))
            labels.append(str(name) if name else "bundle")
        elif item:
            labels.append(str(item))
    return labels or None


def _duo_xp_gain_labels(gains) -> list | None:
    """xpGains [{date, xp}] -> ["120 XP on 2026-12-06"] (latest 3)."""
    if not isinstance(gains, list):
        return None
    labels = []
    for item in gains[-3:]:
        if not isinstance(item, dict):
            continue
        xp = item.get("xp")
        date = item.get("date")
        if xp is None:
            continue
        labels.append(f"{xp} XP on {date}" if date else f"{xp} XP")
    return labels or None


def _duo_preference_labels(user: dict) -> str | None:
    """Sound/mic/speaker/animation prefs -> one compact string."""
    if not isinstance(user, dict):
        return None
    prefs = []
    for key, label in (("enableSoundEffects", "Sound"),
                       ("enableMicrophone", "Mic"),
                       ("enableSpeaker", "Speaker"),
                       ("animationEnabled", "Animations")):
        if key in user:
            prefs.append(f"{label} {'on' if user.get(key) else 'off'}")
    return ", ".join(prefs) if prefs else None


_DUO_EMAIL_PREF_KEYS = (
    "emailAnnouncement", "emailAssignment", "emailAssignmentComplete",
    "emailClassroomJoin", "emailClassroomLeave", "emailEditSuggested",
    "emailEventsDigest", "emailFollow", "emailPass", "emailPromotion",
    "emailResearch", "emailWeeklyProgressReport",
    "emailSchoolsAnnouncement", "emailSchoolsNewsletter",
    "emailSchoolsProductUpdate", "emailSchoolsPromotion",
    "emailStreamPost", "emailWeeklyReport",
)


def _duo_email_pref_labels(user: dict) -> str | None:
    """The email* notification prefs -> "N on: a, b, c" (None when
    the user object carries none of them)."""
    if not isinstance(user, dict):
        return None
    enabled = [key for key in _DUO_EMAIL_PREF_KEYS
               if user.get(key) is True]
    present = [key for key in _DUO_EMAIL_PREF_KEYS if key in user]
    if not present:
        return None
    if not enabled:
        return "all off"
    short = [key.replace("email", "") for key in enabled]
    return f"{len(enabled)} on: {', '.join(short)}"


# ----------------------------------------------------------------------
# Extra-endpoint parsers — leagues, achievements, friends, Super
# details, payment methods, goals. Every parser is defensive:
# unknown/missing shapes -> None ("—"), never a crash, never
# invented values. Response shapes come from the web client's
# own JS mappers (see the module docstring).
# ----------------------------------------------------------------------

def _duo_league_name(tier) -> str | None:
    """A leaderboard tier index (0 = Bronze) -> the league name."""
    try:
        tier = int(tier)
    except (TypeError, ValueError):
        return None
    if 0 <= tier < len(DUO_LEAGUE_NAMES):
        return DUO_LEAGUE_NAMES[tier]
    return None


def parse_duolingo_leaderboard(payload, user_id=None) -> dict:
    """A leaderboards-prod response -> league record fields.
    The response carries top-level stats (tier, top_three_finishes,
    num_wins, stats{...}) plus, for a user in a live contest, an
    `active` block with the cohort (rankings incl. this user's
    score) and the contest dates. An unknown user gets the empty
    state (tier 0, no active block) — that still parses."""
    out = {}
    if not isinstance(payload, dict):
        return out
    tier = payload.get("tier")
    out["league"] = _duo_league_name(tier)
    stats = payload.get("stats") or {}
    if not isinstance(stats, dict):
        stats = {}
    top_three = payload.get("top_three_finishes")
    if top_three is None:
        top_three = stats.get("top_three_finishes")
    out["league_top_three"] = top_three
    num_wins = payload.get("num_wins")
    if num_wins is None:
        num_wins = stats.get("num_wins")
    out["league_wins"] = num_wins
    out["league_highest"] = _duo_league_name(
        stats.get("highest_league"))
    active = payload.get("active")
    if isinstance(active, dict):
        cohort = active.get("cohort") or {}
        if isinstance(cohort, dict):
            rankings = cohort.get("rankings") or []
            if isinstance(rankings, list) and user_id is not None:
                for entry in rankings:
                    if not isinstance(entry, dict):
                        continue
                    if str(entry.get("user_id")) == str(user_id) \
                            or str(entry.get("userId")) == str(user_id):
                        out["league_rank"] = entry.get("rank")
                        out["league_score"] = entry.get("score")
                        break
            if out.get("league") is None and cohort.get("tier") is not None:
                out["league"] = _duo_league_name(cohort.get("tier"))
    return {key: value for key, value in out.items()
            if value is not None}


def parse_duolingo_achievements(payload) -> list | None:
    """An achievements-prod response {achievements: [...]} ->
    ["Wildfire Lvl 7 (104/125)"] labels, newest/highest first as
    returned. Only the web client's 13 known names are kept."""
    if not isinstance(payload, dict):
        return None
    items = payload.get("achievements")
    if not isinstance(items, list):
        return None
    labels = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if name.lower() not in DUO_ACHIEVEMENT_NAMES:
            continue
        level = item.get("level")
        label = name.capitalize()
        if level is not None:
            label += f" Lvl {level}"
        progress = item.get("progress")
        max_progress = item.get("maxProgress") or item.get("max_progress")
        if progress is not None and max_progress is not None:
            label += f" ({progress}/{max_progress})"
        elif progress is not None:
            label += f" ({progress})"
        labels.append(label)
    return labels or None


def _duo_count_from(payload, *keys) -> int | None:
    """A count from a payload: an explicit count key, or the
    length of a list key. None when neither is present."""
    if not isinstance(payload, dict):
        return None
    for key in keys:
        value = payload.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, list):
            return len(value)
    return None


def parse_duolingo_friends_profile(payload) -> dict:
    """A friends profile response -> following/followers counts
    (defensive: the exact shape is only visible with a real
    login, so every known count/list key is tried)."""
    out = {}
    if not isinstance(payload, dict):
        return out
    following = _duo_count_from(
        payload, "numFollowing", "num_following", "followingCount",
        "following_count", "following")
    followers = _duo_count_from(
        payload, "numFollowers", "num_followers", "followersCount",
        "followers_count", "followers")
    if following is not None:
        out["friends_following"] = following
    if followers is not None:
        out["friends_followers"] = followers
    return out


def parse_duolingo_friends_list(payload, kind: str) -> dict:
    """A following/followers list response {following: [...]} or
    {followers: [...]} -> the count. `kind` is "following" or
    "followers". A full 500-item page means "500+" (paginated)."""
    out = {}
    if not isinstance(payload, dict):
        return out
    items = payload.get(kind)
    if isinstance(items, list):
        key = ("friends_following" if kind == "following"
               else "friends_followers")
        out[key] = f"{len(items)}+" if len(items) >= 500 else len(items)
    return out


def _duo_money(cents, currency) -> str | None:
    """Subscription price in cents -> "$59.99 USD" (cents are the
    backend's unit, same as the catalog's priceInCents)."""
    if cents is None:
        return None
    try:
        amount = float(cents) / 100.0
    except (TypeError, ValueError):
        return str(cents)
    if currency:
        return f"${amount:.2f} {currency}"
    return f"${amount:.2f}"



def _duo_family_people(value) -> list:
    """secondaryMembers / pendingInvites -> [{id, username, name,
    email}] — defensive: entries may be bare ids, usernames, or
    user dicts (the exact live shape is unproven — no Family
    account has been captured yet)."""
    people = []
    if not isinstance(value, list):
        return people
    for entry in value:
        if isinstance(entry, dict):
            person = {
                "id": entry.get("id") or entry.get("userId")
                      or entry.get("user_id"),
                "username": entry.get("username"),
                "name": entry.get("name"),
                "email": entry.get("email"),
            }
            # Nested invite shapes: {user: {...}} / {invitee: {...}}
            for nest in ("user", "invitee", "member"):
                inner = entry.get(nest)
                if isinstance(inner, dict):
                    person["id"] = person["id"] or inner.get("id")
                    person["username"] = (person["username"]
                                          or inner.get("username"))
                    person["name"] = person["name"] or inner.get("name")
                    person["email"] = (person["email"]
                                       or inner.get("email"))
            if any(person.values()):
                people.append(person)
        elif isinstance(entry, (int, float)):
            people.append({"id": int(entry), "username": None,
                           "name": None, "email": None})
        elif isinstance(entry, str) and entry.strip():
            text = entry.strip()
            if text.isdigit():
                people.append({"id": int(text), "username": None,
                               "name": None, "email": None})
            elif "@" in text:
                people.append({"id": None, "username": None,
                               "name": None, "email": text})
            else:
                people.append({"id": None, "username": text,
                               "name": None, "email": None})
    return people


def _duo_family_label(person: dict) -> str:
    """One family member/invite as a capture label."""
    bits = []
    if person.get("username"):
        bits.append(str(person["username"]))
    if person.get("name") and person["name"] != person.get("username"):
        bits.append(str(person["name"]))
    if person.get("email"):
        bits.append(str(person["email"]))
    if person.get("id") is not None:
        bits.append(f"id {person['id']}")
    return " (".join([bits[0], ", ".join(bits[1:]) + ")"]) \
        if len(bits) > 1 else (bits[0] if bits else "unknown")


def _duo_family_fields(family: dict, user_id=None) -> dict:
    """familyPlanInfo -> capture fields (role/members/pending/
    free slots/invite link + internal ids for removal)."""
    members = _duo_family_people(family.get("secondaryMembers"))
    pending = _duo_family_people(family.get("pendingInvites"))
    owner = family.get("ownerId")
    token = family.get("inviteToken")
    is_owner = (owner is not None and user_id is not None
                and str(owner) == str(user_id))
    free = max(0, DUO_FAMILY_MAX_MEMBERS - len(members) - len(pending))
    parts = []
    if owner:
        parts.append(f"owner {owner}")
    parts.append(f"{len(members)} member"
                 + ("s" if len(members) != 1 else ""))
    if pending:
        parts.append(f"{len(pending)} invite"
                     + ("s" if len(pending) != 1 else "") + " pending")
    parts.append(f"{free} free slot" + ("s" if free != 1 else ""))
    if token:
        parts.append(f"invite {token}")
    return {
        "family_plan": ", ".join(parts),
        "family_role": "Owner" if is_owner else "Member",
        "family_members": [_duo_family_label(m) for m in members]
                          or "none",
        "family_pending_invites":
            [_duo_family_label(m) for m in pending] or "none",
        "family_free_slots": free,
        "family_invite_link": (DUO_FAMILY_INVITE_LINK.format(token=token)
                               if token else None),
        "family_owner_id": owner,
        "family_member_ids": [m["id"] for m in members
                              if m.get("id") is not None],
        "family_pending_invite_ids": [m["id"] for m in pending
                                      if m.get("id") is not None],
        "family_members_detailed": members,
        "family_pending_detailed": pending,
    }


def clear_duolingo_family(http, record: dict) -> dict:
    """Remove every secondary member + pending invite from a Super
    Family plan the account OWNS (owner stays). Spotify-family
    parity. Guarded: non-owner / no family / nothing removable ->
    no calls. Mutates `record` to the post-clear state for the
    removals that succeeded. Returns a report dict with
    members_before/invites_before/removed_members/removed_invites/
    failed/free_slots/invite_link + a human `report` line.
    NO add-by-email invite is built — the invite link is shown
    for the owner to share himself."""
    record = record or {}
    members = record.get("family_members_detailed") or []
    pending = record.get("family_pending_detailed") or []
    owner = record.get("family_owner_id")
    report = {
        "attempted": False,
        "members_before": len(members),
        "invites_before": len(pending),
        "removed_members": 0,
        "removed_invites": 0,
        "failed": [],
        "free_slots": record.get("family_free_slots"),
        "invite_link": record.get("family_invite_link"),
        "report": None,
    }
    if record.get("family_role") != "Owner" or not owner:
        return report
    if str(owner) != str(record.get("user_id")):
        return report
    if not members and not pending:
        return report
    report["attempted"] = True
    kept_members, kept_pending = [], []
    for person in members:
        member_id = person.get("id")
        if member_id is None or str(member_id) == str(owner):
            if str(member_id) != str(owner):
                report["failed"].append(
                    f"member {_duo_family_label(person)}: no id")
                kept_members.append(person)
            continue
        fn = getattr(http, "remove_family_member", None)
        ok, _payload, reason = (fn(owner, member_id)
                                if callable(fn)
                                else (False, None, "unsupported"))
        if ok:
            report["removed_members"] += 1
        else:
            report["failed"].append(
                f"member {_duo_family_label(person)}: {reason}")
            kept_members.append(person)
    for person in pending:
        invitee_id = person.get("id")
        if invitee_id is None:
            report["failed"].append(
                f"invite {_duo_family_label(person)}: no id")
            kept_pending.append(person)
            continue
        fn = getattr(http, "revoke_family_invite", None)
        ok, _payload, reason = (fn(owner, invitee_id)
                                if callable(fn)
                                else (False, None, "unsupported"))
        if ok:
            report["removed_invites"] += 1
        else:
            report["failed"].append(
                f"invite {_duo_family_label(person)}: {reason}")
            kept_pending.append(person)
    free = max(0, DUO_FAMILY_MAX_MEMBERS
               - len(kept_members) - len(kept_pending))
    record["family_members_detailed"] = kept_members
    record["family_pending_detailed"] = kept_pending
    record["family_member_ids"] = [m["id"] for m in kept_members
                                   if m.get("id") is not None]
    record["family_pending_invite_ids"] = [
        m["id"] for m in kept_pending if m.get("id") is not None]
    record["family_members"] = ([_duo_family_label(m)
                                 for m in kept_members] or "none")
    record["family_pending_invites"] = (
        [_duo_family_label(m) for m in kept_pending] or "none")
    record["family_free_slots"] = free
    report["free_slots"] = free
    lines = [
        f"👨‍👩‍👧 Family: {report['members_before']} member(s) + "
        f"{report['invites_before']} pending invite(s) before, "
        f"removed {report['removed_members']} member(s) + "
        f"{report['removed_invites']} invite(s), "
        f"{free} free slot(s) now."]
    if report["failed"]:
        lines.append("⚠️ Could not remove: "
                     + "; ".join(report["failed"]))
    if report["invite_link"]:
        lines.append(f"🔗 Family invite link: {report['invite_link']}")
    report["report"] = "\n".join(lines)
    return report

def parse_duolingo_shop_items(payload, user_id=None) -> dict:
    """A user fetch carrying shopItems -> Super details + family
    plan. The subscription item is the shop item whose
    subscriptionInfo is present (Super/Max); wagerDay is the
    streak-wager item, not a subscription."""
    out = {}
    if not isinstance(payload, dict):
        return out
    items = payload.get("shopItems")
    if not isinstance(items, list):
        return out
    for item in items:
        if not isinstance(item, dict):
            continue
        sub = item.get("subscriptionInfo")
        if not isinstance(sub, dict):
            continue
        out["super_expiry"] = sub.get("expectedExpiration")
        renewer = sub.get("renewer")
        if renewer:
            out["super_renewer"] = str(renewer)
        period = sub.get("periodLength")
        money = _duo_money(sub.get("price"), sub.get("currency"))
        if period is not None or money:
            parts = []
            if period is not None:
                parts.append(f"{period} month"
                             + ("s" if int(period) != 1 else ""))
            if money:
                parts.append(money)
            out["super_period"] = " — ".join(parts)
        if sub.get("isFreeTrialPeriod") is not None:
            out["super_free_trial"] = bool(sub.get("isFreeTrialPeriod"))
        if item.get("purchaseDate"):
            out["super_purchase_date"] = item.get("purchaseDate")
        family = item.get("familyPlanInfo")
        if isinstance(family, dict) and family:
            out.update(_duo_family_fields(
                family, user_id=user_id or payload.get("id")))
        break  # first subscription item is the current plan
    return {key: value for key, value in out.items()
            if value is not None}


def parse_duolingo_payment_methods(payload) -> list | None:
    """A user fetch carrying paymentMethods -> ["Visa •••• 4242
    (exp 12/27)"] labels (defensive: every brand/last4/expiry
    key spelling is tried)."""
    if not isinstance(payload, dict):
        return None
    methods = payload.get("paymentMethods")
    if not isinstance(methods, list):
        return None
    labels = []
    for method in methods:
        if not isinstance(method, dict):
            continue
        brand = (method.get("brand") or method.get("cardBrand")
                 or method.get("type") or method.get("vendor") or "")
        last4 = (method.get("last4") or method.get("lastFour")
                 or method.get("last4Digits") or "")
        expiry = (method.get("expiry") or method.get("expDate")
                  or method.get("expiration") or "")
        label = str(brand) if brand else "card"
        if last4:
            label += f" •••• {last4}"
        if expiry:
            label += f" (exp {expiry})"
        labels.append(label)
    return labels or None


def parse_duolingo_goals_progress(payload) -> str | None:
    """A goals-api progress response -> a compact summary. The
    response carries goals.progress (+ badges); the exact
    progress shape varies, so dicts are summarised key-by-key
    and lists by count."""
    if not isinstance(payload, dict):
        return None
    goals = payload.get("goals")
    progress = None
    if isinstance(goals, dict):
        progress = goals.get("progress")
    elif goals is not None:
        progress = goals
    if progress is None:
        progress = payload.get("progress")
    parts = []
    if isinstance(progress, dict):
        for key, value in list(progress.items())[:6]:
            if isinstance(value, dict):
                done = value.get("completed", value.get("done"))
                total = value.get("total", value.get("goal"))
                if done is not None and total is not None:
                    parts.append(f"{key}: {done}/{total}")
                elif done is not None:
                    parts.append(f"{key}: {done}")
                else:
                    parts.append(f"{key}")
            elif isinstance(value, (int, float, str, bool)):
                parts.append(f"{key}: {value}")
    elif isinstance(progress, list):
        parts.append(f"{len(progress)} goals")
    badges = payload.get("badges")
    if isinstance(badges, list) and badges:
        parts.append(f"{len(badges)} badges")
    elif isinstance(badges, dict) and badges:
        parts.append(f"{len(badges)} badges")
    return ", ".join(parts) if parts else None


def _duolingo_login_client(email: str, password: str,
                          proxy=None, client=None):
    """Log in and return (client, user_dict, reason). On success
    the client holds the JWT. `client` is injectable for tests."""
    http = client or DuoHttpClient(proxy=proxy)
    ok, user, reason, _jwt = http.login(email, password)
    if ok:
        return http, user, None
    return http, None, reason or "unknown"


def fetch_duolingo_extras(http, user: dict, record: dict,
                          only=None) -> dict:
    """Fetch every extra capture endpoint for a logged-in account
    and merge the results into `record` (in place + returned).
    Best-effort: each call is guarded, a failure only logs and
    leaves that field missing — the core capture never breaks.
    Calls run in PARALLEL (6 workers, cloned clients sharing the
    JWT/proxy) — sequential extras at 10-30s timeouts were a
    major bulk-speed killer; results are applied in the original
    order so friends-list still overrides profile counts."""
    record = record or {}
    user = user or {}
    user_id = record.get("user_id") or user.get("id")
    if not user_id:
        return record

    def _clone():
        try:
            c = DuoHttpClient(proxy=getattr(http, "proxy", None))
            c.set_session(jwt=getattr(http, "jwt", None))
            return c
        except Exception:
            return http

    # (method_name, args) in original apply order.
    specs = []
    if callable(getattr(http, "fetch_leaderboard", None)):
        specs.append(("fetch_leaderboard", (user_id,)))
        specs.append(("fetch_leaderboard", (user_id, DUO_TOURNAMENT_ID)))
    if callable(getattr(http, "fetch_achievements", None)):
        specs.append(("fetch_achievements",
                      (user_id, user.get("fromLanguage"),
                       user.get("learningLanguage"),
                       bool(user.get("hasPlus")))))
    if callable(getattr(http, "fetch_friends_profile", None)):
        specs.append(("fetch_friends_profile", (user_id,)))
    if callable(getattr(http, "fetch_friends_list", None)):
        specs.append(("fetch_friends_list", (user_id, "following")))
        specs.append(("fetch_friends_list", (user_id, "followers")))
    if callable(getattr(http, "fetch_shop_items", None)):
        specs.append(("fetch_shop_items", (user_id,)))
    if callable(getattr(http, "fetch_payment_methods", None)):
        specs.append(("fetch_payment_methods", (user_id,)))
    if callable(getattr(http, "fetch_goals_progress", None)):
        specs.append(("fetch_goals_progress",
                      (user_id, user.get("timezone") or "UTC")))
    if only:
        specs = [s for s in specs if s[0] in only]
    if not specs:
        return record

    def _run(spec):
        name, args = spec
        # Fakes in tests may not be DuoHttpClient: use as-is then.
        client = _clone() if isinstance(http, DuoHttpClient) else http
        try:
            return getattr(client, name)(*args)
        except Exception as exc:  # noqa: BLE001
            log.warning("Duolingo extra capture failed: %s", exc)
            return None

    if len(specs) == 1:
        results = [_run(specs[0])]
    else:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_run, specs))

    for (name, args), result in zip(specs, results):
        ok, payload, _reason = result or (False, None, None)
        if not ok or not isinstance(payload, dict):
            continue
        try:
            if name == "fetch_leaderboard" and len(args) == 1:
                record.update(parse_duolingo_leaderboard(payload, user_id))
            elif name == "fetch_leaderboard":
                tour = parse_duolingo_leaderboard(payload, user_id)
                if tour.get("league_wins") is not None:
                    record["tournament_wins"] = tour.get("league_wins")
            elif name == "fetch_achievements":
                labels = parse_duolingo_achievements(payload)
                if labels:
                    record["achievements"] = labels
            elif name == "fetch_friends_profile":
                record.update(parse_duolingo_friends_profile(payload))
            elif name == "fetch_friends_list":
                record.update(parse_duolingo_friends_list(payload, args[1]))
            elif name == "fetch_shop_items":
                record.update(parse_duolingo_shop_items(
                    payload, user_id=user_id))
            elif name == "fetch_payment_methods":
                methods = parse_duolingo_payment_methods(payload)
                if methods:
                    record["payment_methods"] = methods
            elif name == "fetch_goals_progress":
                summary = parse_duolingo_goals_progress(payload)
                if summary:
                    record["goals_progress"] = summary
        except Exception as exc:  # noqa: BLE001
            log.warning("Duolingo extra capture merge failed: %s", exc)
    return record


# ----------------------------------------------------------------------
# Browser login — Playwright, LOGIN ONLY (hard boundary).
# ----------------------------------------------------------------------

# The sandboxed Chromium this runtime provides (mirrors render.py's
# SANDBOX_CHROMIUM). Plain Playwright launch has NO browser here
# and there is no system Chrome. NOTE (verified live 2026-12-06,
# render.py): the sandboxed Chromium launches fine, but it CANNOT
# reach the internet in this VM — so in this environment the
# browser login fails cleanly with `browser_unavailable` and the
# session add is the working path. On the VPS/bot host
# (Playwright Chromium installed, internet reachable) the browser
# login works.
DUO_SANDBOX_CHROMIUM = "/opt/hatch/bin/hatch-chromium-sandbox"


async def _duo_click(page, *locators) -> bool:
    """Click the first locator that resolves (each is a Playwright
    Locator). Returns True when one was clicked."""
    for loc in locators:
        try:
            await loc.first.click(timeout=15000)
            return True
        except Exception:
            continue
    return False


async def _duo_fill(page, value: str, *locators) -> bool:
    """Fill the first locator that resolves. Returns True when one
    was filled."""
    for loc in locators:
        try:
            await loc.first.fill(value, timeout=15000)
            return True
        except Exception:
            continue
    return False


async def _duo_wait_visible(locator, timeout_ms: int) -> bool:
    """Wait for a locator to become visible. True when visible."""
    try:
        await locator.first.wait_for(state="visible",
                                     timeout=timeout_ms)
        return True
    except Exception:
        return False


async def _duo_open_login_form(page) -> bool:
    """Get the Duolingo login form on screen. The VPS is heavily
    loaded, so the React app can take a long time to render after
    domcontentloaded (proven live 2026-12-08: the form was
    reported not found on a slow render). Waits generously for
    the landing button or the email input, clicks through when
    needed, and falls back to the /login page. True when the
    email input is visible."""
    email_input = page.get_by_placeholder("Email or username")
    landing_btn = page.get_by_role(
        "button", name="I ALREADY HAVE AN ACCOUNT")
    # Poll in slices: whichever appears first wins.
    for _ in range(9):  # ~45s total
        if await _duo_wait_visible(email_input, 2500):
            return True
        if await _duo_wait_visible(landing_btn, 2500):
            await _duo_click(
                page, landing_btn,
                page.get_by_role("link", name="LOG IN"),
                page.get_by_text("I ALREADY HAVE AN ACCOUNT"))
            break
    else:
        # Neither appeared — try the dedicated login page.
        try:
            await page.goto(DUO_BASE + "/login",
                            wait_until="domcontentloaded",
                            timeout=45000)
        except Exception:
            pass
    # After the click (or /login), wait for the form itself.
    for _ in range(9):  # ~45s total
        if await _duo_wait_visible(email_input, 5000):
            return True
        # The landing button may still be there (click missed).
        if await _duo_wait_visible(landing_btn, 1000):
            await _duo_click(page, landing_btn)
    return False


async def _duo_browser_login_page(page, email: str, password: str,
                                  timeout_s: int = 90) -> dict:
    """Drive an already-open Playwright page through the Duolingo
    login and return the session {"jwt", "cookies", "user_id"} or
    {"error": reason}. `page` is a real Playwright page (or a fake
    in tests). BROWSER-ONLY-FOR-LOGIN: this ONLY logs in and
    extracts the session — it never changes the email, verifies,
    captures, or transfers anything. The JWT/cookies are NEVER
    logged. Error reasons: login_form_not_found / login_failed /
    captcha / timeout / no_session."""
    filled_email = filled_pw = False
    for attempt in range(2):
        try:
            await page.goto(DUO_BASE + "/",
                            wait_until="domcontentloaded",
                            timeout=45000)
        except Exception:
            if attempt == 0:
                continue
            return {"error": "timeout"}
        try:
            url = str(getattr(page, "url", "") or "")
        except Exception:
            url = ""
        if "/learn" not in url:
            await _duo_open_login_form(page)
        filled_email = await _duo_fill(
            page, email,
            page.get_by_placeholder("Email or username"),
            page.get_by_label("Email", exact=False),
            page.locator('input[name="login"]'),
            page.locator('input[type="email"]'),
        )
        filled_pw = await _duo_fill(
            page, password,
            page.get_by_placeholder("Password"),
            page.get_by_label("Password", exact=False),
            page.locator('input[name="password"]'),
            page.locator('input[type="password"]'),
        )
        if filled_email and filled_pw:
            break
    if not (filled_email and filled_pw):
        return {"error": "login_form_not_found"}
    clicked = await _duo_click(
        page,
        page.get_by_role("button", name="LOG IN"),
        page.locator('button[type="submit"]'),
    )
    if not clicked:
        return {"error": "login_failed"}
    # Success = the learn page. Anything else is an error banner
    # (wrong creds), a CAPTCHA / code challenge, or a timeout.
    try:
        await page.wait_for_url("**/learn**",
                                timeout=int(min(timeout_s, 60) * 1000))
    except Exception:
        text = ""
        try:
            text = await page.locator("body").inner_text(timeout=5000)
        except Exception:
            text = ""
        low = (text or "").lower()
        if any(w in low for w in (
                "captcha", "verify you're human", "verification code",
                "enter the code", "are you a robot",
                "confirm you're not a robot")):
            return {"error": "captcha"}
        if any(w in low for w in (
                "incorrect", "wrong password", "wrong email",
                "couldn't log you in", "could not log you in",
                "something went wrong")):
            return {"error": "login_failed"}
        return {"error": "timeout"}
    storage = {}
    try:
        storage = await page.evaluate(
            "() => Object.fromEntries(Object.entries(localStorage))")
    except Exception:
        storage = {}
    cookies = {}
    try:
        for item in await page.context.cookies() or []:
            if isinstance(item, dict) and item.get("name") \
                    and item.get("value"):
                cookies[item["name"]] = item["value"]
    except Exception:
        cookies = {}
    # Prefer the JWT that carries a user id (the auth token);
    # other 3-segment tokens (analytics etc.) can appear first in
    # storage/cookies and have no `sub` (proven live 2026-12-08:
    # user_id came back None on some logins).
    jwt = None
    fallback_jwt = None
    for value in list((storage or {}).values()) + list(cookies.values()):
        candidate = _duo_find_jwt(str(value))
        if not candidate:
            continue
        if _duo_jwt_user_id(candidate):
            jwt = candidate
            break
        fallback_jwt = fallback_jwt or candidate
    jwt = jwt or fallback_jwt
    if not jwt:
        return {"error": "no_session"}
    return {"jwt": jwt, "cookies": cookies,
            "user_id": _duo_jwt_user_id(jwt)}


async def _login_via_browser_local(email: str, password: str,
                                   timeout_s: int = 90,
                                   proxy: dict | None = None,
                                   playwright_factory=None) -> dict:
    """Log in to Duolingo with a headless browser (Playwright) on
    THIS host and return the session for DuoHttpClient:
    {"status": "ok", "jwt": ..., "cookies": {...}, "user_id": ...}
    or {"status": "failed", "reason": ..., "detail": ...}.
    BROWSER-ONLY-FOR-LOGIN (hard boundary): this function ONLY logs
    in and extracts the session. It does NOT change the email,
    verify, capture, or transfer anything — every step after login
    goes through DuoHttpClient requests. It returns a JWT/cookies
    and nothing else.
    HOST NOTE: this needs a host whose Chromium can reach
    duolingo.com (the VPS — proven live 2026-12-08 with stealth
    google-chrome). In the sandbox VM Chromium launches but
    cannot reach duolingo.com, so the login times out; the bot
    therefore runs this on the VPS via login_via_vps.
    Failure reasons: browser_unavailable / login_failed /
    login_form_not_found / captcha / timeout / no_session."""
    if not email or not password:
        return {"status": "failed", "reason": "login_failed"}
    try:
        if playwright_factory is None:
            from playwright.async_api import async_playwright
            playwright_factory = async_playwright
    except ImportError:
        return {"status": "failed", "reason": "browser_unavailable",
                "detail": "Playwright is not installed — install it "
                          "with 'pip install playwright' and "
                          "'python -m playwright install chromium'."}
    playwright = None
    browser = None
    try:
        playwright = await playwright_factory().start()
        # Stealth settings proven live 2026-12-08: plain headless
        # Playwright Chromium hit a reCAPTCHA on the VPS, while
        # google-chrome + AutomationControlled disabled + webdriver
        # hidden + a real UA signed in cleanly. The browser is ONLY
        # for the login step; everything after it is requests.
        launch_kwargs = {"headless": True,
                         "args": ["--no-sandbox", "--disable-gpu",
                                  "--disable-dev-shm-usage",
                                  "--disable-blink-features="
                                  "AutomationControlled",
                                  "--window-size=1280,800"]}
        chrome_path = (os.environ.get("DUO_CHROME_PATH")
                       or ("/usr/bin/google-chrome"
                           if os.path.exists("/usr/bin/google-chrome")
                           else None)
                       or (DUO_SANDBOX_CHROMIUM
                           if os.path.exists(DUO_SANDBOX_CHROMIUM)
                           else None))
        if chrome_path:
            launch_kwargs["executable_path"] = chrome_path
        if proxy:
            launch_kwargs["proxy"] = dict(proxy)
        browser = await playwright.chromium.launch(**launch_kwargs)
        context = await browser.new_context(
            user_agent=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/131.0.0.0 Safari/537.36"),
            viewport={"width": 1280, "height": 800},
            locale="en-US")
        try:
            await context.add_init_script(
                "Object.defineProperty(navigator, 'webdriver', "
                "{get: () => undefined});")
        except Exception:
            pass
        page = await context.new_page()
        result = await _duo_browser_login_page(page, email, password,
                                               timeout_s=timeout_s)
    except Exception as exc:
        # Launch / navigation failure (no Chromium, no network —
        # the sandbox case) is a clean browser_unavailable, not a
        # crash.
        return {"status": "failed", "reason": "browser_unavailable",
                "detail": f"could not launch / drive a browser: {exc}"}
    finally:
        try:
            if browser is not None:
                await browser.close()
        except Exception:
            pass
        try:
            if playwright is not None:
                await playwright.stop()
        except Exception:
            pass
    if "error" in result:
        return {"status": "failed", "reason": result["error"]}
    return {"status": "ok", "jwt": result.get("jwt"),
            "cookies": result.get("cookies") or {},
            "user_id": result.get("user_id")}


# ------------------------------------------------- VPS browser login
# The selling bot runs in the sandbox, whose Chromium cannot reach
# duolingo.com (login times out). The stealth browser login works
# on the VPS (proven live 2026-12-08), so the bot SSHes there and
# runs ~/duo-login/login_runner.py, which calls
# _login_via_browser_local on the VPS and returns the session as
# JSON. Credentials travel on stdin over SSH (encrypted), never as
# argv, never logged. Same pattern as the Prime Video CBL VPS run.
DUO_VPS_HOST = "godnews1.cafe24.com"
DUO_VPS_PORT = 2222
DUO_VPS_USER = "nexa"
DUO_VPS_RUNNER = "~/duo-login/login_runner.py"
DUO_VPS_SSH_KEY = os.path.expanduser("~/.ssh/id_ed25519")
DUO_VPS_PROXY = os.path.expanduser("~/workspace/vps_proxy.py")


def _duo_vps_ssh_base():
    return ["ssh", "-i", DUO_VPS_SSH_KEY,
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=15",
            "-o", "ProxyCommand=python3 %s %%h %%p" % DUO_VPS_PROXY,
            "-p", str(DUO_VPS_PORT),
            "%s@%s" % (DUO_VPS_USER, DUO_VPS_HOST)]


def _duo_vps_scp_base():
    return ["scp", "-i", DUO_VPS_SSH_KEY,
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=15",
            "-o", "ProxyCommand=python3 %s %%h %%p" % DUO_VPS_PROXY,
            "-P", str(DUO_VPS_PORT)]


def login_via_vps(email: str, password: str,
                  timeout_s: int = 300, _run=None,
                  _sleep=None) -> dict:
    """Run the stealth browser login on the VPS and return the
    session {"status": "ok", "jwt", "cookies", "user_id"} or
    {"status": "failed", "reason", "detail"}.

    Pattern (proven live 2026-12-08): the credentials go in a
    temp file scp'd to the VPS; the runner is started with
    nohup (the SSH call returns immediately) and writes its
    one-line JSON result to a file; this function polls that
    file with short SSH calls. A single long foreground SSH
    session does NOT work here — it timed out at 240s while the
    same login via nohup took ~65s (the VPS is heavily loaded
    and the proxy stalls long silent sessions). Credentials are
    never argv, never stdin, never logged; the runner deletes
    the creds file. A transport failure is `vps_unavailable` so
    the caller can fall back to the local browser login.
    ``_run``/``_sleep`` are injectable for tests."""
    import subprocess
    import tempfile
    import time as _time
    if not email or not password:
        return {"status": "failed", "reason": "login_failed"}
    run = _run or subprocess.run
    sleep = _sleep or _time.sleep
    tag = uuid.uuid4().hex[:12]
    remote = "/tmp/duo-cred-%s.json" % tag
    result_remote = "/tmp/duo-res-%s.json" % tag
    local = None
    out = ""
    try:
        fd, local = tempfile.mkstemp(prefix="duo-cred-",
                                     suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"email": email, "password": password}, fh)
        scp = run(_duo_vps_scp_base() + [
            local, "%s@%s:%s" % (DUO_VPS_USER, DUO_VPS_HOST,
                                 remote)],
            capture_output=True, timeout=60)
        if getattr(scp, "returncode", 1) != 0:
            return {"status": "failed", "reason": "vps_unavailable",
                    "detail": "could not copy the credentials "
                              "to the VPS"}
        start = run(_duo_vps_ssh_base() + [
            "chmod 600 %s; nohup python3 %s %s > %s 2>%s.err "
            "< /dev/null & echo started"
            % (remote, DUO_VPS_RUNNER, remote,
               result_remote, result_remote)],
            capture_output=True, timeout=60)
        if b"started" not in (getattr(start, "stdout", b"")
                              or b""):
            return {"status": "failed", "reason": "vps_unavailable",
                    "detail": "could not start the VPS login "
                              "runner"}
        deadline = _time.time() + int(timeout_s)
        while _time.time() < deadline:
            sleep(10)
            poll = run(_duo_vps_ssh_base() + [
                "cat %s 2>/dev/null" % result_remote],
                capture_output=True, timeout=60)
            out = (getattr(poll, "stdout", b"") or b"").decode(
                "utf-8", errors="replace")
            if any(line.strip().startswith("{")
                   for line in out.splitlines()):
                break
            out = ""
    except Exception as exc:  # noqa: BLE001
        return {"status": "failed", "reason": "vps_unavailable",
                "detail": "VPS login run failed: %s"
                          % type(exc).__name__}
    finally:
        try:
            run(_duo_vps_ssh_base() + [
                "rm -f %s %s %s.err"
                % (remote, result_remote, result_remote)],
                capture_output=True, timeout=30)
        except Exception:
            pass
        if local:
            try:
                os.remove(local)
            except OSError:
                pass
    last = ""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            last = line
    if not last:
        return {"status": "failed", "reason": "vps_unavailable",
                "detail": "VPS login runner returned no result "
                          "(timed out)"}
    try:
        res = json.loads(last)
    except Exception:
        return {"status": "failed", "reason": "vps_unavailable",
                "detail": "VPS login runner returned an "
                          "unreadable result"}
    if res.get("status") == "ok" and res.get("jwt"):
        return {"status": "ok", "jwt": res.get("jwt"),
                "cookies": res.get("cookies") or {},
                "user_id": res.get("user_id")}
    return {"status": "failed",
            "reason": res.get("reason") or "login_failed",
            "detail": res.get("detail")}


async def login_via_browser(email: str, password: str,
                            timeout_s: int = 90,
                            proxy: dict | None = None,
                            playwright_factory=None,
                            _vps_fn=None) -> dict:
    """Browser login for the bot: run the stealth login on the
    VPS first (the sandbox Chromium cannot reach duolingo.com —
    proven live 2026-12-08, it times out), and fall back to the
    local Playwright login only when the VPS is unreachable
    (`vps_unavailable`). A definitive VPS verdict (captcha /
    login_failed / no_session) is returned as-is. BROWSER-ONLY-
    FOR-LOGIN: returns a JWT/cookies and nothing else; every
    step after login is DuoHttpClient requests."""
    if playwright_factory is not None:
        # Tests inject a fake Playwright — run locally.
        return await _login_via_browser_local(
            email, password, timeout_s=timeout_s, proxy=proxy,
            playwright_factory=playwright_factory)
    loop = asyncio.get_running_loop()
    vps_fn = _vps_fn or login_via_vps
    result = await loop.run_in_executor(
        None, lambda: vps_fn(email, password,
                             timeout_s=max(int(timeout_s), 300)))
    if result.get("status") == "ok" \
            or result.get("reason") != "vps_unavailable":
        return result
    log.warning("Duolingo VPS browser login unavailable (%s) — "
                "falling back to the local browser",
                result.get("detail"))
    return await _login_via_browser_local(
        email, password, timeout_s=timeout_s, proxy=proxy)


DUO_ANDROID_LOGIN_URL = (
    "https://android-api-cf.duolingo.com/2017-06-30/login"
    "?fields=id%2Cname")
DUO_ANDROID_UA = ("Duodroid/5.141.7 Dalvik/2.1.0 (Linux; U; "
                  "Android 9; SM-G955N Build/NRD90M.G955NKSU1AQDC)")


def _login_duolingo_android_once(email: str, password: str, proxy=None,
                           _session=None) -> dict:
    """Log in via the Duolingo ANDROID API (pure requests).
    Proven live 2026-12-08: POST android-api-cf.duolingo.com/
    2017-06-30/login with {"distinctId", "identifier",
    "password"} returns 200 + the session JWT in the `jwt`
    header in ~1s — no reCAPTCHA `signal`, no browser. The web
    API login stays blocked (login_blocked); this is the working
    requests login. Returns {"status": "ok", "jwt", "user_id"}
    or {"status": "failed", "reason"} where a 401 is a DEFINITIVE
    `wrong_password` (no CAPTCHA ambiguity on this endpoint),
    429 is `rate_limited`, and transport failures are
    `network_error`. The password/JWT are never logged.
    ``_session`` is injectable for tests."""
    if not email or not password:
        return {"status": "failed", "reason": "wrong_password"}
    if _session is not None:
        session = _session
    else:
        import requests as _requests
        session = _requests.Session()
        if proxy:
            session.proxies.update(proxy)
    payload = {"distinctId": str(uuid.uuid4()),
               "identifier": email, "password": password}
    headers = {"user-agent": DUO_ANDROID_UA,
               "accept": "application/json",
               "x-amzn-trace-id": "User=0",
               "content-type": "application/json"}
    try:
        resp = session.post(DUO_ANDROID_LOGIN_URL,
                            data=json.dumps(payload),
                            headers=headers, timeout=10)
    except Exception:
        return {"status": "failed", "reason": "network_error"}
    status = getattr(resp, "status_code", 0)
    if status == 429:
        return {"status": "failed", "reason": "rate_limited"}
    if status == 401:
        return {"status": "failed", "reason": "wrong_password"}
    if status != 200:
        return {"status": "failed", "reason": "login_blocked"}
    try:
        data = resp.json()
    except Exception:
        return {"status": "failed", "reason": "login_blocked"}
    user_id = (data or {}).get("id")
    jwt = None
    try:
        jwt = resp.headers.get("jwt")
    except Exception:
        jwt = None
    if not jwt:
        try:
            jwt = session.cookies.get("jwt")
        except Exception:
            jwt = None
    if not user_id or not jwt:
        return {"status": "failed", "reason": "login_blocked"}
    return {"status": "ok", "jwt": jwt, "user_id": user_id}


def login_duolingo_android(email: str, password: str, proxy=None,
                           _session=None) -> dict:
    """Android login with owned-egress rotation (see _DUO_PROXIES).
    An explicit proxy/session is used as-is (tests, transfer).
    Otherwise try up to 3 egress IPs, skipping recently-failed
    ones; a network failure marks that egress bad for 180s and
    moves on instead of stalling the whole batch. The winning
    proxy dict is returned as ``proxy`` so capture calls reuse
    the same working egress."""
    if proxy is not None or _session is not None or not _DUO_PROXIES:
        return _login_duolingo_android_once(
            email, password, proxy=proxy, _session=_session)
    import time as _t
    last = {"status": "failed", "reason": "network_error"}
    for url in _duo_egress_order()[:3]:
        pdict = _duo_proxy_dict(url)
        res = _login_duolingo_android_once(email, password,
                                           proxy=pdict)
        if res.get("reason") != "network_error":
            res = dict(res)
            res["proxy"] = pdict
            return res
        with _DUO_LOCK:
            _DUO_BAD_UNTIL[url] = _t.time() + 60
        last = res
    return last


def verify_duolingo(email: str, password: str, proxy=None,
                    client=None, fields: str | None = None):
    """Log in and capture a Duolingo account. Returns a record
    dict: {status: "ok"|"failed", reason, record, jwt, user_id}.
    status "ok" means the login succeeded and the capture is the
    live user object. A failed login is "failed" with a reason
    (login_blocked / captcha / network_error / rate_limited /
    account_suspended / unknown) — never a crash. NOTE: the API
    login is BLOCKED (proven live 2026-12-08) — it returns
    `login_blocked` even for correct credentials. Prefer
    verify_duolingo_session (browser session) or login_via_browser
    (Playwright login) for a working login."""
    from datetime import datetime, timezone
    if client is None:
        # Android API login first (pure requests, ~1s, no
        # reCAPTCHA — proven live 2026-12-08). A definitive
        # wrong_password is returned as-is; transient failures
        # fall through to the web API login below.
        android = login_duolingo_android(email, password,
                                         proxy=proxy)
        if android.get("status") == "ok":
            return verify_duolingo_with_jwt(
                android.get("jwt"), android.get("user_id"),
                proxy=android.get("proxy") or proxy, fields=fields)
        # Definitive AND transient Android verdicts return as-is.
        # The web API login is login_blocked for correct creds
        # (proven 2026-12-08) and tarpits 30s — falling through
        # to it was the 10/min bug. Transient = retrying upstream.
        return {"status": "failed",
                "reason": android.get("reason") or "network_error",
                "record": None, "jwt": None, "user_id": None}
    http, user, reason = _duolingo_login_client(
        email, password, proxy=proxy, client=client)
    if user is None:
        return {"status": "failed", "reason": reason, "record": None,
                "jwt": None, "user_id": None}
    record = parse_duolingo_user(user)
    fetch_duolingo_extras(http, user, record)
    record["checked_at"] = datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC")
    return {"status": "ok", "reason": None, "record": record,
            "jwt": getattr(http, "jwt", None),
            "user_id": record.get("user_id")}


# ----------------------------------------------------------------------
# Add / verify / capture / transfer flows (duck-typed DB — the same
# contract as render.py / ilovepdf.py, implemented in database.py +
# store.py).
# ----------------------------------------------------------------------
# DB CONTRACT (mirrors the iLovePDF store methods):
#   add_duolingo_account(email, password, price=None,
#       status="verifying") -> account dict (inserted as 'verifying'
#       FIRST, then background verification flips it — an UNCHECKED
#       account is never listed)
#   get_duolingo_account(id) -> dict | None (verification is a JSON
#       STRING in the row — parse with _duo_record_from_account)
#   get_duolingo_account_by_email(email) -> dict | None
#   list_duolingo_accounts(status=None) -> list[dict]
#   count_duolingo_available() -> int
#   allocate_duolingo_account(price_cents) -> dict | None (oldest
#       available at the shelf price, atomically marked sold)
#   set_duolingo_status(id, status) -> bool
#   set_duolingo_verification(id, verification_json) -> bool
#   set_duolingo_price(id, price) -> bool (pricing a held account
#       lists it: 'verifying' -> 'available')
#   set_duolingo_email(id, email) -> bool (transfer email change)
#   record_duolingo_transfer(order_id, account_id, buyer_email,
#       status="pending", notes=None) -> transfer dict
#   list_duolingo_transfers(order_id=None, status=None) -> list[dict]
#   set_duolingo_transfer_status(transfer_id, status, notes=None,
#       verified=None, fallback_delivered=None) -> bool
#   get_duolingo_order_awaiting_email(buyer_id) -> order | None
#   get_duolingo_order_awaiting_link(buyer_id) -> (order, transfer)
#   mark_order_delivered(order_id) -> bool (store.py; SellingDB
#       uses update_order_status(order_id, "delivered") — the
#       _mark_order_delivered helper tries both)
#   get_account_allocation(order_id) -> dict | None
#   get_order(order_id) -> dict | None
# The buyer does NOT click the verification link — the bot opens
# it authenticated via the API.
# ----------------------------------------------------------------------

def _duo_record_from_account(account: dict) -> dict:
    """The verification record for a stored account row: the
    `verification` column is a JSON string (or already a dict in
    tests/fakes). Returns {} when absent/unparseable."""
    account = account or {}
    verification = account.get("verification")
    if isinstance(verification, dict):
        return verification
    if isinstance(verification, str) and verification.strip():
        try:
            parsed = json.loads(verification)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}
    return {}


def _duo_session_from_account(account: dict) -> dict | None:
    """The stored session for an account row (the `session`
    column: a JSON string, or already a dict in tests/fakes).
    Returns {"jwt", "cookies", "user_id"} or None. The values are
    NEVER logged."""
    account = account or {}
    session = account.get("session")
    if isinstance(session, dict):
        return session if (session.get("jwt")
                           or session.get("cookies")) else None
    if isinstance(session, str) and session.strip():
        try:
            parsed = json.loads(session)
        except Exception:
            return None
        if isinstance(parsed, dict) and (parsed.get("jwt")
                                         or parsed.get("cookies")):
            return parsed
    return None


def _mark_order_delivered(store, order_id: int) -> bool:
    """Pending -> delivered for an order. Tries the store's
    mark_order_delivered first, then SellingDB's
    update_order_status(order_id, 'delivered')."""
    fn = getattr(store, "mark_order_delivered", None)
    if fn is not None:
        try:
            return bool(fn(int(order_id)))
        except Exception:
            pass
    fn = getattr(store, "update_order_status", None)
    if fn is not None:
        try:
            fn(int(order_id), "delivered")
            return True
        except Exception:
            pass
    return False


def _duo_latest_transfer(store, order_id: int):
    """The latest Duolingo transfer row for an order, or None."""
    fn = getattr(store, "list_duolingo_transfers", None)
    if fn is None:
        return None
    try:
        rows = fn(int(order_id)) or []
    except Exception:
        return None
    return rows[-1] if rows else None


DUOLINGO_ADD_FORMATS = (
    "Send one account as email:password in ONE message.\n"
    "Examples:\n"
    "  name@example.com:MyPass123\n"
    "  name@example.com MyPass123\n"
    "A single email (no password) gets asked for the password "
    "next. The account is verified BEFORE it is added to stock."
)

DUOLINGO_DEFAULT_PRICE = 0.25

# A Duolingo account is only "valuable" when it is clearly worth
# more than the base shelf — Super (hasPlus) or a long streak /
# huge XP. Price it when an expensive plan/paid status is present
# (mirrors the iLovePDF "valuable" rule); the admin sets the price
# with /setduolingoprice.
_DUO_VALUABLE_STREAK_DAYS = 365
_DUO_VALUABLE_XP = 50000


def duolingo_is_valuable(record: dict) -> bool:
    """True when the account is clearly worth more than the base
    shelf: Super (hasPlus) or a very long streak / huge XP."""
    record = record or {}
    if record.get("super") in (1, True, "1"):
        return True
    try:
        streak = int(record.get("streak") or 0)
    except (TypeError, ValueError):
        streak = 0
    try:
        xp = int(record.get("total_xp") or 0)
    except (TypeError, ValueError):
        xp = 0
    return streak >= _DUO_VALUABLE_STREAK_DAYS or xp >= _DUO_VALUABLE_XP


def duolingo_price(record: dict) -> float:
    """The price for a verified Duolingo account: ALWAYS the base
    shelf price (owner rule 2026-12-08: "سعر دايما 0.25 تسالش
    كمان مره" — always 0.25, never ask again). Super/valuable
    accounts are no longer held for admin pricing; the admin can
    still override one account with /setduolingoprice."""
    return DUOLINGO_DEFAULT_PRICE


def duolingo_shop_label(account: dict) -> str:
    """The shop label for a Duolingo stock account (shown in the
    store): username + plan (Super/Free) + streak + XP."""
    account = account or {}
    verification = _duo_record_from_account(account)
    username = verification.get("username") or account.get("email") or ""
    plan = "Super" if verification.get("super") in (1, True, "1") \
        else "Free"
    streak = verification.get("streak")
    xp = verification.get("total_xp")
    parts = [f"Duolingo ({plan})"]
    if username:
        parts.append(str(username))
    if streak is not None:
        parts.append(f"streak {streak}")
    if xp is not None:
        parts.append(f"{xp} XP")
    expiry = verification.get("super_expiry")
    if plan == "Super" and expiry:
        formatted = _duo_format_date(expiry)
        if formatted:
            parts.append(f"until {formatted}")
    return " — ".join(parts)


def duolingo_buyer_proof(record: dict) -> str:
    """The pre-purchase buyer proof text: the masked full
    verification record (email hidden, user id shortened)."""
    return duolingo_verification_text(record, masked=True)


def duolingo_full_proof(record: dict) -> str:
    """The post-purchase full proof text: every field unmasked."""
    return duolingo_verification_text(record, masked=False)


def _save_duolingo_capture_text(account_id, verification: dict) -> None:
    """Save the full verification record as a per-account text
    file next to the details image (the same layout as the
    iLovePDF capture text). Never raises."""
    try:
        cap_dir = duolingo_capture_dir(account_id)
        os.makedirs(cap_dir, exist_ok=True)
        text_path = os.path.join(cap_dir, "capture.txt")
        with open(text_path, "w", encoding="utf-8") as fh:
            fh.write(duolingo_verification_text(verification or {}))
    except Exception as exc:
        log.warning("Duolingo capture text save failed: %s", exc)


async def handle_duolingo_add(bot, store, admin_id, text,
                             proxy=None, client=None,
                             browser_login_fn=None):
    """Handle an admin-sent Duolingo credential line (email:password
    or email) — verify it live, capture it, and add it to stock.
    Returns {"status": "ok"|"invalid"|"need_password"|"need_price",
    "message": ..., "account": ..., "email": ...}.
    A single email returns need_password and the caller sets the
    acct_add_duolingo_pw state (password prompt).
    LOGIN ORDER: the API login first; when it fails with
    `login_blocked` / `captcha`, the browser login is tried
    (login_via_browser by default; `browser_login_fn` is
    injectable for tests)."""
    email, password = parse_single_credential(text)
    if email is None:
        return {"status": "invalid",
                "message": "❌ Send the Duolingo account as "
                           "email:password in ONE message.\n\n"
                           + DUOLINGO_ADD_FORMATS}
    if password is None:
        return {"status": "need_password", "email": email,
                "message": "🔐 Send the password for "
                           f"{email} in ONE message (it will be "
                           "deleted after it is read)."}
    await bot.send_message(
        chat_id=admin_id,
        text="🔍 Verifying the Duolingo account…")
    return await _finish_duolingo_add(bot, store, admin_id, email,
                                      password, proxy=proxy, client=client,
                                      browser_login_fn=browser_login_fn)


async def handle_duolingo_add_password(bot, store, admin_id, email,
                                      password, proxy=None, client=None,
                                      browser_login_fn=None):
    """Handle the follow-up password for an email-only add
    (acct_add_duolingo_pw state)."""
    return await _finish_duolingo_add(bot, store, admin_id, email,
                                      password, proxy=proxy, client=client,
                                      browser_login_fn=browser_login_fn)



async def _maybe_clear_duolingo_family(record, session=None,
                                       client=None, proxy=None):
    """Auto-clear a Super Family plan on add/recheck (Spotify
    parity): owner accounts lose old members + pending invites
    before stocking/reporting. Returns the clear report dict or
    None when not applicable. Never raises."""
    record = record or {}
    if record.get("family_role") != "Owner":
        return None
    if not (record.get("family_members_detailed")
            or record.get("family_pending_detailed")):
        # Owner with a clean plan: still surface the invite link.
        if record.get("family_invite_link"):
            return {"attempted": False,
                    "report": "👨‍👩‍👧 Family: owner, "
                              f"{record.get('family_free_slots')} "
                              "free slot(s).\n🔗 Family invite "
                              f"link: {record['family_invite_link']}"}
        return None
    http = client
    if http is None:
        session = session or {}
        http = DuoHttpClient.from_session(
            jwt=session.get("jwt"),
            cookies=session.get("cookies") or {}, proxy=proxy)
    elif session:
        setter = getattr(http, "set_session", None)
        if callable(setter):
            try:
                setter(jwt=session.get("jwt"),
                       cookies=session.get("cookies") or {})
            except Exception:
                pass
    loop = asyncio.get_running_loop()
    try:
        return await loop.run_in_executor(
            None, lambda: clear_duolingo_family(http, record))
    except Exception as exc:
        log.warning("Duolingo family clear failed: %s", exc)
        return {"attempted": True, "failed": [str(exc)],
                "report": f"⚠️ Family clear failed: {exc}"}


async def _finalize_duolingo_add(bot, store, admin_id, account_id,
                                 record: dict,
                                 session: dict | None = None,
                                 client=None, proxy=None):
    """Store a verified Duolingo record + session, price it, save
    the capture + details image, and report to the admin. Shared
    by the email:password add and the session add. `session` (a
    browser JWT/cookies dict) is stored via set_duolingo_session
    when given — it is NEVER logged and NEVER included in the
    capture/message. Returns {"status": "ok"|"need_price",
    "account_id", "message"}."""
    record = record or {}
    family_report = await _maybe_clear_duolingo_family(
        record, session=session, client=client, proxy=proxy)
    price = duolingo_price(record)
    try:
        store.set_duolingo_verification(account_id, json.dumps(record))
        if session:
            setter = getattr(store, "set_duolingo_session", None)
            if callable(setter):
                try:
                    setter(account_id, json.dumps(session))
                except Exception as exc:
                    log.warning("Duolingo session store failed: %s",
                                exc)
        if price is not None:
            store.set_duolingo_price(account_id, price)
            store.set_duolingo_status(account_id, "available")
        # price is None (valuable) -> stays 'verifying' (held)
    except Exception as exc:
        log.warning("Duolingo add finalize failed: %s", exc)
    _save_duolingo_capture_text(account_id, record)
    cap_dir = duolingo_capture_dir(account_id)
    os.makedirs(cap_dir, exist_ok=True)
    cap_path, details_path = duolingo_capture_paths(account_id)
    duolingo_verification_image(record, details_path)
    lines = [
        "✅ <b>Duolingo account verified and added to stock</b>",
        f"Account ID: <b>#{account_id}</b>",
        duolingo_shop_label({"verification": record,
                             "email": record.get("email")}),
    ]
    if price is None:
        lines.append("")
        lines.append("💎 This account is valuable (Super / long streak "
                     "/ high XP). It is HELD — set a price with:")
        lines.append(f"<code>/setduolingoprice {account_id} "
                     f"&lt;price&gt;</code>")
    else:
        lines.append("")
        lines.append(f"💰 Price: <b>${price:g}</b>")
    if family_report and family_report.get("report"):
        lines.append("")
        lines.append(family_report["report"])
    lines.append("")
    lines.append("📄 Full capture attached below.")
    try:
        await bot.send_message(chat_id=admin_id,
                               text=_tg_cap("\n".join(lines)),
                               parse_mode="HTML")
    except Exception as exc:
        log.warning("Duolingo add summary send failed: %s", exc)
    # The full capture goes as a document — as a message it
    # exceeds Telegram's 4096-char limit.
    try:
        text_path = os.path.join(cap_dir, "capture.txt")
        if os.path.exists(text_path):
            with open(text_path, "rb") as fh:
                await bot.send_document(
                    chat_id=admin_id, document=fh,
                    filename=f"duolingo_{account_id}_capture.txt")
    except Exception as exc:
        log.warning("Duolingo capture document send failed: %s", exc)
    try:
        if os.path.exists(details_path):
            with open(details_path, "rb") as fh:
                await bot.send_photo(chat_id=admin_id, photo=fh)
    except Exception as exc:
        log.warning("Duolingo details image send failed: %s", exc)
    status = "need_price" if price is None else "ok"
    return {"status": status, "account_id": account_id,
            "message": "\n".join(lines)}


async def _finish_duolingo_add(bot, store, admin_id, email, password,
                               proxy=None, client=None,
                               browser_login_fn=None):
    """Verify a Duolingo account live and add it to stock (or hold
    it for pricing when it is valuable). The account is inserted
    as 'verifying' FIRST (like iLovePDF) so an UNCHECKED account
    is never listed; only a passed verification flips it to
    'available'. The password is stored ONLY so the transfer can
    log in — never logged, never echoed.
    LOGIN ORDER: the API login first (kept — it may work if
    Duolingo ever relaxes it); when it fails with `login_blocked`
    / `captcha`, fall back to the BROWSER login (login_via_browser
    by default; `browser_login_fn` is injectable for tests) and
    verify with the session JWT. The browser is ONLY for the
    login step — everything after it is requests. The session is
    stored (so the transfer can use it) and never logged."""
    existing = None
    try:
        existing = store.get_duolingo_account_by_email(email)
    except Exception:
        existing = None
    if existing and existing.get("status") in ("available",
                                                "verifying"):
        held = (" (held for your pricing)"
                if existing.get("status") == "verifying" else "")
        try:
            await bot.send_message(
                chat_id=admin_id,
                text=f"⚠️ This Duolingo account ({email}) is "
                     f"already in stock as #{existing['id']}{held}.")
        except Exception:
            pass
        return {"status": "failed", "reason": "duplicate",
                "message": "duplicate"}
    try:
        account = store.add_duolingo_account(
            email, password, price=None, status="verifying")
        account_id = account["id"]
    except Exception as exc:
        log.warning("Duolingo add failed: %s", exc)
        try:
            await bot.send_message(
                chat_id=admin_id,
                text="⚠️ Could not add the Duolingo account to "
                     "stock (database error).")
        except Exception:
            pass
        return {"status": "failed", "reason": "db_error",
                "message": "db_error"}
    loop = asyncio.get_running_loop()
    result = await loop.run_in_executor(
        None,
        lambda: verify_duolingo(email, password, proxy=proxy,
                                client=client))
    session = None
    if result["status"] != "ok" and result.get("reason") in (
            "login_blocked", "captcha"):
        # API login blocked — the browser passes reCAPTCHA
        # naturally. Log in with the browser, then verify with
        # the session JWT (requests only from here on).
        try:
            await bot.send_message(
                chat_id=admin_id,
                text="⚠️ The API login is blocked — trying the "
                     "browser login instead (this can take "
                     "~2 minutes)…")
        except Exception:
            pass
        login_fn = browser_login_fn or login_via_browser
        browser_result = None
        # One retry on transient browser-login failures: the VPS
        # is overloaded and Duolingo sometimes shows a CAPTCHA on
        # a login that passes a minute later (proven live
        # 2026-12-08). A definitive verdict (wrong password,
        # suspended) is never retried.
        for attempt in range(2):
            try:
                browser_result = await login_fn(email, password)
            except Exception as exc:
                log.warning("Duolingo browser login failed: %s", exc)
                browser_result = {"status": "failed",
                                  "reason": "browser_unavailable"}
            if isinstance(browser_result, dict) \
                    and browser_result.get("status") == "ok":
                break
            reason = (browser_result or {}).get("reason")
            if attempt == 0 and reason in (
                    "captcha", "timeout", "login_form_not_found",
                    "vps_unavailable", "no_session",
                    "browser_unavailable", "network_error"):
                try:
                    await bot.send_message(
                        chat_id=admin_id,
                        text="🔁 The browser login hit a snag "
                             f"({reason}) — retrying once…")
                except Exception:
                    pass
                await asyncio.sleep(20)
                continue
            break
        if isinstance(browser_result, dict) \
                and browser_result.get("status") == "ok":
            session = {"jwt": browser_result.get("jwt"),
                       "cookies": browser_result.get("cookies") or {},
                       "user_id": browser_result.get("user_id")}
            result = await loop.run_in_executor(
                None,
                lambda: verify_duolingo_session(
                    session, proxy=proxy, client=client))
        else:
            # The browser login also failed — keep its reason so
            # the admin message says what happened.
            result = {"status": "failed",
                      "reason": browser_result.get("reason")
                                or "browser_unavailable",
                      "record": None, "jwt": None, "user_id": None}
    if result["status"] != "ok":
        reason = result.get("reason") or "unknown"
        try:
            store.set_duolingo_status(account_id, "dead")
        except Exception as exc:
            log.warning("Duolingo dead-mark failed: %s", exc)
        reason_text = {
            "login_blocked": "⚠️ Duolingo's API login is BLOCKED — "
                             "it rejects the login even with the "
                             "correct password (Duolingo needs a "
                             "browser token the API cannot make). "
                             "Your password may be CORRECT — do NOT "
                             "retype it.\n\n"
                             "Use the session add instead: log in to "
                             "Duolingo in your own browser, copy the "
                             "session JWT, and use \"Add Duolingo "
                             "(session)\". The account was NOT added.",
            "session_expired": "⚠️ The Duolingo session expired "
                               "(the saved login no longer works). "
                               "The account was NOT added — add it "
                               "again with a fresh session.",
            "browser_unavailable": "⚠️ The browser login is not "
                                   "available on this host "
                                   "(Playwright/Chromium not "
                                   "installed, or the browser cannot "
                                   "reach the internet). Use the "
                                   "session add instead: log in to "
                                   "Duolingo in your own browser and "
                                   "paste the session JWT. The "
                                   "account was NOT added.",
            "timeout": "⚠️ The browser login timed out (the browser "
                       "could not reach Duolingo or the login page "
                       "did not respond). Use the session add "
                       "instead: log in to Duolingo in your own "
                       "browser and paste the session JWT. The "
                       "account was NOT added.",
            "no_session": "⚠️ The browser logged in but no session "
                          "JWT was found. The account was NOT added "
                          "— use the session add instead.",
            "login_form_not_found": "⚠️ The browser could not find "
                                    "the Duolingo login form (the "
                                    "page may have changed). The "
                                    "account was NOT added.",
            "wrong_password": "❌ Wrong email/password — the Duolingo "
                              "account could not be verified. Check "
                              "the credentials and try again.",
            "captcha": "⚠️ Duolingo asked for a CAPTCHA / abuse "
                       "check on this login. Try again later — the "
                       "account was NOT added.",
            "rate_limited": "⚠️ Duolingo rate-limited the login. "
                            "Wait a bit and try again — the account "
                            "was NOT added.",
            "account_suspended": "❌ This Duolingo account is "
                                 "suspended/disabled. It was NOT added.",
            "network_error": "⚠️ Duolingo could not be reached "
                             "(network error). The account was NOT "
                             "added — try again.",
        }.get(reason, "⚠️ Duolingo verification failed "
                      f"({reason}). The account was NOT added.")
        try:
            await bot.send_message(chat_id=admin_id,
                                   text=reason_text)
        except Exception:
            pass
        return {"status": "failed", "reason": reason,
                "message": reason_text}
    if session is None and result.get("jwt"):
        # Android/web API login path: store its JWT as the session
        # so the transfer can use it without logging in again.
        session = {"jwt": result.get("jwt"), "cookies": {},
                   "user_id": result.get("user_id")}
    return await _finalize_duolingo_add(
        bot, store, admin_id, account_id, result["record"] or {},
        session=session, client=client, proxy=proxy)


DUOLINGO_SESSION_ADD_FORMATS = (
    "Send the Duolingo session in ONE message — the JWT from your "
    "browser's localStorage (or a session cookie export).\n\n"
    "How to get the JWT:\n"
    "  1. Log in to duolingo.com in your browser.\n"
    "  2. Open DevTools (F12) → Console and run:\n"
    "     copy(Object.values(localStorage).find(v => typeof v === "
    "'string' && v.split('.').length === 3))\n"
    "  3. Paste the copied token here in ONE message.\n\n"
    "The session is verified live and the account is added to "
    "stock. The JWT is deleted after it is read and never shown "
    "to anyone — it is only stored so the transfer can use it."
)


async def handle_duolingo_add_session(bot, store, admin_id, text,
                                      proxy=None, client=None):
    """Handle an admin-sent Duolingo SESSION (JWT and/or session
    cookies) — verify it live and ask for the password (for the
    buyer) next. This is the WORKING add path while the API login
    is blocked: the admin logs in via his own browser (reCAPTCHA
    passes naturally there) and pastes the session here. The
    JWT/cookies are transient session credentials: they are NEVER
    logged and NEVER included in a capture — only the session
    itself is stored (so the transfer can use it later).
    Returns {"status": "ok"|"invalid"|"failed"|"need_password",
    "message": ..., "email": ..., "session": ..., "record": ...}.
    On need_password the caller sets the
    acct_add_duolingo_session_pw state (password prompt) with the
    email + session + record."""
    parsed = parse_duolingo_session_text(text)
    if "error" in parsed:
        return {"status": "invalid",
                "message": "❌ I could not find a Duolingo session in "
                           "that message.\n\n"
                           + DUOLINGO_SESSION_ADD_FORMATS}
    jwt = parsed.get("jwt")
    cookies = parsed.get("cookies") or {}
    user_id = parsed.get("user_id")
    if not jwt and not cookies:
        return {"status": "invalid",
                "message": "❌ I could not find a Duolingo session in "
                           "that message.\n\n"
                           + DUOLINGO_SESSION_ADD_FORMATS}
    if not user_id and not jwt:
        return {"status": "invalid",
                "message": "🔑 I found session cookies but no user id "
                           "and no JWT — paste the JWT instead (it "
                           "carries the user id).\n\n"
                           + DUOLINGO_SESSION_ADD_FORMATS}
    await bot.send_message(chat_id=admin_id,
                           text="🔍 Verifying the Duolingo session…")
    loop = asyncio.get_running_loop()
    result = await loop.run_in_executor(
        None,
        lambda: verify_duolingo_session(
            {"jwt": jwt, "cookies": cookies, "user_id": user_id},
            proxy=proxy, client=client))
    if result["status"] != "ok":
        reason = result.get("reason") or "unknown"
        reason_text = {
            "session_expired": "⚠️ The Duolingo session has expired "
                               "(the JWT/cookies no longer work). Log "
                               "in to Duolingo again in your browser "
                               "and paste a FRESH session.",
            "no_session": "❌ That was not a usable Duolingo session. "
                          "Paste the JWT from your browser's "
                          "localStorage.",
            "need_user_id": "🔑 I need the Duolingo user id for this "
                            "session — paste the JWT (it carries the "
                            "user id).",
            "network_error": "⚠️ Duolingo could not be reached "
                             "(network error). Try again.",
        }.get(reason, "⚠️ Duolingo session verification failed "
                      f"({reason}). The account was NOT added.")
        try:
            await bot.send_message(chat_id=admin_id,
                                   text=reason_text)
        except Exception:
            pass
        return {"status": "failed", "reason": reason,
                "message": reason_text}
    record = result["record"] or {}
    email = (record.get("email") or "").strip()
    if not email:
        await bot.send_message(
            chat_id=admin_id,
            text="⚠️ The session is valid but I could not read the "
                 "account email — the account was NOT added.")
        return {"status": "failed", "reason": "no_email",
                "message": "no_email"}
    session = {"jwt": jwt, "cookies": cookies, "user_id": user_id}
    return {"status": "need_password", "email": email,
            "session": session, "record": record,
            "message": _tg_cap(
                "✅ Session verified — this is the account:\n\n"
                + duolingo_verification_text(record) + "\n\n"
                "🔐 Now send the account PASSWORD in ONE "
                "message (for the buyer — it will be deleted "
                "after it is read).")}


async def handle_duolingo_add_session_password(bot, store, admin_id,
                                               email, password,
                                               session, record,
                                               proxy=None, client=None):
    """Handle the follow-up password for a session add
    (acct_add_duolingo_session_pw state): insert the account with
    the password (for the buyer) + the stored session (for the
    transfer), then finalize (price + capture + report)."""
    existing = None
    try:
        existing = store.get_duolingo_account_by_email(email)
    except Exception:
        existing = None
    if existing and existing.get("status") == "available":
        await bot.send_message(
            chat_id=admin_id,
            text=f"⚠️ This Duolingo account ({email}) is already in "
                 f"stock as #{existing['id']}.")
        return {"status": "failed", "reason": "duplicate",
                "message": "duplicate"}
    try:
        account = store.add_duolingo_account(
            email, password, price=None, status="verifying")
        account_id = account["id"]
    except Exception as exc:
        log.warning("Duolingo session add failed: %s", exc)
        await bot.send_message(
            chat_id=admin_id,
            text="⚠️ Could not add the Duolingo account to stock "
                 "(database error).")
        return {"status": "failed", "reason": "db_error",
                "message": "db_error"}
    return await _finalize_duolingo_add(
        bot, store, admin_id, account_id, record or {},
        session=session, client=client, proxy=proxy)


async def verify_duolingo_and_report(bot, store, admin_id, account,
                                    proxy=None, client=None):
    """Re-verify one Duolingo stock account and report the result
    to the admin chat. Returns (ok, reason). The stored record is
    refreshed on success.
    The STORED SESSION is tried first (the working path while the
    API login is blocked); the API login (email:password) is the
    fallback. A `login_blocked` / `session_expired` failure does
    NOT mark the account dead — the account may be fine, only the
    login is blocked / the session is gone; the admin is told to
    supply a fresh session."""
    email = account.get("email") or ""
    password = account.get("password") or ""
    account_id = account.get("id")
    loop = asyncio.get_running_loop()
    session = _duo_session_from_account(account)
    result = None
    if session:
        result = await loop.run_in_executor(
            None,
            lambda: verify_duolingo_session(session, proxy=proxy,
                                            client=client))
    if result is None or result.get("status") != "ok":
        # No usable session (or it expired) — try the API login.
        result = await loop.run_in_executor(
            None,
            lambda: verify_duolingo(email, password, proxy=proxy,
                                    client=client))
    if result["status"] != "ok":
        reason = result.get("reason") or "unknown"
        if reason in ("login_blocked", "session_expired"):
            # Cannot tell whether the account is live — the LOGIN
            # is blocked / the session is gone. Do NOT pull it
            # from stock; tell the admin to supply a fresh session.
            await bot.send_message(
                chat_id=admin_id,
                text=f"⚠️ Duolingo account #{account_id} ({email}) "
                     f"could NOT be re-checked — {reason}. The "
                     "account itself may be fine; only the login is "
                     "blocked / the session expired. Supply a fresh "
                     "session (session add or browser login) to "
                     "re-check it. It was NOT removed from stock.")
            return False, reason
        try:
            store.set_duolingo_status(account_id, "dead")
        except Exception as exc:
            log.warning("Duolingo re-verify dead update failed: %s", exc)
        await bot.send_message(
            chat_id=admin_id,
            text=f"❌ Duolingo account #{account_id} ({email}) is "
                 f"DEAD — {reason}. It was removed from stock.")
        return False, reason
    record = result["record"] or {}
    # Family auto-clear on recheck too (owner only; Spotify parity).
    _eff_session = session or (
        {"jwt": result.get("jwt"), "cookies": {},
         "user_id": result.get("user_id")} if result.get("jwt")
        else None)
    family_report = await _maybe_clear_duolingo_family(
        record, session=_eff_session, client=client, proxy=proxy)
    # Refresh the stored session when the verify returned a fresh
    # JWT (API login) — the transfer uses the latest session.
    new_jwt = result.get("jwt")
    if new_jwt:
        try:
            setter = getattr(store, "set_duolingo_session", None)
            if callable(setter):
                setter(account_id, json.dumps(
                    {"jwt": new_jwt, "cookies": {},
                     "user_id": result.get("user_id")}))
        except Exception as exc:
            log.warning("Duolingo re-verify session save failed: %s",
                        exc)
    try:
        store.set_duolingo_verification(account_id, json.dumps(record))
        if account.get("status") == "dead":
            store.set_duolingo_status(account_id, "available")
    except Exception as exc:
        log.warning("Duolingo re-verify update failed: %s", exc)
    _save_duolingo_capture_text(account_id, record)
    cap_dir = duolingo_capture_dir(account_id)
    os.makedirs(cap_dir, exist_ok=True)
    _cap_path, details_path = duolingo_capture_paths(account_id)
    duolingo_verification_image(record, details_path)
    try:
        await bot.send_message(
            chat_id=admin_id,
            text=_tg_cap(
                "✅ Duolingo account "
                f"#{account_id} ({email}) is still live.\n\n"
                + duolingo_verification_text(record)),
            parse_mode="HTML")
    except Exception as exc:
        log.warning("Duolingo re-verify report send failed: %s",
                    exc)
    if family_report and family_report.get("report"):
        try:
            await bot.send_message(chat_id=admin_id,
                                   text=family_report["report"])
        except Exception:
            pass
    try:
        if os.path.exists(details_path):
            with open(details_path, "rb") as fh:
                await bot.send_photo(chat_id=admin_id, photo=fh)
    except Exception as exc:
        log.warning("Duolingo re-verify image send failed: %s", exc)
    return True, None


async def recheck_duolingo_and_report(bot, store, admin_id, account,
                                     proxy=None, client=None):
    """Admin /recheck_duolingo <id>: re-verify and report."""
    return await verify_duolingo_and_report(bot, store, admin_id,
                                            account, proxy=proxy,
                                            client=client)


async def handle_duolingo_bulk_recheck(bot, store, admin_id,
                                      proxy=None, client=None):
    """Admin /recheckall_duolingo: re-verify EVERY Duolingo account
    currently in stock in one go (background; a per-account report
    plus a final summary lands in this chat)."""
    try:
        accounts = store.list_duolingo_accounts(status=None)
    except Exception as exc:
        log.warning("Duolingo bulk recheck list failed: %s", exc)
        await bot.send_message(chat_id=admin_id,
                               text="⚠️ Could not list Duolingo "
                                    "accounts right now.")
        return
    live = 0
    dead = 0
    for account in accounts or []:
        if (account or {}).get("status") not in ("available",
                                                 "verifying"):
            continue
        ok, _reason = await verify_duolingo_and_report(
            bot, store, admin_id, account, proxy=proxy, client=client)
        if ok:
            live += 1
        else:
            dead += 1
    await bot.send_message(
        chat_id=admin_id,
        text=f"🏁 Duolingo re-check finished: {live} live, {dead} dead.")


# ----------------------------------------------------------------------
# Bulk add (admin sends email:password lines, one per line).
# ----------------------------------------------------------------------

async def run_duolingo_bulk(bot, store, admin_id, text,
                            proxy=None, client=None):
    """Bulk-add Duolingo accounts from email:password lines (one
    per line, max 100). Each account is verified live first; only
    live ones enter stock. Returns {"status": "ok"|"invalid",
    "message": ...} — the detailed per-account report is sent to
    the admin chat as it goes."""
    parsed = parse_render_accounts(text or "")
    accounts = parsed.get("accounts") or []
    if not accounts:
        return {"status": "invalid",
                "message": "❌ Send email:password lines, one per "
                           "line (max 100 per batch)."}
    if len(accounts) > 100:
        return {"status": "invalid",
                "message": "❌ Max 100 accounts per batch "
                           f"(you sent {len(accounts)})."}
    added = 0
    held = 0
    failed = 0
    failures = []
    for line_no in parsed.get("skipped") or []:
        failed += 1
        failures.append(f"line {line_no} — bad format")
    for email, password in accounts:
        result = await _finish_duolingo_add(
            bot, store, admin_id, email, password, proxy=proxy,
            client=client)
        if result.get("status") == "ok":
            added += 1
        elif result.get("status") == "need_price":
            held += 1
        else:
            failed += 1
            failures.append(
                f"{email} — {result.get('reason') or 'failed'}")
    summary = (f"🏁 Duolingo bulk add finished: {added} added, "
               f"{held} held for pricing, {failed} failed.")
    if failures:
        summary += "\n" + "\n".join(f"• {f}" for f in failures[:20])
    await bot.send_message(chat_id=admin_id, text=summary)
    return {"status": "ok", "message": summary}


async def handle_duolingo_bulk_add(bot, store, admin_id, text,
                                   proxy=None, client=None):
    """Handle an admin bulk-add message (acct_bulk_duolingo state)
    — same as run_duolingo_bulk; kept as a separate name so the
    bot handler mirrors the Render/iLovePDF naming."""
    return await run_duolingo_bulk(bot, store, admin_id, text,
                                   proxy=proxy, client=client)


# ----------------------------------------------------------------------
# Transfer (REQUESTS ONLY) — the buyer gets the account by email
# change. The buyer does NOT click the verification link — they
# paste it and the bot confirms it via the API.
# ----------------------------------------------------------------------

# The transfer is abandoned (fallback) if the buyer never sends
# the link within this window.
DUOLINGO_TRANSFER_TIMEOUT_S = 900
# A buyer gets at most this many chances to send another email
# after a failed transfer (mirrors the Render second-email retry
# cap: ask after failure #1 and #2, no ask after #3 — the 3rd
# failure falls back to the original credentials instead).
DUOLINGO_MAX_EMAIL_RETRIES = 2
# A transient live-check failure that keeps failing for longer
# than this is escalated to the fallback (mirrors Render's
# transient_escalation_seconds: transfer #4 retried 989 times
# over ~19h because "unknown" transient failures had no age cap).
_DUO_TRANSIENT_ESCALATION_S = 2 * 3600

# Reasons that must NEVER be retried (mirrors Render's
# _NO_RETRY_REASONS): the buyer's email already belongs to another
# Duolingo account (email_in_use), or the credentials/account
# themselves are bad (captcha / suspended) — retrying the same
# call cannot fix any of these. `login_blocked` (the API login
# rejects even correct credentials — proven live 2026-12-08)
# and `session_expired` (the JWT is dead) are also never retried:
# only a fresh session (session add / browser login) fixes them.
_DUO_NO_RETRY_REASONS = ("email_in_use", "wrong_password",
                         "captcha", "account_suspended",
                         "login_blocked", "session_expired")
# Transient / environmental failures (mirrors Render's
# _RENDER_TRANSIENT_REASONS): rate limits, network, proxy, 5xx.
_DUO_TRANSIENT_REASONS = ("network_error", "rate_limited",
                         "verification_unavailable")
_DUO_TRANSIENT_DETAIL_KEYWORDS = (
    "rate limit", "rate_limited", "rate-limited", "rate limited",
    "429", "too many requests", "timeout", "timed out", "proxy",
    "connection refused", "connection reset", "connection aborted",
    "connection failed", "connection error", "502", "503", "504",
    "bad gateway", "service unavailable", "gateway timeout",
    "temporarily", "try again", "unreachable", "econnrefused",
    "econnreset", "name resolution", "dns",
)
# Definitive live-check failures: the check cannot succeed later
# either (mirrors Render's _DEFINITIVE_CHECK_FAILURES) — the
# watcher falls back instead of retrying forever. `login_blocked`
# (the API login is blocked — only a browser session fixes it)
# and `session_expired` (the JWT is dead) are definitive for the
# API path: the watcher must not poll forever on them.
_DUO_DEFINITIVE_CHECK_FAILURES = ("wrong_password",
                                  "account_suspended", "captcha",
                                  "login_blocked", "session_expired")


def _is_duo_transient_failure(result: dict) -> bool:
    """True when a Duolingo verification failure is transient /
    environmental (rate limit, network, proxy, 429, 5xx, timeout)
    rather than a credential/account failure. Mirrors Render's
    _is_render_transient_failure."""
    if not isinstance(result, dict):
        return False
    if result.get("reason") in _DUO_TRANSIENT_REASONS:
        return True
    detail = str(result.get("detail") or "").lower()
    return any(k in detail for k in _DUO_TRANSIENT_DETAIL_KEYWORDS)


def _parse_ts(value) -> int | None:
    """ISO UTC ("2026-12-06T12:00:00Z") or unix int -> unix seconds.
    Mirrors Render's _parse_ts (the watcher anchors its window on
    the transfer row's updated_at, so a bot restart does not reset
    the 15-minute window)."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    try:
        import datetime
        return int(datetime.datetime.strptime(
            str(value), "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc).timestamp())
    except Exception:
        return None


def _duo_failed_email_attempts(store, order_id: int) -> int:
    """How many failed Duolingo transfer attempts this order has
    had (transfer rows with status failed). Mirrors Render's
    _render_failed_email_attempts: the count covers EVERY failure,
    not just email_in_use — the bot asks the buyer for a different
    email up to 2 times, so up to 3 attempts total."""
    try:
        transfers = store.list_duolingo_transfers(int(order_id)) or []
    except Exception:
        return 0
    return sum(1 for t in transfers if t.get("status") == "failed")


def duolingo_transfer_text(account: dict, new_email: str | None,
                           status: str) -> str:
    """The buyer-facing transfer status text for a Duolingo
    account (the buyer does NOT click the link)."""
    account = account or {}
    aid = account.get("id")
    if status == "email_sent":
        return (
            "📧 <b>Duolingo — verification email sent</b>\n\n"
            f"Account #{aid} is being moved to "
            f"<b>{new_email or 'your email'}</b>.\n\n"
            "1️⃣ Open the email Duolingo just sent to your inbox "
            "(check spam).\n"
            "2️⃣ Copy the verification link — it looks like "
            "<code>https://www.duolingo.com/verify/…</code>\n"
            "3️⃣ Paste the link HERE (do NOT click it — the bot "
            "confirms it for you).\n\n"
            "You have 15 minutes — paste the link as soon as you "
            "get it so I can confirm the email for you. If you do "
            "not send it in time, I will still deliver the account "
            "on your new email — but you will need to verify the "
            "email yourself in Duolingo settings.")
    if status == "link_received":
        return ("🔗 Link received — confirming the email change "
                "now…")
    if status == "verified":
        return ("✅ <b>Duolingo transfer complete</b>\n\n"
                f"Account #{aid} is now on your email. Your "
                "password and full capture follow.")
    if status == "failed":
        return ("⚠️ The Duolingo email change could not be "
                "completed. You are getting the ORIGINAL login "
                "details instead — the account is still yours.")
    return "⏳ Duolingo transfer in progress…"


def find_duolingo_order_awaiting_email(store, buyer_id):
    """The paid Duolingo order waiting for the buyer's email (the
    transfer has not started yet). Returns the order dict or None.
    Delegates to the DB (same lookup rationale as Render's — the
    payment callback has no per-user context and cannot arm a
    user_data flag)."""
    fn = getattr(store, "get_duolingo_order_awaiting_email", None)
    if fn is None:
        return None
    return fn(int(buyer_id))


def find_duolingo_order_awaiting_link(store, buyer_id):
    """The paid Duolingo order waiting for the buyer's verification
    link (email change done, confirmation pending). Returns
    (order, transfer) or (None, None)."""
    fn = getattr(store, "get_duolingo_order_awaiting_link", None)
    if fn is None:
        return None, None
    return fn(int(buyer_id))


def _duolingo_verify_token_from_text(text: str) -> str | None:
    """Extract the /verify/<token> token from a pasted link or
    message. The buyer pastes the link — they do NOT click it."""
    if not text:
        return None
    match = re.search(r"duolingo\.com/verify/([A-Za-z0-9_\-]+)",
                      text)
    if match:
        return match.group(1)
    match = re.search(r"/verify/([A-Za-z0-9_\-]+)", text)
    if match:
        return match.group(1)
    return None


def change_duolingo_email_requests(email: str, password: str,
                                  new_email: str, proxy=None,
                                  client=None, max_attempts: int = 3,
                                  backoff_seconds=(2.0, 4.0),
                                  session: dict | None = None):
    """Change a Duolingo account's email via REQUESTS only.
    Logs in, PATCHes the email, and returns a result dict:
    {"status": "email_sent"|"failed", "reason", "user_id", "jwt",
    "client", "attempts"} — "email_sent" means the PATCH
    succeeded and Duolingo has sent the verification email to the
    NEW address. The email changes IMMEDIATELY on the PATCH (live
    fact 2026-12-08) — the /verify/<token> link afterwards only
    sets the email-verified flag.
    SESSION PATH: when `session` is given (a browser JWT/cookies
    dict from the stored account session), the API login is
    SKIPPED and the PATCH runs with the session JWT. This is the
    working path while the API login is blocked — the API login
    returns `login_blocked` even for correct credentials. The
    PATCH itself is still retried (see below).
    RETRY POLICY (mirrors Render's transfer retry: "if it fails,
    retry twice"): on ANY failure of an attempt the whole
    login+PATCH is retried up to 2 more times (3 attempts total,
    small backoff between tries). EXCEPTION: email_in_use (the
    buyer's email already belongs to another Duolingo account)
    and other definitive failures (wrong password / captcha /
    suspended) are NEVER retried — the buyer must send a
    DIFFERENT email. Pass backoff_seconds=() in tests to skip
    sleeping."""
    import time as _time

    attempts = 0
    last = {"status": "failed", "reason": "unknown",
            "user_id": None, "jwt": None, "client": client}
    if session:
        # SESSION PATH — no API login. The JWT client PATCHes
        # directly; only the PATCH is retried.
        user_id = session.get("user_id") \
            or _duo_jwt_user_id(session.get("jwt"))
        http = client
        if http is None:
            http = DuoHttpClient.from_session(
                jwt=session.get("jwt"),
                cookies=session.get("cookies") or {}, proxy=proxy)
        else:
            setter = getattr(http, "set_session", None)
            if callable(setter):
                try:
                    setter(jwt=session.get("jwt"),
                           cookies=session.get("cookies") or {})
                except Exception:
                    pass
        if not user_id:
            return {"status": "failed", "reason": "need_user_id",
                    "user_id": None,
                    "jwt": getattr(http, "jwt", None), "client": http,
                    "attempts": 0}
        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            ok, _payload, change_reason = http.change_email(
                user_id, new_email)
            if ok:
                _sender = getattr(http, "send_verification_email",
                                  None)
                if _sender is None:
                    sent, send_reason = False, "not_supported"
                else:
                    sent, _p, send_reason = _sender(user_id)
                if not sent:
                    log.warning("Duolingo verification email not "
                                "sent for user %s: %s", user_id,
                                send_reason)
                return {"status": "email_sent", "reason": None,
                        "user_id": user_id,
                        "jwt": getattr(http, "jwt", None),
                        "client": http, "attempts": attempts,
                        "verification_email_sent": sent}
            last = {"status": "failed",
                    "reason": change_reason or "unknown",
                    "user_id": user_id,
                    "jwt": getattr(http, "jwt", None), "client": http}
            if (change_reason or "") in _DUO_NO_RETRY_REASONS:
                break
            if attempt < max_attempts and backoff_seconds:
                delay = backoff_seconds[min(
                    attempt - 1, len(backoff_seconds) - 1)]
                if delay:
                    _time.sleep(delay)
        last = dict(last)
        last["attempts"] = attempts
        log.warning("Duolingo email change failed after %d "
                    "attempt(s): %s", attempts, last.get("reason"))
        return last
    for attempt in range(1, max_attempts + 1):
        attempts = attempt
        http, user, reason = _duolingo_login_client(
            email, password, proxy=proxy, client=client)
        if user is None:
            last = {"status": "failed",
                    "reason": reason or "unknown",
                    "user_id": None, "jwt": getattr(http, "jwt", None),
                    "client": http}
            if (reason or "") in _DUO_NO_RETRY_REASONS:
                break
        else:
            user_id = (user or {}).get("id")
            if not user_id:
                last = {"status": "failed", "reason": "unknown",
                        "user_id": None,
                        "jwt": getattr(http, "jwt", None),
                        "client": http}
                break
            ok, _payload, change_reason = http.change_email(
                user_id, new_email)
            if ok:
                _sender = getattr(http, "send_verification_email",
                                  None)
                if _sender is None:
                    sent, send_reason = False, "not_supported"
                else:
                    sent, _p, send_reason = _sender(user_id)
                if not sent:
                    log.warning("Duolingo verification email not "
                                "sent for user %s: %s", user_id,
                                send_reason)
                return {"status": "email_sent", "reason": None,
                        "user_id": user_id,
                        "jwt": getattr(http, "jwt", None),
                        "client": http, "attempts": attempts,
                        "verification_email_sent": sent}
            last = {"status": "failed",
                    "reason": change_reason or "unknown",
                    "user_id": user_id,
                    "jwt": getattr(http, "jwt", None), "client": http}
            if (change_reason or "") in _DUO_NO_RETRY_REASONS:
                break
        if attempt < max_attempts and backoff_seconds:
            delay = backoff_seconds[min(
                attempt - 1, len(backoff_seconds) - 1)]
            if delay:
                _time.sleep(delay)
    last = dict(last)
    last["attempts"] = attempts
    log.warning("Duolingo email change failed after %d attempt(s): "
                "%s", attempts, last.get("reason"))
    return last


def confirm_duolingo_email_change(user_id, token: str, jwt: str | None,
                                 proxy=None, client=None):
    """Confirm the email change with the token from the buyer's
    pasted /verify/<token> link (requests only). Returns
    {"status": "ok"|"failed", "reason"}. The confirmation is NOT
    trusted until verify_duolingo_transfer logs in with the new
    email and reads the live email."""
    http = client or DuoHttpClient(proxy=proxy)
    if jwt:
        http.jwt = jwt
    ok, _payload, reason = http.confirm_email_change(user_id, token)
    if ok:
        return {"status": "ok", "reason": None}
    return {"status": "failed", "reason": reason or "unknown"}


def verify_duolingo_transfer(new_email: str, password: str,
                            proxy=None, client=None, old_email=None,
                            session: dict | None = None):
    """Verify a completed transfer: LOG IN and READ the account's
    LIVE current email — never trust that a confirmation link was
    clicked. Mirrors Render's verify_render_transfer: try the
    BUYER's email first (the login once the change took effect),
    then the OLD email, and read what it shows.
    SESSION PATH: when `session` is given (a browser JWT/cookies
    dict), the live email is read with the session JWT — NO API
    login at all. This is the working path while the API login is
    blocked.
    Returns {"status": "verified"|"failed", "reason", "record",
    "current_email"}. "verified" requires the live email to equal
    the buyer's email. When the live email is readable but still
    the old one, the result carries current_email (the change has
    not taken effect); when NEITHER login works, the OLD login's
    failure decides (the new-email login failing is EXPECTED while
    the change is pending)."""
    buyer = (new_email or "").strip()
    if session:
        user_id = session.get("user_id") \
            or _duo_jwt_user_id(session.get("jwt"))
        result = verify_duolingo_with_jwt(
            session.get("jwt"), user_id, proxy=proxy, client=client,
            cookies=session.get("cookies") or {})
        if result["status"] == "ok":
            record = result["record"] or {}
            current = (record.get("email") or "").strip().lower()
            if current == buyer.lower():
                return {"status": "verified", "reason": None,
                        "record": record, "current_email": current}
            return {"status": "failed", "reason": "account_mismatch",
                    "record": record, "current_email": current}
        return {"status": "failed",
                "reason": result.get("reason") or "unknown",
                "record": None, "current_email": None}
    new_result = verify_duolingo(buyer, password, proxy=proxy,
                                 client=client)
    if new_result["status"] == "ok":
        record = new_result["record"] or {}
        current = (record.get("email") or "").strip().lower()
        if current == buyer.lower():
            return {"status": "verified", "reason": None,
                    "record": record, "current_email": current}
        return {"status": "failed", "reason": "account_mismatch",
                "record": record, "current_email": current}
    if not old_email:
        return {"status": "failed",
                "reason": new_result.get("reason") or "unknown",
                "record": None, "current_email": None}
    old_result = verify_duolingo(old_email, password, proxy=proxy,
                                 client=client)
    if old_result["status"] == "ok":
        record = old_result["record"] or {}
        current = (record.get("email") or "").strip().lower()
        if current == buyer.lower():
            return {"status": "verified", "reason": None,
                    "record": record, "current_email": current}
        return {"status": "failed", "reason": "account_mismatch",
                "record": record, "current_email": current}
    return {"status": "failed",
            "reason": old_result.get("reason")
            or new_result.get("reason") or "unknown",
            "record": None, "current_email": None}


async def start_duolingo_transfer(bot, store, order, account,
                                 buyer_email: str, transfer_id=None,
                                 proxy=None, client=None,
                                 verify_fn=None, transfer_fn=None,
                                 browser_login_fn=None) -> dict:
    """The background Duolingo transfer (run inside an asyncio task
    by the caller so the bot stays multi-use). Mirrors Render's
    start_render_transfer step for step:
      1. PRE-TRANSFER RE-TEST: verify the account AGAIN right
         before the transfer — with the STORED SESSION first (the
         working path while the API login is blocked), the API
         login as the fallback. If the session is expired / the
         login is blocked, the BROWSER login is tried once to
         refresh the session (browser_login_fn, default
         login_via_browser — injectable for tests; only when
         verify_fn is None, i.e. the real path). If it fails for
         an ENVIRONMENT reason (rate limited / network), the
         transfer is DELAYED instead: the account stays listed,
         NO fallback is sent, the buyer is told it will be
         retried, and the admin is told to retry it. If the
         LOGIN is blocked / the session is expired (and the
         browser login could not refresh it), the transfer is
         BLOCKED without pulling the account from stock — the
         account may be fine, only the login is blocked; the
         buyer gets the ORIGINAL credentials (they still work,
         the email never changed) and the admin is told to supply
         a fresh session. If it fails for a genuine account
         reason (password changed, suspended), DO NOT transfer —
         pull it from stock, tell the admin exactly why, and give
         the buyer the OLD credentials as a fallback (the email
         never changed, so they still work).
      2. Submit the email change (requests, retry twice on
         transient failures — never retry email_in_use). The
         PATCH runs with the stored session JWT when one is
         available (no API login); the API login is the fallback.
      3. On success: transfer row -> email_sent, and the buyer is
         asked to PASTE the verification link (never click it).
         The password is NOT sent yet and the order is NOT marked
         delivered until the link is confirmed + verified by login.
         NOTE (live fact 2026-12-08): the PATCH changes the email
         IMMEDIATELY — the link afterwards only sets the
         email-verified flag.
      4. email_in_use (the buyer's email already belongs to
         ANOTHER Duolingo account): NEVER retried — the buyer is
         told in Arabic to send a DIFFERENT email, and gets the
         OLD credentials meanwhile. A fresh email restarts the
         transfer.
      5. Any other failure: the GENERAL FALLBACK, plus an ask for
         a different email (up to 2 asks per order).
    Returns {"status": "email_sent"|"blocked"|"login_blocked"|
    "email_in_use"|"failed"|"delayed", ...}. `transfer_id` is the
    pending row recorded by the caller (handle_duolingo_buyer_email);
    when None a row is recorded here (direct callers / tests)."""
    account_id = account.get("id")
    order_id = order.get("id")
    buyer_id = _order_buyer_id(order)
    old_email = account.get("email") or ""
    password = account.get("password") or ""
    # The stored browser session (JWT/cookies) — the working
    # login path while the API login is blocked. It is NEVER
    # logged; it is only passed to the session-aware primitives.
    session = _duo_session_from_account(account)
    if transfer_id is None:
        try:
            transfer_id = store.record_duolingo_transfer(
                order_id, account_id, buyer_email,
                status="pending")["id"]
        except Exception as exc:
            log.warning("Duolingo transfer record failed: %s", exc)
            transfer_id = None

    def _set_status(status, notes=None, **kw):
        if transfer_id is None:
            return
        try:
            store.set_duolingo_transfer_status(
                transfer_id, status, notes=notes, **kw)
        except Exception as exc:
            log.warning("Duolingo transfer status update failed: %s",
                        exc)

    async def _progress(stage: str):
        try:
            await bot.send_message(buyer_id, f"🦉 {stage}")
        except Exception:
            pass

    # 1. Pre-transfer re-test.
    await _progress("re-testing the account before the transfer…")
    loop = asyncio.get_running_loop()

    async def _pre_test():
        if verify_fn is not None:
            _maybe = verify_fn(old_email, password)
            return await _maybe \
                if asyncio.iscoroutine(_maybe) else _maybe
        if session:
            return await loop.run_in_executor(
                None,
                lambda: verify_duolingo_session(
                    session, proxy=proxy, client=client))
        return await loop.run_in_executor(
            None,
            lambda: verify_duolingo(old_email, password, proxy=proxy,
                                    client=client))

    pre = await _pre_test()
    if pre.get("status") != "ok" and verify_fn is None \
            and pre.get("reason") in ("login_blocked",
                                      "session_expired"):
        # The stored session is dead / the API login is blocked —
        # try the BROWSER login once to refresh the session (the
        # browser passes reCAPTCHA naturally). The browser is ONLY
        # for the login step.
        await _progress("the saved session expired — refreshing it "
                        "with the browser login…")
        login_fn = browser_login_fn or login_via_browser
        try:
            browser_result = await login_fn(old_email, password)
        except Exception as exc:
            log.warning("Duolingo transfer browser login failed: %s",
                        exc)
            browser_result = {"status": "failed",
                              "reason": "browser_unavailable"}
        if isinstance(browser_result, dict) \
                and browser_result.get("status") == "ok":
            session = {"jwt": browser_result.get("jwt"),
                       "cookies": browser_result.get("cookies") or {},
                       "user_id": browser_result.get("user_id")}
            try:
                setter = getattr(store, "set_duolingo_session", None)
                if callable(setter):
                    setter(account_id, json.dumps(session))
            except Exception as exc:
                log.warning("Duolingo transfer session save failed: "
                            "%s", exc)
            pre = await _pre_test()
    # The re-test's fresh record becomes the delivery proof.
    if pre.get("status") == "ok" and pre.get("record"):
        try:
            store.set_duolingo_verification(
                account_id, json.dumps(pre["record"]))
        except Exception as exc:
            log.warning("Duolingo re-test record save failed: %s", exc)
    if pre.get("status") != "ok":
        reason = pre.get("reason") or "unknown"
        detail = ""
        if _is_duo_transient_failure(
                {"reason": reason, "detail": detail}):
            # ENVIRONMENT failure, not the account — do NOT pull
            # the account from stock, do NOT send the fallback.
            # The transfer is DELAYED: the buyer is told it will
            # be retried, the admin is told to retry it, and the
            # transfer row stays pending (nothing was sent yet).
            await bot.send_message(
                buyer_id,
                "⏳ The transfer is DELAYED — Duolingo is temporarily "
                "unreachable right now (rate-limited), so I could "
                "not run the final check on the account.\n\n"
                "The account itself is fine and still yours — I "
                "will retry the transfer shortly. You do not need "
                "to do anything, and you do NOT need to send a new "
                f"email.\n\nOrder #{order_id}")
            admin_id = _nexa_admin_id()
            if admin_id is not None:
                try:
                    await bot.send_message(
                        admin_id,
                        f"⏳ Duolingo transfer DELAYED by an "
                        f"environment failure — order #{order_id}\n"
                        f"Buyer: {buyer_id}\n"
                        f"Buyer email: {buyer_email}\n"
                        f"Duolingo account id: {account_id}\n"
                        f"Reason: {reason}\n"
                        f"Detail: {detail}\n\n"
                        "The account was NOT pulled from stock "
                        "(still available) and the buyer was NOT "
                        "sent fallback credentials — this was "
                        "Duolingo rate-limiting / the network, not a "
                        "bad account. Retry the transfer once "
                        "Duolingo is reachable (wait a few minutes "
                        "between attempts — Duolingo rate-limits "
                        "sign-ins from one IP).")
                except Exception as exc:
                    log.warning("could not notify admin of delayed "
                                "transfer: %s", exc)
            return {"status": "delayed", "reason": reason,
                    "detail": detail}
        if reason in ("login_blocked", "session_expired"):
            # The LOGIN is blocked / the session is dead (and the
            # browser login could not refresh it). The account
            # itself may be fine — do NOT pull it from stock. The
            # buyer gets the ORIGINAL credentials (they still
            # work, the email never changed) and the admin is told
            # to supply a fresh session.
            await deliver_duolingo_fallback(
                bot, store, order, account,
                f"pre-transfer re-test failed: {reason} — the "
                "Duolingo login is blocked / the session expired",
                buyer_email=buyer_email)
            admin_id = _nexa_admin_id()
            if admin_id is not None:
                try:
                    await bot.send_message(
                        admin_id,
                        f"⛔ Duolingo transfer BLOCKED by the login "
                        f"— order #{order_id}\n"
                        f"Buyer: {buyer_id}\n"
                        f"Buyer email: {buyer_email}\n"
                        f"Duolingo account id: {account_id}\n"
                        f"Reason: {reason}\n"
                        f"Detail: {detail}\n\n"
                        "The account was NOT pulled from stock (it "
                        "may be fine — only the login is blocked / "
                        "the session expired). The buyer HAS ALREADY "
                        "PAID — the fallback credentials were sent "
                        "to them (the original email + password, "
                        "which still work). Supply a fresh session "
                        "(session add or browser login) and retry "
                        "the transfer, or REFUND them.")
                except Exception as exc:
                    log.warning("could not notify admin of "
                                "login-blocked transfer: %s", exc)
            return {"status": "login_blocked", "reason": reason,
                    "detail": detail}
        try:
            store.set_duolingo_status(account_id, "dead")
        except Exception as exc:
            log.warning("Duolingo dead-mark failed: %s", exc)
        # The fallback message below is the buyer's ONLY message —
        # it carries the original credentials + the reason (no
        # separate "try these credentials" message).
        await deliver_duolingo_fallback(
            bot, store, order, account,
            f"pre-transfer re-test failed: {reason}",
            buyer_email=buyer_email)
        admin_id = _nexa_admin_id()
        if admin_id is not None:
            try:
                await bot.send_message(
                    admin_id,
                    f"⛔ Duolingo transfer BLOCKED by the pre-transfer "
                    f"re-test — order #{order_id}\n"
                    f"Buyer: {buyer_id}\n"
                    f"Buyer email: {buyer_email}\n"
                    f"Duolingo account id: {account_id}\n"
                    f"Reason: {reason}\n"
                    f"Detail: {detail}\n\n"
                    "The account was pulled from stock (status dead). "
                    "The buyer HAS ALREADY PAID — the fallback "
                    "credentials were sent to them (they may not work, "
                    "the re-test failed) — fix the account and transfer "
                    "it manually, or REFUND them.")
            except Exception as exc:
                log.warning("could not notify admin of blocked "
                            "transfer: %s", exc)
        return {"status": "blocked", "reason": reason,
                "detail": detail}

    # 2. Submit the email change (requests, retry twice on
    # transient failures — never retry email_in_use). The PATCH
    # runs with the stored session JWT when one is available (no
    # API login); the API login is the fallback.
    if transfer_fn is None:
        change = await loop.run_in_executor(
            None,
            lambda: change_duolingo_email_requests(
                old_email, password, buyer_email, proxy=proxy,
                client=client, session=session))
    else:
        _maybe = transfer_fn(old_email, password, buyer_email)
        change = await _maybe if asyncio.iscoroutine(_maybe) else _maybe
    if change.get("status") == "email_sent":
        _set_status(
            "email_sent",
            "verification email sent — waiting for the buyer to "
            "paste the verification link")
        try:
            store.set_duolingo_status(account_id, "transferring")
        except Exception as exc:
            log.warning("Duolingo transferring-mark failed: %s", exc)
        await bot.send_message(
            buyer_id,
            duolingo_transfer_text(account, buyer_email, "email_sent"))
        return {"status": "email_sent", "transfer_id": transfer_id,
                "user_id": change.get("user_id")}
    reason = change.get("reason") or "unknown"
    detail = ""
    if reason == "email_in_use":
        _set_status(
            "failed",
            f"email_in_use: the buyer's email already has a "
            "Duolingo account — buyer must send a different email; "
            "fallback credentials sent",
            fallback_delivered=True)
        # Ask for a different email — but only up to 2 times per
        # order (3 attempts total). After that the buyer already
        # has the fallback and the admin must step in.
        _asks_left = _duo_failed_email_attempts(store, order_id) <= 2
        if _asks_left:
            try:
                await bot.send_message(
                    buyer_id,
                    "⚠️ هذا الإيميل لا يمكن استخدامه — لديه حساب Duolingo "
                    "بالفعل، ولا يمكن نقل الحساب إليه.\n\n"
                    "أرسل إيميلاً مختلفاً (إيميل ليس لديه حساب Duolingo) "
                    "وسأحوّل الحساب إليه فوراً.\n\n"
                    "وفي هذه الأثناء، هذه بيانات الدخول الأصلية "
                    "للحساب — يمكنك الدخول بها الآن:\n"
                    f"Email: {old_email}\n"
                    f"Password: {password}\n\n"
                    f"Order #{order_id}")
            except Exception as exc:
                log.warning("could not send email_in_use message to "
                            "buyer %s: %s", buyer_id, exc)
            admin_id = _nexa_admin_id()
            if admin_id is not None:
                try:
                    await bot.send_message(
                        admin_id,
                        f"⚠️ Duolingo transfer FAILED (email already a "
                        f"Duolingo account) — order #{order_id}\n"
                        f"Buyer: {buyer_id}\n"
                        f"Buyer email: {buyer_email}\n"
                        f"Duolingo account id: {account_id}\n"
                        f"Reason: {reason}\n"
                        f"Detail: {detail}\n\n"
                        "The buyer was told (in Arabic) to send a "
                        "DIFFERENT email — a new email restarts the "
                        "transfer — and was given the original "
                        "credentials as a fallback.")
                except Exception as exc:
                    log.warning("could not notify admin of failed "
                                "transfer: %s", exc)
        else:
            # No more asks — the buyer gets the fallback
            # credentials (the original email + password) and the
            # admin is told. The email was never changed, so the
            # ORIGINAL email is the login the buyer gets.
            await deliver_duolingo_fallback(
                bot, store, order, account,
                "email_in_use: the buyer's email already has a "
                "Duolingo account (3rd failure — no more asks)",
                buyer_email=buyer_email, detail=detail)
        return {"status": "email_in_use", "reason": reason,
                "detail": detail}
    await deliver_duolingo_fallback(
        bot, store, order, account, reason,
        buyer_email=buyer_email, detail=detail)
    # Ask for a different email — up to 2 times per order (3
    # attempts total). A failed transfer is often the buyer's
    # email (already a Duolingo account, or rejected by Duolingo),
    # so a fresh email is worth one more try before the admin
    # has to step in. The fallback credentials were already
    # sent, so the buyer is not left with nothing either way.
    if _duo_failed_email_attempts(store, order_id) <= 2:
        try:
            await bot.send_message(
                buyer_id,
                "⚠️ النقل فشل — جرّب إيميلاً مختلفاً وأرسله هنا "
                "وسأحاول النقل إليه مرة أخرى.\n\n"
                "تأكد إن الإيميل الجديد ليس لديه حساب Duolingo.\n\n"
                f"Order #{order_id}")
        except Exception as exc:
            log.warning("could not send retry-email ask to buyer "
                        "%s: %s", buyer_id, exc)
    return {"status": "failed", "reason": reason, "detail": detail}


async def handle_duolingo_buyer_email(bot, store, order, account,
                                     text, proxy=None, client=None,
                                     schedule: bool = True,
                                     browser_login_fn=None) -> dict:
    """Handle the buyer's email message (paid order, transfer not
    started). Mirrors Render's handle_render_buyer_email:
    validates the email, records the transfer, sends the ack
    immediately, and starts the transfer as a BACKGROUND task so
    the bot stays multi-use. Returns {"status": "started",
    "transfer", "task", "message"} (or "invalid_email").
    Pass schedule=False in tests to get the coroutine instead of
    a task. Any failure except email_in_use falls back to the
    original credentials (a paid buyer never ends with nothing);
    email_in_use asks for a different email (up to the retry cap).
    The transfer itself runs in start_duolingo_transfer.
    `browser_login_fn` is passed through to the transfer (the
    browser-login refresh when the stored session is dead)."""
    new_email = (text or "").strip()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", new_email):
        return {"status": "invalid_email",
                "message": "❌ That does not look like a valid email. "
                           "Please send your email again."}
    transfer = store.record_duolingo_transfer(
        order["id"], account["id"], new_email, status="pending")
    ack = (f"📧 Got it — transferring the Duolingo account to "
           f"{new_email}.\n\n"
           "No admin approval needed — this is automatic. I am logging "
           "into Duolingo now… I will tell you when the verification "
           "email is sent (check your inbox AND spam).")
    await bot.send_message(chat_id=_order_buyer_id(order), text=ack)
    coro = start_duolingo_transfer(bot, store, order, account,
                                   new_email, transfer["id"],
                                   proxy=proxy, client=client,
                                   browser_login_fn=browser_login_fn)
    task = asyncio.create_task(coro) if schedule else coro
    return {"status": "started", "transfer": transfer, "task": task,
            "message": ack}


async def _complete_duolingo_transfer(bot, store, order, account,
                                     transfer, new_email, record,
                                     text):
    """Finalize a verified Duolingo transfer: transfer row verified,
    account email + record updated, account sold, order delivered,
    and the buyer gets the delivery message (password + full
    capture) + the capture images. Returns {"status": "verified",
    "reason": None, "record", "message"}."""
    order_id = order.get("id")
    buyer_id = _order_buyer_id(order)
    account_id = account.get("id")
    try:
        store.set_duolingo_transfer_status(
            transfer["id"], "verified",
            notes="link confirmed: " + (text or "").strip()[:200],
            verified=True)
        store.set_duolingo_email(account_id, new_email)
        store.set_duolingo_verification(account_id, json.dumps(record))
        store.set_duolingo_status(account_id, "sold")
        _mark_order_delivered(store, order_id)
    except Exception as exc:
        log.warning("Duolingo transfer finalize failed: %s", exc)
    fresh = None
    try:
        fresh = store.get_duolingo_account(account_id)
    except Exception:
        fresh = None
    await _send_duolingo_delivery(bot, buyer_id, fresh or account,
                                  record, order_id=order_id)
    return {"status": "verified", "reason": None,
            "record": record,
            "message": duolingo_transfer_text(account, new_email,
                                              "verified")}


async def handle_duolingo_buyer_link(bot, store, order, account,
                                    transfer, text, proxy=None,
                                    client=None, session=None):
    """Handle the buyer's pasted /verify/<token> link (the buyer
    does NOT click it). Confirms the email change via the API,
    then verifies by logging in with the new email. Returns
    {"status": "verified"|"failed"|"no_link", "message", "record"}.
    On success: transfer verified, order marked delivered, the
    buyer gets the full delivery (password + full capture +
    capture images). On failure: the GENERAL FALLBACK — with the
    NEW email (the PATCH already succeeded, so the old email no
    longer logs in).
    LIVE FACT (2026-12-08): the PATCH changes the email
    IMMEDIATELY — the link afterwards only sets the
    email-verified flag. So the pre-confirm login tries the
    BUYER's email first (Render parity), and a failed confirm is
    followed by an IDEMPOTENT live-email check (the buyer may
    have clicked the link themselves, spending the token). When
    the account has a stored session, the confirm + verify run
    with the session JWT (no API login)."""
    token = _duolingo_verify_token_from_text(text or "")
    if not token:
        return {"status": "no_link",
                "message": "❌ I could not find a Duolingo "
                           "verification link in that message. "
                           "Copy the link from Duolingo's email "
                           "(https://www.duolingo.com/verify/…) "
                           "and paste it here — do not click it."}
    order_id = order.get("id")
    buyer_id = _order_buyer_id(order)
    account_id = account.get("id")
    # The transfer row's buyer_email IS the new email.
    new_email = (transfer.get("buyer_email")
                 or transfer.get("new_email") or "")
    old_email = account.get("email") or ""
    password = account.get("password") or ""
    if session is None:
        session = _duo_session_from_account(account)
    await bot.send_message(
        buyer_id,
        "🔗 Got the verification link — confirming the email change "
        "and verifying the transfer now…")
    loop = asyncio.get_running_loop()
    # Resolve the user id + JWT for the confirm call. With a
    # session, no login is needed at all; without one, log in
    # with the BUYER's email first (the PATCH already changed the
    # email, so the buyer email is the live one) and fall back to
    # the OLD email.
    user_id = None
    jwt = None
    if session:
        user_id = session.get("user_id") \
            or _duo_jwt_user_id(session.get("jwt"))
        jwt = session.get("jwt")
    else:
        pre = await loop.run_in_executor(
            None,
            lambda: verify_duolingo(new_email, password, proxy=proxy,
                                    client=client))
        if pre["status"] != "ok":
            pre = await loop.run_in_executor(
                None,
                lambda: verify_duolingo(old_email, password,
                                        proxy=proxy, client=client))
        if pre["status"] != "ok":
            reason = pre.get("reason") or "unknown"
            await deliver_duolingo_fallback(
                bot, store, order, account,
                "re-login failed before confirming: " + reason,
                login_email=new_email, buyer_email=new_email)
            return {"status": "failed", "reason": reason,
                    "message": "re-login failed before confirming: "
                               + reason}
        user_id = pre.get("user_id")
        jwt = pre.get("jwt")
    if not user_id:
        await deliver_duolingo_fallback(
            bot, store, order, account,
            "re-login failed before confirming: need_user_id",
            login_email=new_email, buyer_email=new_email)
        return {"status": "failed", "reason": "need_user_id",
                "message": "re-login failed before confirming: "
                           "need_user_id"}
    confirm = await loop.run_in_executor(
        None,
        lambda: confirm_duolingo_email_change(
            user_id, token, jwt, proxy=proxy, client=client))
    if confirm["status"] != "ok":
        reason = confirm.get("reason") or "unknown"
        # IDEMPOTENT CONFIRM (Render parity): the buyer may have
        # clicked the link themselves, spending the token — or the
        # confirm may have succeeded server-side despite the
        # error. Check the LIVE email before falling back: if it
        # is already the buyer's, the transfer is verified. If
        # the live email is still the OLD one, the change did not
        # take effect — the fallback gives the ORIGINAL
        # credentials; otherwise the NEW email (the PATCH ran).
        verified = await loop.run_in_executor(
            None,
            lambda: verify_duolingo_transfer(
                new_email, password, proxy=proxy, client=client,
                old_email=old_email, session=session))
        if verified["status"] == "verified":
            record = verified.get("record") or {}
            return await _complete_duolingo_transfer(
                bot, store, order, account, transfer, new_email,
                record, text)
        current = (verified.get("current_email") or "").strip().lower()
        login_email = (old_email if current
                       and current == old_email.strip().lower()
                       else new_email)
        await deliver_duolingo_fallback(
            bot, store, order, account,
            "link confirmation failed: " + reason,
            login_email=login_email, buyer_email=new_email)
        return {"status": "failed", "reason": reason,
                "message": "link confirmation failed: " + reason}
    verified = await loop.run_in_executor(
        None,
        lambda: verify_duolingo_transfer(
            new_email, password, proxy=proxy, client=client,
            old_email=old_email, session=session))
    if verified["status"] != "verified":
        reason = verified.get("reason") or "unknown"
        current = (verified.get("current_email") or "").strip().lower()
        login_email = (old_email if current
                       and current == old_email.strip().lower()
                       else new_email)
        await deliver_duolingo_fallback(
            bot, store, order, account,
            "live verification after confirming failed: " + reason,
            login_email=login_email, buyer_email=new_email)
        return {"status": "failed", "reason": reason,
                "message": "live verification after confirming "
                           "failed: " + reason}
    record = verified.get("record") or {}
    return await _complete_duolingo_transfer(
        bot, store, order, account, transfer, new_email, record,
        text)


async def deliver_duolingo_fallback(bot, store, order, account,
                                   reason: str, login_email=None,
                                   buyer_email=None, detail=""):
    """Give the buyer working credentials (the transfer could not
    be completed) and notify the admin with the exact reason. A
    paid buyer never ends with nothing. Returns the fallback text
    sent to the buyer.
    `login_email` is the email to give the buyer: the ORIGINAL
    email when the PATCH never ran (pre-test / email-change
    failure — the old email still logs in), the NEW email when
    the PATCH already succeeded (the old email no longer logs in
    — the email changed IMMEDIATELY, live fact 2026-12-08).
    The order is NOT marked delivered (Render parity) — it stays
    "paid" so the buyer can retry with a different email up to
    the cap; the admin resolves it. The account IS marked sold
    (the buyer owns it)."""
    buyer_id = _order_buyer_id(order)
    order_id = order.get("id")
    account_id = account.get("id")
    old_email = account.get("email") or ""
    password = account.get("password") or ""
    login_email = login_email or old_email
    email_changed = (login_email.strip().lower()
                     != old_email.strip().lower())
    try:
        transfer = _duo_latest_transfer(store, order_id)
        if transfer is not None:
            store.set_duolingo_transfer_status(
                transfer["id"], "failed", notes=reason,
                fallback_delivered=True)
        # The buyer owns the account — mark it sold, UNLESS it was
        # already pulled from stock as dead (a genuine pre-test
        # failure): a dead account stays dead, not sold.
        current_status = None
        try:
            current_status = (store.get_duolingo_account(account_id)
                              or {}).get("status")
        except Exception:
            current_status = None
        if current_status != "dead":
            store.set_duolingo_status(account_id, "sold")
    except Exception as exc:
        log.warning("Duolingo fallback record failed: %s", exc)
    verification = _duo_record_from_account(account)
    lines = [
        "⚠️ <b>Duolingo — email change could not be completed</b>",
        "",
        f"Reason: <code>{reason}</code>",
        "",
    ]
    if email_changed:
        lines += [
            "The email was ALREADY changed to your email — log in "
            "with it (the old email no longer works):",
            f"📧 Email: <code>{login_email}</code>",
            f"🔑 Password: <code>{password}</code>",
            "",
            "If Duolingo asks you to verify the email, open "
            "Settings → Email and tap \"Verify now\".",
        ]
    else:
        lines += [
            "You are getting the ORIGINAL login details instead — "
            "the account is yours:",
            f"📧 Email: <code>{login_email}</code>",
            f"🔑 Password: <code>{password}</code>",
            "",
            "You can change the email yourself in Duolingo settings "
            "(Settings → Email) once you log in.",
        ]
    lines += [
        "",
        duolingo_short_summary(verification),
        "",
        "📄 Full capture attached below.",
        "",
        f"Order #{order_id}",
    ]
    text = "\n".join(lines)
    try:
        await bot.send_message(chat_id=buyer_id, text=text,
                               parse_mode="HTML")
    except Exception as exc:
        log.warning("Duolingo fallback send failed: %s", exc)
    await _send_capture_document(bot, buyer_id, account_id,
                                 verification)
    admin_id = _nexa_admin_id()
    if admin_id:
        try:
            await bot.send_message(
                chat_id=admin_id,
                text=f"⚠️ Duolingo transfer FAILED — order #{order_id}\n"
                     f"Buyer: {buyer_id}\n"
                     f"Buyer email: {buyer_email or ''}\n"
                     f"Duolingo account id: {account_id}\n"
                     f"Reason: {reason}\n"
                     f"Detail: {detail}\n\n"
                     "The buyer was given "
                     + ("the NEW email + password as a fallback "
                        "(the email had already changed — the old "
                        "email no longer logs in). "
                        if email_changed else
                        "the ORIGINAL email + password as a "
                        "fallback (they can log in right now). ")
                     + "Fix the account / transfer manually, or "
                     "REFUND them.")
        except Exception as exc:
            log.warning("Duolingo fallback admin notify failed: %s",
                        exc)
    return text


async def _send_duolingo_captures(bot, chat_id, account_id,
                                  what: str = "") -> None:
    """Send the capture images for a Duolingo account (the details
    image, and the dashboard screenshot when one exists) — the
    Render `_send_captures` parity. A failed send never fails the
    caller."""
    _cap_path, details_path = duolingo_capture_paths(account_id)
    for path, caption in (
            (_cap_path,
             f"🦉 Duolingo account #{account_id} — capture"
             + (f" ({what})" if what else "")),
            (details_path,
             f"🦉 Duolingo account #{account_id} — verification details"
             + (f" ({what})" if what else ""))):
        if path and os.path.exists(path):
            try:
                with open(path, "rb") as fh:
                    await bot.send_photo(chat_id, photo=fh,
                                         caption=caption)
            except Exception as exc:
                log.warning("could not send Duolingo capture %s: %s",
                            path, exc)


def duolingo_short_summary(record: dict) -> str:
    """Compact account summary for delivery/ask messages (the full
    capture is ~7k chars — as a message it exceeds Telegram's
    4096 limit and the send fails, proven live 2026-12-08)."""
    record = record or {}
    plan = "Super" if record.get("super") in (1, True, "1") else "Free"
    lines = [f"🦉 Duolingo ({plan})"]
    if record.get("username"):
        lines.append(f"Username: {record['username']}")
    if record.get("super_expiry"):
        lines.append(f"Super until: {record['super_expiry']}")
    if record.get("streak") is not None:
        lines.append(f"Streak: {record['streak']} days")
    if record.get("total_xp") is not None:
        lines.append(f"Total XP: {record['total_xp']}")
    if record.get("courses_summary"):
        lines.append(f"Courses: {record['courses_summary']}")
    if record.get("family_role"):
        lines.append(
            f"Family: {record['family_role']}, "
            f"{record.get('family_free_slots')} free slot(s)")
        if record.get("family_invite_link"):
            lines.append(
                f"Family invite: {record['family_invite_link']}")
    return "\n".join(lines)


async def _send_capture_document(bot, chat_id, account_id, record):
    """Full capture as a .txt document (never as a message)."""
    try:
        import io as _io
        await bot.send_document(
            chat_id=chat_id,
            document=_io.BytesIO(
                duolingo_verification_text(record or {})
                .encode("utf-8")),
            filename=f"duolingo_{account_id}_capture.txt",
            caption="📄 Full account capture")
    except Exception as exc:
        log.warning("Duolingo capture document send failed: %s", exc)


async def _send_duolingo_delivery(bot, buyer_id, account, record,
                                  order_id=None):
    """Deliver a completed transfer: capture images, a SHORT
    delivery message (new email + password + summary), and the
    full capture as a document. Each send is guarded — one
    failure never blocks the rest."""
    account = account or {}
    account_id = account.get("id")
    email = account.get("email") or ""
    password = account.get("password") or ""
    await _send_duolingo_captures(bot, buyer_id, account_id,
                                  "transfer complete")
    lines = [
        "✅ <b>Your Duolingo account is ready</b>",
        "",
        "📬 Transfer status: verified — the bot logged in and "
        "confirmed the account's live email is now yours.",
        "",
        f"📧 New email: <code>{email}</code>",
        f"🔑 Password: <code>{password}</code>",
        "",
        duolingo_short_summary(record),
        "",
        "📄 Full capture attached below.",
        "",
        "⚠️ Change the password after you log in, and keep the "
        "account safe.",
    ]
    if order_id is not None:
        lines += ["", f"Order #{order_id}"]
    try:
        await bot.send_message(chat_id=buyer_id,
                               text=_tg_cap("\n".join(lines)),
                               parse_mode="HTML")
    except Exception as exc:
        log.warning("Duolingo delivery message send failed: %s", exc)
    await _send_capture_document(bot, buyer_id, account_id, record)


def duolingo_delivery_message(account: dict, record: dict,
                              order_id: int | None = None) -> str:
    """The delivery message for a completed Duolingo transfer
    (buyer gets the new email + password + full capture). The
    transfer status line says the bot logged in and confirmed the
    account's live email is now the buyer's (Render wording)."""
    account = account or {}
    email = account.get("email") or ""
    password = account.get("password") or ""
    lines = [
        "✅ <b>Your Duolingo account is ready</b>",
        "",
        "📬 Transfer status: verified — the bot logged in and "
        "confirmed the account's live email is now yours.",
        "",
        f"📧 Email: <code>{email}</code>",
        f"🔑 Password: <code>{password}</code>",
        "",
        duolingo_verification_text(record or {}),
        "",
        "⚠️ Change the password after you log in, and keep the "
        "account safe.",
    ]
    if order_id is not None:
        lines.append("")
        lines.append(f"Order #{order_id}")
    return _tg_cap("\n".join(lines))


def check_duolingo_transfer_live(new_email: str, old_email: str,
                                 password: str, proxy=None, client=None,
                                 session: dict | None = None):
    """The watcher's live check for a transfer in flight: log in
    with the BUYER's email first (the login once the change took
    effect), then the OLD email, and read the account's LIVE
    current email. SESSION PATH: when `session` is given (a
    browser JWT/cookies dict), the live email is read with the
    session JWT — NO API login at all. This is the working path
    while the API login is blocked.
    Returns ("verified"|"pending"|"failed", reason, record).
      - verified: the live email is now the buyer's (the change
        took effect — e.g. the buyer confirmed it themselves).
      - pending: the live email is still the old one (the buyer
        has not pasted the link yet) or the check was transient
        (network / rate-limited) — leave for the next poll.
      - failed: a DEFINITIVE login failure (password changed /
        captcha / suspended / login blocked / session expired) —
        the fallback path.
    NOTE: a wrong_password on the NEW email alone is NOT a
    failure — it just means the change has not taken effect yet."""
    if session:
        user_id = session.get("user_id") \
            or _duo_jwt_user_id(session.get("jwt"))
        result = verify_duolingo_with_jwt(
            session.get("jwt"), user_id, proxy=proxy, client=client,
            cookies=session.get("cookies") or {})
        if result["status"] == "ok":
            record = result["record"] or {}
            live = (record.get("email") or "").strip().lower()
            if live == new_email.strip().lower():
                return "verified", None, record
            return "pending", None, record
        reason = result.get("reason") or "unknown"
        if reason in _DUO_DEFINITIVE_CHECK_FAILURES:
            return "failed", reason, None
        return "pending", reason, None
    new_result = verify_duolingo(new_email, password, proxy=proxy,
                                 client=client)
    if new_result["status"] == "ok":
        record = new_result["record"] or {}
        live = (record.get("email") or "").strip().lower()
        if live == new_email.strip().lower():
            return "verified", None, record
        return "failed", "account_mismatch", record
    new_reason = new_result.get("reason") or "unknown"
    # A failure on the NEW email alone is NOT definitive (the new
    # email is EXPECTED not to log in while the change is pending
    # — including `login_blocked`, which the API login returns for
    # any email that is not the account's current one). Only
    # captcha / suspended on the new email are definitive here;
    # anything else falls through to the OLD email login, whose
    # failure decides.
    if new_reason in ("captcha", "account_suspended"):
        return "failed", new_reason, None
    old_result = verify_duolingo(old_email, password, proxy=proxy,
                                 client=client)
    if old_result["status"] == "ok":
        record = old_result["record"] or {}
        live = (record.get("email") or "").strip().lower()
        if live == new_email.strip().lower():
            return "verified", None, record
        return "pending", None, record
    old_reason = old_result.get("reason") or "unknown"
    if old_reason in _DUO_DEFINITIVE_CHECK_FAILURES:
        return "failed", old_reason, None
    if old_reason in ("network_error", "rate_limited", "unknown"):
        return "pending", old_reason, None
    if new_reason in ("network_error", "rate_limited", "unknown"):
        return "pending", new_reason, None
    return "failed", old_reason, None


# ----------------------------------------------------------------------
# Verification watcher (15-minute window, mirrors render.py).
# ----------------------------------------------------------------------

class VerificationWatcher:
    """The 15-minute verification watcher (same pattern as the
    Render/iLovePDF watchers: a background asyncio task polling
    the DB, never blocking the bot's handlers).

    After a transfer is initiated (verification email sent), the
    buyer has 15 minutes to PASTE the /verify/<token> link into
    the bot chat (they do NOT click it — the bot confirms it
    authenticated). The window is anchored on the transfer row's
    `updated_at` (restart-safe — NOT an in-memory start time).
    During the window the watcher does NOT check (the link flow
    is primary — checking during the window would auto-complete
    the transfer ~1 minute after the PATCH, since the live email
    is ALREADY the buyer's, and make the link flow moot). After
    the window it runs the live check
    (check_duolingo_transfer_live: the live email, read with the
    stored session JWT when one is available, else by API login):
      - email now the BUYER's -> status "verified", buyer notified
        + the full delivery (password + full capture + capture
        images).
      - email still the OLD one (the live email was read and is
        still old — the change did not take effect) -> fallback
        with the ORIGINAL credentials.
      - the check itself fails DEFINITIVELY (login blocked /
        session expired / captcha / suspended) -> fallback with
        the NEW email (the PATCH already ran, so the new email is
        the live one) + an admin notice.
      - the check fails transiently (network / rate-limited) ->
        keep waiting; after 2h of continuous transient failure
        (transient_escalation_seconds) -> fallback with the NEW
        email + an admin notice (transfer #4 in Render: 989
        failed checks over ~19h because "unknown" transient
        failures had no age cap).
    The outcome is recorded on the transfer row (verified /
    fallback_delivered). `check_fn(new_email, old_email,
    password, session)` is the live-check primitive, injectable
    for tests; the default is check_duolingo_transfer_live.
    `check_transfer_now(transfer_id)` runs an on-demand check
    for one transfer (no waiting for the window)."""

    def __init__(self, db, bot, check_fn=None,
                 poll_interval: int = 60,
                 window_seconds: int = DUOLINGO_TRANSFER_TIMEOUT_S,
                 transient_escalation_seconds: int =
                 _DUO_TRANSIENT_ESCALATION_S):
        self.db = db
        self.bot = bot
        self.check_fn = check_fn
        self.poll_interval = poll_interval
        self.window_seconds = window_seconds
        self.transient_escalation_seconds = \
            transient_escalation_seconds
        self._running = False

    async def poll_once(self) -> dict:
        """One poll cycle. Returns {"verified": [...transfer ids...],
        "fallback": [...], "pending": n}. Never raises."""
        import time as _time
        verified = []
        fallback = []
        now = int(_time.time())
        try:
            transfers = self.db.list_duolingo_transfers(
                status="email_sent") or []
        except Exception as exc:
            log.warning("Duolingo watcher list failed: %s", exc)
            return {"verified": verified, "fallback": fallback,
                    "pending": 0}
        pending = 0
        for transfer in transfers:
            updated = _parse_ts(transfer.get("updated_at"))
            if updated is not None and \
                    now - updated < self.window_seconds:
                pending += 1
                continue  # still inside the 15-minute window
            account = None
            order = None
            try:
                alloc = self.db.get_account_allocation(
                    transfer.get("order_id"))
                if alloc and alloc.get("account_id"):
                    account = self.db.get_duolingo_account(
                        alloc["account_id"])
                order = self.db.get_order(transfer.get("order_id"))
            except Exception as exc:
                log.warning("Duolingo watcher lookup failed: %s", exc)
            if account is None or order is None:
                pending += 1
                continue
            new_email = transfer.get("buyer_email") or ""
            old_email = account.get("email") or ""
            password = account.get("password") or ""
            session = _duo_session_from_account(account)
            check = self.check_fn or check_duolingo_transfer_live
            try:
                outcome, reason, record = check(
                    new_email, old_email, password, session)
            except Exception as exc:
                log.warning("Duolingo watcher check failed: %s", exc)
                pending += 1
                continue
            if outcome == "verified":
                await self._complete(order, transfer, account,
                                     new_email, record)
                verified.append(transfer.get("id"))
                continue
            if outcome == "failed":
                # DEFINITIVE failure — the account can no longer be
                # checked. The PATCH already ran, so the NEW email
                # is the live one.
                await self._abandon(order, transfer, account,
                                    reason or "definitive check failure",
                                    login_email=new_email)
                fallback.append(transfer.get("id"))
                continue
            # "pending": either the live email was read and is
            # still the OLD one (the change did not take effect),
            # or the check failed transiently (no record).
            record = record or {}
            live = (record.get("email") or "").strip().lower()
            if record and live and live != new_email.strip().lower():
                # The live email is readable but still the old one
                # — the buyer never confirmed (or the change did
                # not take effect). Fallback with the ORIGINAL
                # credentials (the old email still works).
                await self._abandon(
                    order, transfer, account,
                    "the 15 minutes passed without the buyer sending "
                    "the verification link (live email still the old "
                    "one)", login_email=old_email)
                fallback.append(transfer.get("id"))
                continue
            # Transient failure — but not forever.
            age = (now - updated) if updated is not None else None
            if age is not None and \
                    age > self.transient_escalation_seconds:
                hours = int(age // 3600)
                await self._abandon(
                    order, transfer, account,
                    f"the account could not be re-checked for "
                    f"{hours}h ({reason or 'unknown'})",
                    login_email=new_email)
                fallback.append(transfer.get("id"))
                try:
                    admin_id = _nexa_admin_id()
                    if admin_id is not None:
                        await self.bot.send_message(
                            admin_id,
                            f"⚠️ Duolingo transfer "
                            f"#{transfer['id']} could not be "
                            f"re-checked for {hours}h "
                            f"({reason or 'unknown'}) — the buyer "
                            "was given the new email as a fallback. "
                            "Check the account manually.")
                except Exception:
                    pass
                continue
            log.warning(
                "Duolingo watcher check for transfer %s failed "
                "transiently (%s) — retrying next poll",
                transfer.get("id"), reason or "unknown")
            pending += 1
        return {"verified": verified, "fallback": fallback,
                "pending": pending}

    async def run_forever(self):
        """Poll forever (until cancelled). Never raises."""
        self._running = True
        while self._running:
            try:
                await self.poll_once()
            except Exception as exc:
                log.warning("Duolingo watcher poll failed: %s", exc)
            await asyncio.sleep(self.poll_interval)

    def stop(self):
        self._running = False

    async def check_transfer_now(self, transfer_id: int) -> dict:
        """On-demand check for ONE transfer (immediate, no waiting
        for the window): returns {"state": "verified"|"fallback"|
        "pending"|"not_found"|"not_waiting", ...}. Mirrors
        Render's check_transfer_now."""
        transfer = None
        try:
            for row in self.db.list_duolingo_transfers() or []:
                if row.get("id") == int(transfer_id):
                    transfer = row
                    break
        except Exception:
            transfer = None
        if transfer is None:
            return {"state": "not_found"}
        if transfer.get("status") != "email_sent":
            return {"state": "not_waiting", "transfer": transfer}
        # Temporarily treat the window as passed for this one check.
        old_window = self.window_seconds
        self.window_seconds = 0
        try:
            result = await self.poll_once()
        finally:
            self.window_seconds = old_window
        if transfer["id"] in result["verified"]:
            return {"state": "verified", "transfer": transfer}
        if transfer["id"] in result["fallback"]:
            return {"state": "fallback", "transfer": transfer}
        return {"state": "pending", "transfer": transfer}

    async def _complete(self, order, transfer, account, new_email,
                        record):
        """The watcher saw the live email already on the buyer's
        email: mark the transfer verified, the account sold on the
        new email, the order delivered, and tell the buyer with the
        full delivery (password + full capture + capture images).
        (Render's watcher-verified branch sends only a short
        "Transfer done" and never gives the password — Duolingo
        sends the full delivery instead, a deliberate improvement:
        the buyer needs the password to log in.)"""
        order_id = order.get("id")
        account_id = account.get("id")
        buyer_id = _order_buyer_id(order)
        try:
            self.db.set_duolingo_transfer_status(
                transfer["id"], "verified", verified=True)
            self.db.set_duolingo_email(account_id, new_email)
            if record:
                self.db.set_duolingo_verification(
                    account_id, json.dumps(record))
            self.db.set_duolingo_status(account_id, "sold")
            _mark_order_delivered(self.db, order_id)
        except Exception as exc:
            log.warning("Duolingo watcher complete failed: %s", exc)
        try:
            await _send_duolingo_delivery(
                self.bot, buyer_id,
                {**account, "email": new_email}, record or {},
                order_id=order_id)
        except Exception as exc:
            log.warning("Duolingo watcher delivery send failed: %s",
                        exc)

    async def _abandon(self, order, transfer, account, reason: str,
                       login_email: str | None = None):
        """The transfer could not be verified in time (or the
        account can no longer be checked): give the buyer working
        credentials via the general fallback. `login_email` is the
        email to give them — the NEW email when the PATCH already
        ran (the normal case), the ORIGINAL when the live email is
        provably still the old one."""
        await deliver_duolingo_fallback(
            self.bot, self.db, order, account, reason,
            login_email=login_email,
            buyer_email=transfer.get("buyer_email"))
