"""Account category from a checker result, all products.

Categories (Mohamad 2026-12-15):
- hit:      premium AND active — the only stocked/sold category
- on_hold:  premium plan but on hold / in grace / paused /
            past-due — NOT stocked, never sold as active
- expired:  login alive, subscription ended (is_expired,
            expired/former status, expiry date already past)
- free:     login alive, no subscription
- bad:      login proven dead / wrong password
- retrying: infra verdict (rate-limit/captcha/network/geo/
            checker unavailable) — proves nothing

Capture shapes differ per checker (Crunchyroll on_hold/in_grace,
Paramount is_expired + "On hold"/"Expired / former" status,
ExitLag/Disney status + expiry/days_left), so every signal is
read tolerantly and missing fields never invent a category:
a sparse premium capture with no hold/expired signal is a hit,
exactly as before this module existed.
"""
import re
from datetime import date

HIT = "hit"
ON_HOLD = "on_hold"
EXPIRED = "expired"
FREE = "free"
BAD = "bad"
RETRYING = "retrying"
TWOFA = "twofa"
CATEGORIES = (HIT, ON_HOLD, EXPIRED, FREE, BAD, RETRYING,
              TWOFA, "problem")

INFRA_VERDICTS = (
    "rate_limited", "bot_blocked", "captcha", "network",
    "network_timeout", "timeout", "network_error",
    "geo_blocked", "checker_unavailable", "plan_unknown")

_LABELS = {HIT: "Hit", ON_HOLD: "On Hold", EXPIRED: "Expired",
           FREE: "Free", BAD: "Bad", RETRYING: "Retrying",
           TWOFA: "2FA", "problem": "Problem"}
PROBLEM = "problem"
_PROBLEM_WORDS = ("banned", "suspended", "suspension",
                  "disabled", "locked", "terminated",
                  "restricted", "flagged", "deactivated",
                  "account closed", "permanently closed",
                  "violation", "fraud", "abuse")
_PROBLEM_KEY_PARTS = ("banned", "suspended", "disabled",
                      "locked", "terminated", "restricted",
                      "flagged", "deactivated", "ban_reason",
                      "suspension_reason", "economy_ban",
                      "trade_ban")
_NEGATIVE = ("", "false", "no", "none", "0", "off",
             "not banned", "not suspended", "unlocked",
             "active", "clean")


def _problem_value(value):
    if value is True:
        return True
    if isinstance(value, (int, float)) and not isinstance(
            value, bool):
        return value != 0
    if isinstance(value, str):
        v = value.strip().lower()
        if v in _NEGATIVE:
            return False
        return any(re.search(r"\b%s\b" % re.escape(w), v)
                   for w in _PROBLEM_WORDS) or v in (
                       "true", "yes", "1", "on")
    if isinstance(value, (list, tuple, dict)):
        return bool(value)
    return False


def has_problem(cap):
    """Banned/suspended/disabled/locked/any problem signal.

    Mohamad 2026-12-15: such accounts NEVER enter stock, any
    product. Reads status text + problem-named capture keys
    (vac_banned, suspended, account_locked, economy_ban...)
    tolerantly, nested extra_fields included. Negations
    (not banned / unlocked / economy_ban=none) are clean."""
    cap = cap or {}
    if cap.get("problem") is True:
        return True
    stack = [cap]
    seen = 0
    while stack and seen < 8:
        seen += 1
        cur = stack.pop()
        if not isinstance(cur, dict):
            continue
        for key, value in cur.items():
            k = str(key).lower()
            if isinstance(value, dict):
                stack.append(value)
                continue
            if any(part in k for part in _PROBLEM_KEY_PARTS):
                if _problem_value(value):
                    return True
                continue
            if k in ("status", "subscription_status",
                     "account_status", "membership_status",
                     "plan_status", "user_status",
                     "package_status", "membership",
                     "detail", "reason", "verdict") \
                    and isinstance(value, str):
                v = value.lower()
                v = re.sub(r"\b(not|no|never)\s+"
                           r"(banned|suspended|disabled|"
                           r"locked|restricted|flagged)\b",
                           "", v)
                if any(re.search(r"\b%s\b" % re.escape(w), v)
                       for w in _PROBLEM_WORDS):
                    return True
    return False


def verdict_is_problem(verdict):
    v = str(verdict or "").lower()
    if v in ("bot_blocked", "geo_blocked", "login_blocked"):
        return False  # infra gate, not an account problem
    return any(w in v for w in (
        "banned", "suspended", "disabled", "locked",
        "terminated", "restricted", "flagged",
        "deactivated", "account_closed", "problem"))



def problem_reason(cap, verdict=None):
    """Human reason an account is Problem, for category files.

    Mohamad 2026-12-15: problem lines must say WHY clearly
    (e.g. DAZN Frozen/suspended was hidden from the file).
    Returns None when no problem signal is present."""
    cap = cap or {}
    status = str(cap.get("account_status") or "").strip()
    if cap.get("suspended") is True or status.lower() in (
            "frozen", "suspended", "blocked"):
        return ("Account %s/suspended" % status.lower()
                if status else "Account suspended/blocked")
    for key in ("ban_reason", "suspension_reason", "reason",
                "detail"):
        value = cap.get(key)
        if isinstance(value, str) and value.strip() and \
                _problem_value(value):
            return value.strip()
    for key, label in (("vac_banned", "VAC banned"),
                       ("community_banned", "Community banned"),
                       ("economy_ban", "Economy ban"),
                       ("trade_ban", "Trade ban"),
                       ("account_locked", "Account locked"),
                       ("is_blocked", "Account blocked"),
                       ("blocked", "Account blocked"),
                       ("disabled", "Account disabled"),
                       ("banned", "Account banned")):
        if _problem_value(cap.get(key)):
            extra = cap.get(key)
            return ("%s: %s" % (label, extra)
                    if isinstance(extra, str)
                    and extra.strip().lower() not in (
                        "true", "yes", "1", "on") else label)
    for key in ("status", "subscription_status",
                "membership_status", "plan_status",
                "user_status", "package_status", "membership",
                "verdict"):
        value = cap.get(key)
        if isinstance(value, str) and _problem_value(value):
            return value.strip()
    if verdict_is_problem(verdict):
        return str(verdict).replace("_", " ").strip()
    if cap.get("problem") is True:
        return "Account problem flagged by service"
    return None



def category_label(category):
    return _LABELS.get(category, str(category or ""))


def _truthy(value):
    if value is True:
        return True
    if isinstance(value, (int, float)) and not isinstance(
            value, bool):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in (
            "true", "yes", "1", "on", "on_hold", "on hold",
            "in_grace", "in grace", "grace", "paused", "hold")
    return False


def _text(cap, *keys):
    parts = []
    for key in keys:
        value = cap.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(value.strip().lower().replace("-", " "))
    return " | ".join(parts)


def _expiry_date(cap):
    for key in ("expiry", "next_billing", "next_payment_date",
                "expiration_date", "valid_until"):
        value = cap.get(key)
        if not value:
            continue
        m = re.match(r"(\d{4})-(\d{2})-(\d{2})", str(value))
        if m:
            try:
                return date(int(m.group(1)), int(m.group(2)),
                            int(m.group(3)))
            except ValueError:
                continue
    return None


def _days_left(cap):
    value = cap.get("days_left")
    if isinstance(value, bool) or value in (None, ""):
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _is_premium(cap):
    # Plan explicitly unproven (Paramount apps-api alive, no
    # subscription data): is_active means the ACCOUNT is
    # active, never premium -- stocking these was the
    # 2026-12-16 Paramount false-hit bug.
    if cap.get("plan_unknown") or (
            "is_premium" in cap and cap.get("is_premium") is None
            and "plan unknown" in _text(
                cap, "subscription_status", "status")):
        return False
    if "is_premium" in cap and cap.get("is_premium") is not None:
        return bool(cap["is_premium"])
    for key in ("plan_active", "is_subscriber", "is_active",
                "premium", "active", "subscribed",
                "has_subscription"):
        if cap.get(key) is not None:
            return _truthy(cap[key])
    return False


def classify_capture(cap, today=None):
    """Category for an alive login from its capture alone."""
    cap = cap or {}
    if has_problem(cap):
        return PROBLEM
    if cap.get("twofa") is True:
        return TWOFA
    today = today or date.today()
    status = _text(cap, "subscription_status", "package_status",
                   "status", "subscription", "membership")
    plan = _text(cap, "plan", "plan_type", "tier", "license")
    premium = _is_premium(cap)
    expiry = _expiry_date(cap)
    days = _days_left(cap)
    past_expiry = (days is not None and days < 0) or (
        expiry is not None and expiry < today)

    # On hold / grace / paused wins over everything else: the
    # plan exists but is not usable as active premium.
    if (_truthy(cap.get("on_hold"))
            or _truthy(cap.get("in_grace"))
            or _truthy(cap.get("onhold"))
            or _truthy(cap.get("paused"))
            or re.search(r"\bon[ _]hold\b|\bin grace\b|"
                         r"\bgrace period\b|\bpaused\b|"
                         r"\bpast[ _]due\b|\bpayment failed\b|"
                         r"\bonhold\b", status)):
        return ON_HOLD

    expired_signal = (
        _truthy(cap.get("is_expired"))
        or _truthy(cap.get("expired"))
        or re.search(r"\bexpired\b|\bformer\b|\bended\b|"
                     r"\blapsed\b", status)
        or re.search(r"\bformer\b", plan))
    # "Active — scheduled to cancel" / cancelled-but-not-yet-
    # expired is still a hit until the expiry date passes.
    scheduled_cancel = bool(re.search(
        r"scheduled to cancel|cancel", status)) and premium \
        and not past_expiry
    if expired_signal and not scheduled_cancel:
        return EXPIRED
    if past_expiry:
        # Expiry already passed: expired when there is any
        # evidence of a (former) paid plan; a plain free
        # account with a stale date stays free.
        paid_evidence = premium or bool(re.search(
            r"premium|paid|subscriber|fan|essential|showtime|"
            r"bundle|trial", plan + " " + status)) or bool(
            cap.get("plan_sku") or cap.get("package_status"))
        if paid_evidence:
            return EXPIRED
        return FREE
    if cap.get("plan_unknown") or "plan unknown" in status:
        return RETRYING  # alive, plan unproven: never Free/stocked
    if premium:
        return HIT
    return FREE


def classify(result, today=None):
    """Category for a checker result {alive, verdict, capture}."""
    result = result or {}
    verdict = str(result.get("verdict") or "").lower()
    if verdict_is_problem(verdict) or has_problem(
            result.get("capture") or {}):
        return PROBLEM
    if verdict == "twofa":
        return TWOFA
    if verdict in INFRA_VERDICTS:
        return RETRYING
    if not result.get("alive"):
        return BAD
    return classify_capture(result.get("capture") or {},
                            today=today)


def is_hit(result, today=None):
    return classify(result, today=today) == HIT
