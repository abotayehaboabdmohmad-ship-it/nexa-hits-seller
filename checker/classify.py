"""Central result classification for ALL checker services.

Mohamad 2026-12-15: every site gets Hits / Free / On-Hold /
Expired / Bad / Retrying. One helper reads whatever capture
fields a service already exposes (is_premium, on_hold/is_on_hold,
in_grace/grace_period/paused, expiry/days_left, status /
subscription_status / membership_status, cancelled, trial...)
and returns exactly one category:

  hit       premium AND active (only these go in hits files /
            the loaded TV pool)
  on_hold   premium but on hold / in grace / paused / payment
            hold — separate file, never a hit, never loaded
  expired   was premium, subscription ended (expiry past,
            status expired/cancelled-ended/former) — own file
  free      alive, no premium plan (never was / no evidence)
  bad       wrong password / dead session / rejected
  retrying  infra verdict (network/rate/captcha/geo/bot) —
            password NOT proven wrong, auto-retried

Rendering helpers (enrich_capture / derived_rows) normalise the
Expiry / DaysLeft / AutoRenew / OnHold / Trial labels from the
aliases each service uses, hide-missing: a label only appears
when a real value exists, never invented.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

CATEGORIES = ("hit", "free", "on_hold", "expired", "bad",
              "retrying", "twofa", "problem")
LABELS = {"hit": "✅ Hits", "free": "🆓 Free",
          "on_hold": "⏸ On-Hold", "expired": "⌛ Expired",
          "bad": "❌ Bad", "retrying": "🔵 Retrying",
          "twofa": "🔐 2FA", "problem": "⛔ Problem"}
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



_RETRY_VERDICTS = ("network", "timeout", "rate_limit",
                   "bot_blocked", "captcha", "geo_blocked",
                   "error", "failed_infra", "unreachable",
                   "throttl", "retry")
_HOLD_WORDS = ("on_hold", "on hold", "onhold", "hold",
               "in_grace", "in grace", "grace", "paused",
               "pause", "payment_failed", "payment failed",
               "past_due", "past due", "dunning")
_EXPIRED_WORDS = ("expired", "former", "ended", "lapsed",
                  "terminated", "inactive_subscription",
                  "subscription_ended", "cancelled_ended",
                  "canceled_ended")
_FREE_PLANS = ("free", "none", "no plan", "basic free",
               "unactivated", "not subscribed", "")
_EXPIRY_KEYS = ("expiry", "expiry_date", "expires_at",
                "expires", "paid_through", "next_billing",
                "next_billing_date", "next_payment_date",
                "renewal_date", "renews_at", "trial_end",
                "ends_at", "end_date")
_STATUS_KEYS = ("subscription_status", "membership_status",
                "status", "account_status", "plan_status",
                "hold_status", "subscription_status_label",
                "user_status", "package_status", "svod_status")
_PLAN_KEYS = ("plan", "plan_name", "membership", "product",
              "plan_tier", "tier")


def _truthy(value):
    if value is True:
        return True
    if isinstance(value, (int, float)) and value:
        return True
    if isinstance(value, str):
        return value.strip().lower() in (
            "yes", "true", "1", "on", "active", "y")
    return False


def _present(value):
    return value not in (None, "", [], {})


def _text(cap, keys):
    parts = []
    for key in keys:
        value = (cap or {}).get(key)
        if _present(value) and not isinstance(value, bool):
            parts.append(str(value))
    return " ".join(parts).lower()


def parse_date(value):
    """date from ISO-ish text / epoch, else None."""
    if not _present(value):
        return None
    if isinstance(value, (int, float)) and value > 1e9:
        try:
            ts = value / 1000 if value > 1e12 else value
            return datetime.fromtimestamp(
                ts, timezone.utc).date()
        except Exception:
            return None
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", str(value))
    if not m:
        return None
    try:
        return datetime(int(m.group(1)), int(m.group(2)),
                        int(m.group(3))).date()
    except ValueError:
        return None


def expiry_date(cap):
    for key in _EXPIRY_KEYS:
        date = parse_date((cap or {}).get(key))
        if date:
            return date
    return None


def days_left(cap, today=None):
    value = (cap or {}).get("days_left")
    if isinstance(value, (int, float)) and not isinstance(
            value, bool):
        return int(value)
    if isinstance(value, str):
        m = re.search(r"-?\d+", value)
        if m:
            return int(m.group(0))
    date = expiry_date(cap)
    if date:
        return (date - (today or datetime.now(
            timezone.utc).date())).days
    return None


def derive_on_hold(cap):
    """True/False/None: explicit flag, else status words."""
    cap = cap or {}
    for key in ("on_hold", "is_on_hold", "in_grace",
                "grace_period", "paused"):
        if key in cap and cap[key] is not None:
            if _truthy(cap[key]):
                return True
    if _present(cap.get("hold_status")):
        return True
    status = _text(cap, _STATUS_KEYS)
    if any(w in status for w in _HOLD_WORDS):
        # "not on hold" / "no hold" must not read as hold.
        if "not on hold" in status or "no hold" in status:
            return False
        return True
    for key in ("on_hold", "is_on_hold", "in_grace", "paused"):
        if cap.get(key) is False:
            return False
    return None


def _was_premium(cap, status, plan):
    if cap.get("is_premium") is True:
        return True
    if _truthy(cap.get("is_expired")) or _truthy(
            cap.get("expired")):
        return True
    if any(w in status for w in _EXPIRED_WORDS):
        return True
    if _truthy(cap.get("cancelled")) or _truthy(
            cap.get("subscription_cancelled")):
        return True
    if plan and plan not in _FREE_PLANS \
            and not plan.startswith("free"):
        return True
    if _present(cap.get("plan_active")):
        return True
    return False


def categorize(result=None, capture=None, verdict=None,
               alive=None):
    """One category for a result dict and/or capture dict.

    Accepts categorize(result), categorize(capture=cap),
    categorize(verdict=..., alive=..., capture=cap). A bare
    capture (no verdict/alive) is treated as alive.
    """
    result = result if isinstance(result, dict) else {}
    cap = capture
    if cap is None:
        cap = (result.get("capture") or result.get("account")
               or {})
    cap = cap or {}
    if verdict is None:
        verdict = result.get("verdict")
    verdict = str(verdict or "").lower()
    if alive is None:
        if "alive" in result:
            alive = bool(result.get("alive"))
        elif "ok" in result:
            alive = bool(result.get("ok"))
        elif "hit" in result:
            alive = bool(result.get("hit"))
        else:
            alive = not verdict
    if verdict_is_problem(verdict) or has_problem(cap):
        return "problem"
    if verdict == "twofa" or cap.get("twofa") is True:
        return "twofa"
    if not alive:
        # A dead session is Bad even if the word is "expired"
        # (cookie_expired); Expired needs a live account whose
        # subscription ended. Infra verdicts are Retrying.
        if any(v in verdict for v in _RETRY_VERDICTS):
            return "retrying"
        return "bad"
    status = _text(cap, _STATUS_KEYS)
    plan = _text(cap, _PLAN_KEYS).strip()
    premium = cap.get("is_premium")
    if premium is None:
        premium = cap.get("is_premium_plan")
    hold = derive_on_hold(cap)
    left = days_left(cap)
    expired_flag = (_truthy(cap.get("is_expired"))
                    or _truthy(cap.get("expired"))
                    or any(w in status
                           for w in _EXPIRED_WORDS))
    cancelled = (_truthy(cap.get("cancelled"))
                 or _truthy(cap.get("subscription_cancelled"))
                 or "cancel" in status)
    was = _was_premium(cap, status, plan)
    # On-hold wins over expired while in grace/hold (the plan
    # can still recover); a plain expired status does not.
    if hold is True and (premium is True or was):
        return "on_hold"
    if expired_flag and was:
        return "expired"
    if left is not None and left < 0 and was:
        return "expired"
    if cancelled and left is not None and left < 0 and was:
        return "expired"
    if premium is True:
        # Premium flag but plan explicitly inactive + no future
        # expiry evidence -> expired, not a hit.
        if cap.get("plan_active") is False and not (
                left is not None and left >= 0):
            return "expired" if was else "free"
        return "hit"
    if premium is False:
        return "expired" if (expired_flag or (
            left is not None and left < 0 and was)) else "free"
    if premium is None and ("plan unknown" in status
                            or cap.get("plan_unknown")):
        return "unknown"  # alive, plan unproven (Paramount
        # apps-api): counted separately, in NO file, not Free.
    # is_premium unknown (archive services): plan evidence.
    if cap.get("plan_active") is True:
        return "hit"
    if cap.get("free_trial") is True \
            and cap.get("plan_active") is not True:
        return "free"  # Netflix-style trial, no paid plan proof
    if plan and plan not in _FREE_PLANS \
            and not plan.startswith("free"):
        if cancelled and left is not None and left < 0:
            return "expired"
        return "hit"
    return "free"


def is_active_hit(result=None, capture=None, **kw):
    return categorize(result, capture, **kw) == "hit"


def counts(results):
    out = {c: 0 for c in CATEGORIES}
    out["unknown"] = 0
    for r in results or []:
        out[categorize(r)] += 1
    out["alive"] = (out["hit"] + out["free"]
                    + out["on_hold"] + out["expired"]
                    + out["problem"] + out["unknown"])
    out["premium"] = out["hit"]
    out["failed"] = out["bad"] + out["retrying"]
    return out


def by_category(results, category):
    return [r for r in (results or [])
            if categorize(r) == category]


def summary_line(results):
    c = counts(results)
    return ("✅ Hits: %d · 🆓 Free: %d · ⏸ On-Hold: %d · "
            "⌛ Expired: %d · ⛔ Problem: %d · "
            "❌ Bad: %d · 🔵 Retrying: %d"
            % (c["hit"], c["free"], c["on_hold"],
               c["expired"], c["problem"], c["bad"],
               c["retrying"]))


# ------------------------------------------------ derived labels
def _first(cap, keys):
    for key in keys:
        if _present(cap.get(key)):
            return cap[key]
    return None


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


def derived_rows(cap):
    """[(label, value)] Expiry/DaysLeft/AutoRenew/OnHold/Trial
    from whatever aliases exist; missing -> omitted."""
    cap = cap or {}
    rows = []
    expiry = _first(cap, _EXPIRY_KEYS)
    if _present(expiry):
        date = parse_date(expiry)
        rows.append(("Expiry", date.isoformat() if date
                     else expiry))
    left = days_left(cap)
    if left is not None:
        rows.append(("DaysLeft", left))
    renew = _first(cap, ("auto_renew", "auto_renewal",
                         "auto_renew_enabled", "renews"))
    if renew is None and _present(
            cap.get("subscription_cancelled")):
        renew = not _truthy(cap.get("subscription_cancelled"))
    if renew is None and _present(cap.get("cancelled")):
        renew = not _truthy(cap.get("cancelled"))
    if renew is not None:
        rows.append(("AutoRenew",
                     renew if not isinstance(renew, bool)
                     else ("Yes" if renew else "No")))
    hold = derive_on_hold(cap)
    if hold is not None:
        rows.append(("OnHold", "Yes" if hold else "No"))
    trial = _first(cap, ("trial", "is_trial", "free_trial",
                         "active_free_trial", "trialing"))
    if trial is not None:
        rows.append(("Trial",
                     trial if not isinstance(trial, bool)
                     else ("Yes" if trial else "No")))
    return rows


def enrich_capture(cap):
    """Copy with normalised expiry/days_left/auto_renew/on_hold/
    trial filled from aliases (only when derivable)."""
    out = dict(cap or {})
    if not _present(out.get("expiry")):
        expiry = _first(out, _EXPIRY_KEYS[1:])
        if _present(expiry):
            date = parse_date(expiry)
            out["expiry"] = (date.isoformat() if date
                             else expiry)
    if out.get("days_left") is None:
        left = days_left(out)
        if left is not None:
            out["days_left"] = left
    if out.get("auto_renew") is None:
        for label, value in derived_rows(out):
            if label == "AutoRenew":
                out["auto_renew"] = value
    if out.get("on_hold") is None:
        hold = derive_on_hold(out)
        if hold is not None:
            out["on_hold"] = hold
    if out.get("trial") is None:
        trial = _first(out, ("is_trial", "free_trial",
                             "active_free_trial", "trialing"))
        if trial is not None:
            out["trial"] = trial
    return out
