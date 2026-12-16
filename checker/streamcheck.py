"""Shared engine for Hulu / Peacock checker modules.

Generic bulk parse, cookie-file parse, capture rendering,
progress/summary/results/ZIP — same conventions as
paramount.py / dazn.py. Service modules supply login,
capture mapping and TV approval; this file never sees a
password except the mail:pass line the bot attaches to a
hit for delivery back to the owner (results/ZIP only).
"""
from __future__ import annotations

import io
import json
import os
import re
import threading
import zipfile
from datetime import datetime, timezone

import classify
import uiformat

TIMEOUT = (10, 30)
IMPERSONATE = "chrome"
MAX_ACCOUNTS_PER_CODE = 3
BULK_CAP = 500
STOP_VERDICTS = ("rate_limited", "bot_blocked", "captcha")

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
       "AppleWebKit/537.36 (KHTML, like Gecko) "
       "Chrome/137.0.0.0 Safari/537.36")
_EMAIL_RE = re.compile(r"^[^@\s:]+@[^@\s:]+$")
_CAPTURE_TAIL_RE = re.compile(
    r"\b(plan|country|premium|free|trial|expiry|expires|status|"
    r"member|payment|profile|device|checked|alive|hit)\b", re.I)


def _strip_capture_tail(rest):
    password = (rest or "").strip()
    if "|" in password:
        head, _, tail = password.partition("|")
        if head.strip() and (" " in tail or "[" in tail
                             or _CAPTURE_TAIL_RE.search(tail)):
            password = head
    return password.strip().strip('"').strip("'").strip()


def parse_line(line):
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
    return {"email": email, "password": password}


def parse_accounts_detailed(data, cap=BULK_CAP):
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
        acc = parse_line(line)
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


def cookie_pairs_from_text(text):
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


def parse_cookies(data, filename="", session_names=(),
                  anchor=None):
    """Cookie file -> [{cookies, source}] sessions (zip ok)."""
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
                    sessions.extend(parse_cookies(
                        raw, info.filename, session_names, anchor))
            return sessions[:BULK_CAP]
        except Exception:
            pass
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = data or ""
    pairs = cookie_pairs_from_text(text)
    if not pairs:
        return []
    groups, current = [], {}
    for cname, value in pairs:
        if anchor and cname == anchor and current.get(anchor):
            groups.append(current)
            current = {}
        current[cname] = value
    if current:
        groups.append(current)
    for cookies in groups:
        if not session_names or any(cookies.get(n)
                                    for n in session_names):
            sessions.append({"cookies": cookies,
                             "source": filename or "cookie file"})
    return sessions[:BULK_CAP]


def decode_qr_image(data):
    try:
        import dazn
        return dazn.decode_qr_image(data)
    except Exception:
        return None


_session_local = threading.local()


def make_session(base, referer, cookies=None, cookie_domain=None, proxy=None):
    """Chrome-TLS session; credentials never via free pool.

    Rocket 2026-12-15: thread-local pooled keepalive session per
    (base, proxy) when no cookies are seeded — reused worker
    threads skip DNS+TLS per account. Cookies are cleared and
    headers reset on every checkout so no account state leaks
    into the next check on the same thread."""
    proxy_key = (proxy or os.environ.get("CHECKER_PROXY")
                 or "").strip()
    pool = getattr(_session_local, "pool", None)
    if pool is None:
        pool = _session_local.pool = {}
    key = (base, proxy_key)
    if not cookies and key in pool:
        s = pool[key]
        try:
            s.cookies.clear()
        except Exception:
            pass
        try:
            s.headers.clear()
            s.headers.update(
                {"Accept": "application/json, text/plain, */*",
                 "Origin": base, "Referer": referer})
            if getattr(s, "transport", "") == "requests-plain":
                s.headers["User-Agent"] = _UA
        except Exception:
            pass
        return s
    headers = {"Accept": "application/json, text/plain, */*",
               "Origin": base, "Referer": referer}
    proxy = (proxy or os.environ.get("CHECKER_PROXY") or "").strip()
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
    if cookies:
        for cname, value in cookies.items():
            try:
                if cookie_domain:
                    s.cookies.set(cname, value, domain=cookie_domain)
                else:
                    s.cookies.set(cname, value)
            except Exception:
                try:
                    s.cookies.set(cname, value)
                except Exception:
                    pass
    if not cookies:
        pool[key] = s
    return s


def _is_timeout(exc):
    name = type(exc).__name__.lower()
    return "timeout" in name or "timed out" in str(exc).lower()


def request(s, method, url, **kw):
    """One retry on network error ONLY, never on HTTP reply."""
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


def resp_json(resp):
    try:
        body = resp.json()
        return body if isinstance(body, dict) else {}
    except Exception:
        return {}


def session_cookies(s):
    try:
        return {k: v for k, v in s.cookies.items() if v}
    except Exception:
        return {}


def classify_error(service, status, body_text):
    text = (body_text or "").lower()
    if status == 429 or "too many" in text or \
            "rate limit" in text:
        return ("rate_limited",
                "%s rate-limited the request (HTTP %s)"
                % (service, status))
    if any(k in text for k in ("captcha", "recaptcha",
                               "verify you are human",
                               "are you a robot",
                               "security check")):
        return ("captcha",
                "%s asked for a captcha (HTTP %s) — password "
                "NOT proven wrong" % (service, status))
    if status == 403 and ("access denied" in text
                          or "akamai" in text
                          or "bot" in text):
        return ("bot_blocked",
                "%s bot filter blocked the request (HTTP %s) "
                "— password NOT tested; clean egress needed"
                % (service, status))
    if any(k in text for k in ("not available in your",
                               "outside the united states",
                               "geo", "region")):
        return ("geo_blocked",
                "%s geo/region restriction from this IP "
                "(HTTP %s)" % (service, status))
    return None


def mask_email(value):
    if not value or "@" not in str(value):
        return None
    local, _, domain = str(value).partition("@")
    return (local[:1] + "***@" + domain) if local else "***@" + domain


def scalar(value):
    if value in (None, "", [], {}):
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    text = str(value).strip()
    return text or None


def fmt_date(value):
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


def days_left(date_text):
    if not date_text:
        return None
    try:
        end = datetime.strptime(str(date_text)[:10], "%Y-%m-%d")
        return (end.date()
                - datetime.now(timezone.utc).date()).days
    except Exception:
        return None


def deep(obj, keys, depth=0):
    if depth > 6 or obj is None:
        return None
    wanted = {k.lower() for k in keys}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in wanted and \
                    v not in (None, "", [], {}):
                return v
        for v in obj.values():
            got = deep(v, keys, depth + 1)
            if got not in (None, ""):
                return got
    elif isinstance(obj, list):
        for v in obj:
            got = deep(v, keys, depth + 1)
            if got not in (None, ""):
                return got
    return None


def checked_at():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def account_strength(account):
    cap = (account or {}).get("capture") or account or {}
    cat = classify.categorize(capture=cap)
    rank = {"hit": 3, "on_hold": 2, "expired": 1}.get(cat, 0)
    return (rank,
            1 if cap.get("plan_active") else 0,
            classify.days_left(cap) or 0)


# ---------------------------------------------------------- rendering
def is_missing(value):
    """Missing capture value: hidden from rendering entirely
    (Mohamad 2026-12-15 — hide it, no dash)."""
    if value is None or value == "" or value == [] or value == {}:
        return True
    if isinstance(value, str):
        text = value.strip()
        return (not text or text == "—" or text.startswith("— ")
                or text.startswith("— ("))
    return False


def row_value(cap, key, free_na=()):
    value = (cap or {}).get(key)
    if is_missing(value):
        return None
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return value


def plain_capture(cap, rows, free_na=(), mailpass=None):
    cap = cap or {}
    lines = []
    if mailpass:
        lines.append("Mail:Pass: %s" % mailpass)
    for label, key in rows:
        value = row_value(cap, key, free_na)
        if value is not None:
            lines.append("%s: %s" % (label, value))
    return "\n".join(lines)


# ------------------------------------------- horizontal pipe files
# Mohamad 2026-12-15: results files بالعرض مش طول — ONE line per
# premium account: mail:pass | 🇧🇷 Country (BR) | Plan [..] | ...
# Same format as seller bot capture_line.py. Chat cards stay
# vertical (format_card); FILES are horizontal.
COUNTRY_NAMES = {
    "US": "United States", "GB": "United Kingdom", "BR": "Brazil",
    "IN": "India", "FR": "France", "DE": "Germany", "ES": "Spain",
    "IT": "Italy", "MX": "Mexico", "AR": "Argentina", "CL": "Chile",
    "CO": "Colombia", "PE": "Peru", "VE": "Venezuela", "EC": "Ecuador",
    "GT": "Guatemala", "DO": "Dominican Republic", "HN": "Honduras",
    "PY": "Paraguay", "BO": "Bolivia", "UY": "Uruguay", "CR": "Costa Rica",
    "PA": "Panama", "CU": "Cuba", "PR": "Puerto Rico", "CA": "Canada",
    "AU": "Australia", "NZ": "New Zealand", "JP": "Japan",
    "KR": "South Korea", "ID": "Indonesia", "MY": "Malaysia",
    "PH": "Philippines", "SG": "Singapore", "TH": "Thailand",
    "VN": "Vietnam", "HK": "Hong Kong", "TW": "Taiwan", "CN": "China",
    "EG": "Egypt", "SA": "Saudi Arabia", "AE": "UAE", "QA": "Qatar",
    "KW": "Kuwait", "IQ": "Iraq", "JO": "Jordan", "LB": "Lebanon",
    "PS": "Palestine", "IL": "Israel", "TR": "Turkey", "MA": "Morocco",
    "DZ": "Algeria", "TN": "Tunisia", "NG": "Nigeria",
    "ZA": "South Africa", "KE": "Kenya", "GH": "Ghana", "PL": "Poland",
    "NL": "Netherlands", "BE": "Belgium", "SE": "Sweden", "NO": "Norway",
    "DK": "Denmark", "FI": "Finland", "IE": "Ireland", "PT": "Portugal",
    "AT": "Austria", "CH": "Switzerland", "CZ": "Czechia",
    "HU": "Hungary", "RO": "Romania", "GR": "Greece", "UA": "Ukraine",
    "RU": "Russia", "PK": "Pakistan", "BD": "Bangladesh",
    "LK": "Sri Lanka", "NP": "Nepal", "MM": "Myanmar", "KH": "Cambodia",
    "ZZ": "Unknown",
}


def flag_emoji(code):
    code = str(code or "").strip().upper()
    if len(code) != 2 or not code.isalpha() or code == "ZZ":
        return "🌍"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


def country_label(value):
    """🇧🇷 Brazil (BR) from a code; full names pass through."""
    text = str(value or "").strip()
    if is_missing(text):
        return None
    code = text.upper()
    if len(code) == 2 and code.isalpha():
        return "%s %s (%s)" % (flag_emoji(code),
                               COUNTRY_NAMES.get(code, code), code)
    return text


def _pipe_value(value):
    if is_missing(value):
        return None
    if value is True:
        return "Yes"
    if value is False:
        return "No"
    if isinstance(value, (list, tuple)):
        parts = []
        for v in value:
            if isinstance(v, dict):
                name = v.get("name") or v.get("username") or "?"
                uid = v.get("user_id") or v.get("id")
                crown = "👑 " if str(v.get("role") or "").lower() \
                    == "owner" else ""
                parts.append("%s%s%s" % (
                    crown, name,
                    " — %s" % uid if uid else ""))
            else:
                parts.append(str(v))
        value = ", ".join(p for p in parts if not is_missing(p))
    elif isinstance(value, dict):
        value = ", ".join("%s: %s" % kv for kv in value.items()
                          if not is_missing(kv[1]))
    text = str(value).replace("|", "/").replace("\r", " ") \
        .replace("\n", " ").strip()
    return None if is_missing(text) else text


def _pipe_label(label):
    # Strip leading emoji/symbols: "💳 Card Last4" -> "Card Last4".
    text = re.sub(r"^[^0-9A-Za-z]+", "", str(label or "")).strip()
    return text or str(label or "Field")


def payment_label(cap):
    cap = cap or {}
    pay = cap.get("payment") if isinstance(
        cap.get("payment"), dict) else {}
    parts = []
    method = cap.get("payment_method") or pay.get("method") \
        or pay.get("type")
    if method:
        parts.append(str(method))
    brand = cap.get("card_brand") or cap.get("payment_brand") \
        or pay.get("brand")
    last4 = cap.get("card_last4") or cap.get("payment_last4") \
        or cap.get("last4") or pay.get("last4")
    if brand:
        parts.append(str(brand))
    if last4:
        parts.append("****%s" % str(last4)[-4:])
    for key, name in (("paypal", "PayPal"), ("pix", "Pix"),
                      ("upi", "UPI")):
        if cap.get(key):
            parts.append("%s: %s" % (name, cap[key]))
    if not parts and cap.get("payment_source"):
        parts.append("via %s" % cap["payment_source"])
    if not parts and cap.get("payment_name"):
        parts.append(str(cap["payment_name"]))
    if not parts and cap.get("payment_display"):
        parts.append(str(cap["payment_display"]))
    return _pipe_value(" ".join(parts) if parts else None)


def pipe_line(cap, rows, free_na=(), mailpass=None, lead=None):
    """ONE horizontal line: mail:pass | 🇧🇷 Country (BR) | Plan [..]

    Present capture rows pipe-separated (missing hidden);
    country rides right after the lead with its flag, and a
    combined Payment [brand ****last4/PayPal/Pix/UPI] segment is
    added when payment data exists. ``lead`` overrides the first
    segment (cookie services: account name / email).
    """
    cap = cap or {}
    first = lead or mailpass or cap.get("email_masked") \
        or mask_email(cap.get("email")) or cap.get("email") or "?"
    segments = [str(first).replace("\n", " ").strip()]
    reason = classify.problem_reason(cap)
    if reason:
        segments.append("Reason [%s]" % reason)
    country = cap.get("country") or cap.get("country_code")
    if country_label(country) is not None:
        segments.append("Country [%s]" % country_label(country))
    pay = payment_label(cap)
    if pay is not None:
        segments.append("Payment [%s]" % pay)
    seen_labels = set()
    for label, key in rows or []:
        if key in ("country", "country_code", "email_masked",
                   "email"):
            continue  # already the lead / country segment
        rendered = _pipe_value(row_value(cap, key, free_na))
        if rendered is not None:
            seen_labels.add(_pipe_label(label).lower()
                            .replace(" ", "").replace("-", ""))
            segments.append("%s [%s]" % (
                _pipe_label(label), rendered))
    # Expiry/DaysLeft/AutoRenew/OnHold/Trial from aliases when
    # the service rows lack them (hide-missing, never invented).
    for label, value in classify.derived_rows(cap):
        if label.lower() in seen_labels:
            continue
        rendered = _pipe_value(value)
        if rendered is not None:
            segments.append("%s [%s]" % (label, rendered))
    return " | ".join(segments)


def format_card(service, emoji, cap, rows, groups, free_na=(),
                footer=None):
    cap = cap or {}
    labels = {key: label for label, key in rows}
    sections = []
    for header, slot, fallback, keys in groups:
        rows_out = [(labels[k], row_value(cap, k, free_na))
                    for k in keys if k in labels
                    and row_value(cap, k, free_na) is not None]
        if rows_out:
            sections.append({
                "header": header, "slot": slot,
                "fallback": fallback, "rows": rows_out})
    have = {str(label).lower().replace(" ", "")
            .replace("-", "")
            for sec in sections
            for label, _v in sec.get("rows") or []}
    derived = [(label, value)
               for label, value in classify.derived_rows(cap)
               if label.lower() not in have]
    if derived:
        sections.append({"header": "Subscription",
                         "slot": "calendar",
                         "fallback": "📅", "rows": derived})
    title = "%s capture" % service
    if cap.get("plan"):
        title += " — %s" % cap["plan"]
    return uiformat.capture_card(title, sections, footer=footer,
                                 title_slot="success",
                                 title_fallback=emoji)


def format_failure(service, emoji, verdict, detail, cmd):
    msgs = {
        "wrong_password": "%s rejected the email/password."
                          % service,
        "bot_blocked": ("%s bot filter blocked the request — "
                        "password NOT tested. Clean egress "
                        "needed, not a new password." % service),
        "rate_limited": "%s rate-limited — wait and retry once."
                        % service,
        "captcha": ("%s asked for a captcha — requests login "
                    "cannot pass it; password NOT proven wrong."
                    % service),
        "geo_blocked": ("%s geo/region restriction from this "
                        "IP — needs egress in the account's "
                        "country." % service),
        "network_timeout": ("%s timed out — password NOT "
                            "tested. Retry once." % service),
        "network": "Network error reaching %s — password NOT "
                   "tested." % service,
        "login_rejected": "%s rejected the login — not proven "
                          "wrong password." % service,
        "session_expired": ("%s session expired/dead — check "
                            "again with /%s (fresh mail:pass "
                            "or cookie file)." % (service, cmd)),
        "invalid_code": "%s did not recognise that TV code "
                        "(wrong or expired)." % service,
        "no_accounts": "No %s account loaded — send /%s and "
                       "check first." % (service, cmd),
        "tv_not_proven": ("%s TV approval is not live-proven "
                          "from the bot yet — see below."
                          % service),
        "approval_sent_unconfirmed": (
            "%s TV — approval sent, check TV." % service),
    }
    bullets = [msgs.get(verdict, "%s check failed." % service)]
    if detail and detail not in bullets[0]:
        bullets.append(detail)
    return uiformat.capture_card(
        "%s check failed" % service,
        [{"header": "What happened", "slot": "error",
          "fallback": "❌", "bullets": bullets}],
        title_slot="error", title_fallback=emoji)


def counts(results):
    """Hits/Free/On-Hold/Expired/Bad/Retrying (classify)."""
    return classify.counts(results)


def format_progress(service, emoji, done, total, hits=0,
                    premium=0, free=0, failed=0,
                    stage="checking", skipped=0,
                    elapsed_s=None, last_hits=None,
                    bad=None, errors=None, on_hold=0,
                    expired=0, results=None):
    # Mohamad's exact boxed 2x2 + On-Hold/Expired line below.
    # Hits are premium-active only. ``results`` (when given)
    # recomputes every category centrally.
    if results is not None:
        c = classify.counts(results)
        premium, free = c["hit"], c["free"]
        bad, errors = c["bad"], c["retrying"]
        on_hold, expired = c["on_hold"], c["expired"]
    if bad is None:
        bad = failed - (errors or 0)
    if errors is None:
        errors = max(0, failed - bad)
    return uiformat.progress_card(
        service, done, total, hits=premium, bad=bad, free=free,
        errors=errors, elapsed_s=elapsed_s, last_hits=last_hits,
        stage=stage, on_hold=on_hold, expired=expired)


def format_summary(service, emoji, tv_cmd, results, total,
                   meta=None, stopped=None):
    meta = meta or {}
    c = counts(results)
    bullets = [
        "Checked: %d/%d" % (len(results), total),
        "✅ Hits: %d  (👑 Premium active)" % c["hit"],
        "🆓 Free: %d" % c["free"],
        "⏸ On-Hold: %d" % c["on_hold"],
        "⌛ Expired: %d" % c["expired"],
        "⛔ Problem: %d" % c["problem"],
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
    if stopped == "stopped by user":
        bullets.append(
            "🛑 Stopped by you — %d account(s) not checked. "
            "Partial results below."
            % max(0, total - len(results)))
    elif stopped:
        bullets.append(
            "⏸ Stopped early (%s) — %d account(s) not checked. "
            "Partial results below; wait before retrying the "
            "rest." % (stopped, max(0, total - len(results))))
    if c["alive"]:
        bullets.append("Premium-active hits saved for /%s "
                       "(strongest first, 12h); on-hold/"
                       "expired/free not loaded." % tv_cmd)
    bullets.append("Hits file = premium active only; Free / "
                   "On-Hold / Expired each get their own "
                   "separate file (never mixed into hits).")
    return uiformat.capture_card(
        "%s bulk check done" % service,
        [{"header": "Summary", "slot": "success",
          "fallback": emoji, "bullets": bullets}],
        title_slot="success", title_fallback=emoji)


def render_results(service, rows, free_na, results,
                   source_name="", meta=None, stopped=None,
                   total=None):
    meta = meta or {}
    c = counts(results)
    lines = ["%s check results" % service,
             "Source: %s" % (source_name or "bot input"),
             "Checked: %d/%d  %s"
             % (len(results),
                total if total is not None else len(results),
                classify.summary_line(results))]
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
                 "On-Hold / Expired are in their separate "
                 "files.")
    lines.append("")
    premium_results = classify.by_category(results, "hit")
    # Horizontal: ONE pipe line per premium account.
    for r in premium_results:
        cap = r.get("capture") or {}
        mailpass = r.get("mailpass") if r.get("alive") else None
        lines.append(pipe_line(cap, rows, free_na,
                               mailpass=mailpass))
    return "\n".join(lines) + "\n"


def free_results(results):
    """Alive free only (expired/on-hold have their own files)."""
    return classify.by_category(results, "free")


def premium_results(results):
    """Premium ACTIVE hits only — on-hold/expired excluded."""
    return classify.by_category(results, "hit")


def on_hold_results(results):
    return classify.by_category(results, "on_hold")


def expired_results(results):
    return classify.by_category(results, "expired")


def problem_results(results):
    return classify.by_category(results, "problem")


_CATEGORY_FILE = {
    "free": ("FREE", "🆓"),
    "on_hold": ("ON-HOLD", "⏸"),
    "expired": ("EXPIRED", "⌛"),
    "problem": ("PROBLEM", "⛔"),
}


def render_category_results(service, rows, free_na, results,
                            category, source_name=""):
    """One horizontal pipe line per account in ``category``,
    mail:pass + capture, missing fields hidden."""
    title, _emoji = _CATEGORY_FILE[category]
    picked = classify.by_category(results, category)
    lines = ["%s %s accounts" % (service, title),
             "Source: %s" % (source_name or "bot input"),
             "%s: %d (premium-active hits are in the "
             "separate hits file)" % (title, len(picked)),
             ""]
    for r in picked:
        lines.append(pipe_line(r.get("capture") or {}, rows,
                               free_na,
                               mailpass=r.get("mailpass")))
    return "\n".join(lines) + "\n"


def render_free_results(service, rows, free_na, results,
                        source_name=""):
    return render_category_results(
        service, rows, free_na, results, "free", source_name)


def render_on_hold_results(service, rows, free_na, results,
                           source_name=""):
    return render_category_results(
        service, rows, free_na, results, "on_hold",
        source_name)


def render_expired_results(service, rows, free_na, results,
                           source_name=""):
    return render_category_results(
        service, rows, free_na, results, "expired",
        source_name)


def _write_category_folder(zf, service, rows, free_na, results,
                           category, source_name=""):
    picked = classify.by_category(results, category)
    if not picked:
        return 0
    folder = category  # free/ on_hold/ expired/
    zf.writestr("%s/%s.txt" % (folder, folder),
                render_category_results(
                    service, rows, free_na, results, category,
                    source_name))
    for i, r in enumerate(picked, 1):
        zf.writestr("%s/captures/%03d_%s.txt"
                    % (folder, i, folder),
                    pipe_line(r.get("capture") or {}, rows,
                              free_na,
                              mailpass=r.get("mailpass"))
                    + "\n")
    return len(picked)


def _write_free_folder(zf, service, rows, free_na, results,
                       source_name=""):
    return _write_category_folder(
        zf, service, rows, free_na, results, "free",
        source_name)


def _write_all_category_folders(zf, service, rows, free_na,
                                results, source_name=""):
    return sum(_write_category_folder(
        zf, service, rows, free_na, results, cat, source_name)
        for cat in ("free", "on_hold", "expired", "problem"))


def build_zip(service, rows, free_na, results, source_name=""):
    alive = premium_results(results)
    if not alive and not (free_results(results)
                          or on_hold_results(results)
                          or expired_results(results)
                          or problem_results(results)):
        return None
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if alive:
            zf.writestr("hits.txt", render_results(
                service, rows, free_na, results, source_name))
            for i, r in enumerate(alive, 1):
                zf.writestr(
                    "captures/%03d_premium.txt" % i,
                    pipe_line(r.get("capture") or {}, rows,
                              free_na,
                              mailpass=r.get("mailpass")) + "\n")
        _write_all_category_folders(
            zf, service, rows, free_na, results, source_name)
    return buf.getvalue()


def build_premium_zip(service, rows, free_na, results,
                      source_name=""):
    premium = premium_results(results)
    if not premium and not (free_results(results)
                            or on_hold_results(results)
                            or expired_results(results)
                          or problem_results(results)):
        return None
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if premium:
            zf.writestr("premium.txt", render_results(
                service, rows, free_na, results, source_name))
            for i, r in enumerate(premium, 1):
                zf.writestr(
                    "captures/%03d_premium.txt" % i,
                    pipe_line(r.get("capture") or {}, rows,
                              free_na,
                              mailpass=r.get("mailpass")) + "\n")
        # FREE accounts separate folder, never in premium.txt.
        _write_all_category_folders(
            zf, service, rows, free_na, results, source_name)
    return buf.getvalue()
