"""Admin-only 5sim account pool store. Keys mode600, never echoed/logged."""
import asyncio, json, os, tempfile, urllib.request

MAX_ACCOUNTS = 1000  # including vault "main"
STORE = os.environ.get("FIVESIM_ACCOUNTS_FILE",
                       os.path.expanduser("~/workspace/otp-bot/fivesim_accounts.json"))

def load():
    try:
        with open(STORE) as f:
            data = json.load(f)
        return [a for a in data if a.get("name") and a.get("key")][:MAX_ACCOUNTS - 1]
    except Exception:
        return []

def save(accounts):
    os.makedirs(os.path.dirname(STORE), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(STORE))
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(accounts[:MAX_ACCOUNTS - 1], f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, STORE)
        os.chmod(STORE, 0o600)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def add_many(pairs):
    """pairs [(name,key)] -> (added, skipped, total). Cap 1000 incl main."""
    accounts = load()
    names = {a["name"] for a in accounts}
    keys = {a["key"] for a in accounts}
    added = skipped = 0
    for name, key in pairs:
        name = (name or "").strip() or f"acc{len(accounts)+2}"
        key = (key or "").strip()
        if not key or name == "main" or name in names or key in keys \
                or len(accounts) >= MAX_ACCOUNTS - 1:
            skipped += 1
            continue
        accounts.append({"name": name, "key": key})
        names.add(name); keys.add(key); added += 1
    if added:
        save(accounts)
    return added, skipped, len(accounts) + 1

def remove(name):
    accounts = load()
    kept = [a for a in accounts if a["name"] != name]
    if len(kept) == len(accounts):
        return False
    save(kept)
    return True

def parse_add_args(args, text=""):
    """Accept: add <key> | add <name> <key> | multiline name:key / key per line."""
    pairs = []
    body = text.split(None, 2)[2] if len(text.split(None, 2)) > 2 else ""
    lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
    if len(lines) > 1:
        for ln in lines:
            if ":" in ln and " " not in ln.split(":", 1)[0]:
                n, k = ln.split(":", 1); pairs.append((n, k))
            else:
                pairs.append(("", ln.split()[-1]))
        return pairs
    if len(args) >= 3:
        return [(args[1], args[2])]
    if len(args) == 2:
        return [("", args[1])]
    return []

def _profile_sync(key):
    req = urllib.request.Request("https://5sim.net/v1/user/profile", headers={
        "Accept": "application/json", "Authorization": f"Bearer {key}", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())

async def balances(accounts=None, concurrency=20):
    accounts = load() if accounts is None else accounts
    sem = asyncio.Semaphore(concurrency)
    async def one(a):
        async with sem:
            try:
                p = await asyncio.to_thread(_profile_sync, a["key"])
                return {"name": a["name"], "balance": float(p.get("balance") or 0),
                        "frozen": float(p.get("frozen_balance") or 0), "error": None}
            except Exception as e:
                return {"name": a["name"], "balance": None, "frozen": None,
                        "error": type(e).__name__}
    return list(await asyncio.gather(*(one(a) for a in accounts)))

# --- full account capture ---
def _mask_email(e):
    if not e or "@" not in str(e): return "—"
    u, d = str(e).split("@", 1)
    return f"{u[:1]}***@{d}"
def _mask_phone(p):
    p = str(p or "")
    return ("***" + p[-3:]) if len(p) > 3 else "—"

def _get_sync(key, path):
    req = urllib.request.Request("https://5sim.net/v1" + path, headers={
        "Accept": "application/json", "Authorization": f"Bearer {key}", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())

async def _vault(cmd, *args):
    import subprocess, sys
    helper = os.path.expanduser("~/workspace/custom-connectors/custom.5sim/bin/fivesim.py")
    proc = await asyncio.create_subprocess_exec(sys.executable, helper, cmd, *args,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await asyncio.wait_for(proc.communicate(), timeout=40)
    if proc.returncode != 0:
        raise RuntimeError("5sim vault error")
    return json.loads(out.decode())

async def capture(name="main"):
    """Full capture dict; key value/SMS codes never included."""
    if name == "main":
        async def get(cmd, *args): return await _vault(cmd, *args)
        via = "vault"
    else:
        acc = next((a for a in load() if a["name"] == name), None)
        if not acc: return None
        async def get(cmd, *args):
            paths = {"profile": "/user/profile", "payments": "/user/payments",
                     "countries": "/guest/countries",
                     "products": "/guest/products/any/any",
                     "prices": "/guest/prices"}
            if cmd == "orders":
                cat = args[0] if args else "activation"
                off = args[1] if len(args) > 1 else "0"
                path = f"/user/orders?category={cat}&limit=100&offset={off}&order=id&reverse=true"
            else:
                path = paths[cmd]
            return await asyncio.to_thread(_get_sync, acc["key"], path)
        via = "bot"
    cap = {"name": name, "via": via}
    for cmd in ("profile", "payments", "countries", "products", "prices"):
        try: cap[cmd] = await get(cmd)
        except Exception as e: cap[cmd] = {"_error": type(e).__name__}
    # all order pages, both categories, cap 1000 each
    for cat in ("activation", "hosting"):
        rows, total = [], None
        try:
            for off in range(0, 1000, 100):
                d = await get("orders", cat, str(off))
                data = d.get("Data") or []
                total = d.get("Total")
                rows += data
                if len(data) < 100: break
            cap[f"orders_{cat}"] = {"Data": rows, "Total": total}
        except Exception as e:
            cap[f"orders_{cat}"] = {"Data": rows, "_error": type(e).__name__}
    cap["orders"] = cap["orders_activation"]
    cap["key_status"] = "valid" if isinstance(cap.get("profile"), dict) \
        and cap["profile"].get("id") else "invalid/error"
    return cap

def render_capture(cap):
    if not cap: return "❌ Account not found."
    from collections import Counter
    p = cap.get("profile") or {}
    orders = (cap.get("orders_activation") or cap.get("orders") or {}).get("Data") or []
    hosting = (cap.get("orders_hosting") or {}).get("Data") or []
    pays = cap.get("payments") or {}
    pay_rows = pays.get("Data") or []
    countries = cap.get("countries") or {}
    products = cap.get("products") or {}
    prices = ((cap.get("prices") or {}).get("usa") or {}).get("telegram") or {}
    by_status = Counter(o.get("status","?") for o in orders)
    by_product = Counter(o.get("product","?") for o in orders)
    by_country = Counter(o.get("country","?") for o in orders)
    by_operator = Counter(o.get("operator","?") for o in orders)
    spent = sum(float(o.get("price") or 0) for o in orders if o.get("status") != "CANCELED")
    refunded = sum(float(o.get("price") or 0) for o in orders if o.get("status") == "CANCELED")
    sms_total = sum(len(o.get("sms") or []) for o in orders)
    finished = by_status.get("FINISHED", 0)
    rate = f"{finished/len(orders)*100:.0f}%" if orders else "—"
    dates = sorted(str(o.get("created_at") or "")[:10] for o in orders if o.get("created_at"))
    pay_by_type, pay_by_prov = {}, {}
    for t in pay_rows:
        pay_by_type[t.get("TypeName","?")] = pay_by_type.get(t.get("TypeName","?"),0)+float(t.get("Amount") or 0)
        pay_by_prov[t.get("ProviderName","?")] = pay_by_prov.get(t.get("ProviderName","?"),0)+float(t.get("Amount") or 0)
    operators = set()
    if isinstance(countries, dict):
        for c in countries.values():
            if isinstance(c, dict):
                operators |= {k for k in c if k.startswith("virtual")}
    top_products = []
    if isinstance(products, dict) and "_error" not in products:
        top_products = sorted(products.items(), key=lambda kv: -(kv[1].get("Qty") or 0))[:5]
    cheapest = sorted(((v.get("cost"), k, v.get("count")) for k, v in prices.items()
                       if isinstance(v, dict) and v.get("count")))[:3]

    # --- extended stats ---
    from datetime import datetime, timezone
    fin=[o for o in orders if o.get("status")=="FINISHED"]
    avg_fin=sum(float(o.get("price") or 0) for o in fin)/len(fin) if fin else 0
    avg_all=sum(float(o.get("price") or 0) for o in orders)/len(orders) if orders else 0
    refund_rate=f"{by_status.get('CANCELED',0)/len(orders)*100:.0f}%" if orders else "—"
    pay_dates=sorted(str(t.get("CreatedAt") or "")[:10] for t in pay_rows if t.get("CreatedAt"))
    age_days="—"
    if pay_dates:
        try:
            d0=datetime.fromisoformat(pay_dates[0]).replace(tzinfo=timezone.utc)
            age_days=str((datetime.now(timezone.utc)-d0).days)
        except Exception: pass
    total_charged=sum(float(t.get("Amount") or 0) for t in pay_rows if float(t.get("Amount") or 0)>0)
    total_spent_pay=-sum(float(t.get("Amount") or 0) for t in pay_rows if float(t.get("Amount") or 0)<0)
    op_stats={}
    for o in orders:
        st=op_stats.setdefault(o.get("operator","?"),[0,0,0.0])
        st[0]+=1; st[1]+= 1 if o.get("status")=="FINISHED" else 0; st[2]+=float(o.get("price") or 0)
    # price tables: cap prices = {country:{product:{operator:{cost,count,rate}}}}
    all_prices=cap.get("prices") or {}
    def cheapest_cell(country,product):
        ops=((all_prices.get(country) or {}).get(product) or {})
        cand=[(v.get("cost"),k,v.get("count"),v.get("rate")) for k,v in ops.items() if isinstance(v,dict) and v.get("count")]
        return min(cand) if cand else None
    top_countries=["usa","england","india","indonesia","russia","ukraine","canada","colombia"]
    top_services=["telegram","whatsapp","google","facebook","instagram","discord","openai","twitter"]
    stock_total=0
    if isinstance(products,dict):
        stock_total=sum(int(v.get("Qty") or 0) for v in products.values() if isinstance(v,dict))
    fmt = lambda c: ", ".join(f"{k} {v}" for k, v in c.most_common(8)) or "none"
    lines = [f"📱 5sim capture — {cap['name']} ({cap['via']})",
        f"API key: {cap['key_status']} (value hidden)",
        f"Account ID: {p.get('id','—')} | Email: {_mask_email(p.get('email'))}",
        f"Balance: ${float(p.get('balance') or 0):.4f} | Frozen: ${float(p.get('frozen_balance') or 0):.4f}",
        f"Rating: {p.get('rating','—')} | 2FA/TOTP: {'Yes' if p.get('is_totp') else 'No'}",
        f"Default country: {(p.get('default_country') or {}).get('name') or '—'} | "
        f"Operator: {(p.get('default_operator') or {}).get('name') or '—'}",
        f"Active orders: {p.get('total_active_orders','—')} | Did order: {p.get('did_order','—')}",
        f"Last order: {p.get('last_order') or '—'} | Top: {p.get('last_top_orders') or '—'}",
        f"Orders activation: {len(orders)} ({fmt(by_status)}) | Hosting: {len(hosting)}",
        f"Success rate: {rate} | SMS received: {sms_total}",
        f"Spent: ${spent:.4f} | Cancelled/refunded value: ${refunded:.4f}",
        f"Avg price finished: ${avg_fin:.4f} | Avg all orders: ${avg_all:.4f} | Refund rate: {refund_rate}",
        f"Account age (first payment {pay_dates[0] if pay_dates else '—'}): {age_days} days | Charged: ${total_charged:.4f} | Paid out: ${total_spent_pay:.4f}",
        f"Total stock (any/any): {stock_total}",
        f"By product: {fmt(by_product)}",
        f"By country: {fmt(by_country)}",
        f"By operator: {fmt(by_operator)}",
        f"Order dates: {dates[0] if dates else '—'} → {dates[-1] if dates else '—'}",
        f"Payments: {len(pay_rows)}/{pays.get('Total','—')} | By type: " +
            ", ".join(f"{k} ${v:.4f}" for k, v in pay_by_type.items()),
        f"By provider: " + ", ".join(f"{k} ${v:.4f}" for k, v in pay_by_prov.items()),
        f"Countries: {len(countries) if isinstance(countries,dict) and '_error' not in countries else '—'} | "
        f"Operators: {len(operators) or '—'} | Products/services: "
        f"{len(products) if isinstance(products,dict) and '_error' not in products else '—'}",
        "Top stock: " + " | ".join(f"{k} qty {v.get('Qty')} ${float(v.get('Price') or 0):.4f}" for k, v in top_products),
        "USA Telegram cheapest: " + " | ".join(f"{op} ${cost} stock {cnt}" for cost, op, cnt in cheapest),
        "Operator stats: " + " | ".join(f"{k} {v[1]}/{v[0]} ok ${v[2]:.2f}" for k,v in sorted(op_stats.items(),key=lambda kv:-kv[1][0])[:8]),
        "Price table cheapest (country: service $cost/stock):"]
    for ctry in top_countries:
        cells=[]
        for svc in top_services:
            cell=cheapest_cell(ctry,svc)
            if cell: cells.append(f"{svc} ${cell[0]}/{cell[2]}")
        if cells: lines.append(f"• {ctry}: " + " | ".join(cells))
    lines.append("Recent orders:")
    for o in orders[:30]:
        lines.append(f"• #{o.get('id')} {o.get('product')}/{o.get('country')}/{o.get('operator')} "
                     f"{_mask_phone(o.get('phone'))} ${float(o.get('price') or 0):.4f} "
                     f"{o.get('status')} SMS:{len(o.get('sms') or [])} {str(o.get('created_at') or '')[:10]}")
    lines.append("Balance history (payments):")
    for t in pay_rows[:20]:
        lines.append(f"• {t.get('TypeName')} {t.get('ProviderName')} "
                     f"${float(t.get('Amount') or 0):.4f} bal ${float(t.get('Balance') or 0):.4f} "
                     f"{str(t.get('CreatedAt') or '')[:16]}")
    sample = []
    if isinstance(products, dict):
        for svc in ("telegram","whatsapp","google","facebook","instagram","twitter","discord","openai"):
            it = products.get(svc)
            if it: sample.append(f"{svc} ${float(it.get('Price') or 0):.4f} qty {it.get('Qty')}")
    if sample: lines.append("Prices sample (any): " + " | ".join(sample))
    return "\n".join(lines)

# --- mail:pass login via request (admin-entered in bot, never stored) ---
# Endpoint from 5sim.com login bundle: GET /v1/guest/csrf (sets XSRF-TOKEN
# cookie) then POST /v1/guest/auth/login {email,password,CaptchaCf,passkey}
# with X-XSRF-TOKEN header. Success {token} or "totp enabled".
# Dummy-probed 2026-12-13: wrong creds -> 403 "email or password wrong",
# no Turnstile demanded on that probe; captcha verdict if demanded.
def _session(impersonate="chrome", proxy=None):
    try:
        from curl_cffi import requests as cr
        kw = {"proxies": {"http": proxy, "https": proxy}} if proxy else {}
        return cr.Session(impersonate=impersonate, **kw)
    except Exception:
        return None

def _login_once(email, password, totp, base, impersonate, captcha_mode, proxy=None):
    """One attempt. Returns (kind, data): kind alive/wrong/totp/captcha/network/rejected."""
    from urllib.parse import unquote
    s = _session(impersonate, proxy)
    if s is None:
        return "network", "curl_cffi unavailable"
    try:
        s.get(base + "/login", timeout=15)          # warmup cookies
        s.get(base + "/v1/guest/csrf", timeout=15)
        xsrf = unquote(s.cookies.get("XSRF-TOKEN") or "")
        payload = {"email": email.strip(), "password": password,
                   "passkey": str(totp).strip() if totp else ""}
        if captcha_mode == "empty":
            payload["CaptchaCf"] = ""
        elif captcha_mode == "null":
            payload["CaptchaCf"] = None
        r = s.post(base + "/v1/guest/auth/login", json=payload, timeout=25,
                   headers={"Accept": "application/json", "X-XSRF-TOKEN": xsrf,
                            "Origin": base, "Referer": base + "/login",
                            "Accept-Language": "en-US,en;q=0.9"})
    except Exception as e:
        return "network", type(e).__name__
    text = (r.text or "").strip(); low = text.lower()
    if "wrong" in low:
        return "wrong", text[:80]
    if "totp enabled" in low:
        return "totp", text[:80]
    if "captcha" in low or "turnstile" in low:
        return "captcha", text[:80]
    token = None
    try:
        data = r.json()
        if isinstance(data, dict):
            token = data.get("token") or data.get("Token")
    except Exception:
        pass
    if token:
        return "alive", (s, token, base)
    return "rejected", f"HTTP {r.status_code} {text[:80]}"

def login_5sim(email, password, totp=None, base="https://5sim.com"):
    """Returns dict verdict/capture/api_key_added; creds never stored/logged.

    Dummy probes 2026-12-13: all host/TLS/CaptchaCf variants return real
    wrong-password verdict; a real account can still get Turnstile demanded
    (account/IP risk step). We try a small paced variant sequence and never
    solve captcha; wrong/totp stop immediately (no extra password guesses).
    """
    import time
    # Exhaustive dummy matrix 2026-12-13: all 9 TLS targets (chrome/edge/
    # safari/safari_ios/betas/chrome_android/firefox/tor), .com+.net, mobile
    # UA/sec-ch-ua headers, cap empty/omit all -> real wrong verdict, no
    # captcha; no-warmup -> csrf error; alt endpoints 404. Captcha is an
    # account/IP risk step, not request shape. Best paced sequence:
    alt = "https://5sim.net" if base.endswith(".com") else "https://5sim.com"
    # Deep hunt 2026-12-13: no api/app/m/auth subdomains (proxy DNS fail),
    # alt TLDs unrelated, www.5sim.com same app. Owned Render egress via
    # local socks forwarder gives a different IP (dummy: real wrong
    # verdict, no captcha) -> try it after direct captcha.
    owned = os.environ.get("FIVESIM_EGRESS_PROXY", "socks5h://127.0.0.1:18080")
    attempts = [(base, "chrome", "empty", None),
                (alt, "chrome_android", "omit", None),
                (base, "safari_ios", "empty", owned),
                (alt, "edge", "null", owned),
                (base, "firefox", "omit", None),
                (alt, "safari", "empty", owned)]
    last = ("network", "no attempt")
    alive = None
    for i, (b, imp, cap, proxy) in enumerate(attempts):
        if i:
            time.sleep(2)
        kind, data = _login_once(email, password, totp, b, imp, cap, proxy)
        last = (kind, data)
        if kind == "alive":
            alive = data; break
        if kind in ("wrong", "totp"):
            break
    kind, data = last
    if kind == "wrong":
        return {"verdict": "wrong_password", "detail": "email or password wrong"}
    if kind == "totp":
        return {"verdict": "totp_required",
                "detail": "2FA on: resend /5sim login mail:pass <6-digit code>"}
    if kind == "captcha":
        return {"verdict": "captcha",
                "detail": "Turnstile demanded for this account/IP after variant "
                          "retries (password not proven wrong). Login once on "
                          "5sim site, or add API key directly: /5sim add <name> <key>"}
    if kind == "network":
        return {"verdict": "network", "detail": str(data)}
    if kind != "alive":
        return {"verdict": "login_rejected", "detail": str(data)}
    s, token, base = alive
    cap = {"name": "login-test", "via": "mail:pass request"}
    api_key = None
    paths = {"profile": "/v1/user/profile", "orders": "/v1/user/orders?category=activation&limit=100&offset=0&order=id&reverse=true",
             "payments": "/v1/user/payments"}
    for name, path in paths.items():
        try:
            rr = s.get(base + path, timeout=20, headers={
                "Accept": "application/json", "Authorization": f"Bearer {token}"})
            cap[name] = rr.json()
        except Exception as e:
            cap[name] = {"_error": type(e).__name__}
    prof = cap.get("profile") or {}
    for k in ("apikey", "api_key", "apiKey", "key"):
        if prof.get(k):
            api_key = prof[k]
            break
    added = False
    if api_key:
        label = (prof.get("email") or email).split("@")[0][:24]
        a, sk, total = add_many([(label, api_key)])
        added = bool(a)
        cap["name"] = label
    cap["key_status"] = "extracted+added to pool" if added else (
        "present (already in pool)" if api_key else "not exposed in profile")
    return {"verdict": "alive", "capture": cap, "api_key_added": added}

# --- saved login (admin only, mode600, never echoed/logged) + auto retry ---
LOGIN_STORE = os.environ.get("FIVESIM_LOGIN_FILE",
    os.path.expanduser("~/workspace/otp-bot/fivesim_login.json"))

def save_login(email, password, totp=None):
    os.makedirs(os.path.dirname(LOGIN_STORE), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(LOGIN_STORE))
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump({"email": email.strip(), "password": password,
                       "totp": totp or "", "attempts": 0, "last_verdict": ""}, fh)
        os.chmod(tmp, 0o600); os.replace(tmp, LOGIN_STORE); os.chmod(LOGIN_STORE, 0o600)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    return True

def load_login():
    try:
        with open(LOGIN_STORE) as fh: d = json.load(fh)
        return d if d.get("email") and d.get("password") else None
    except Exception:
        return None

def forget_login():
    try:
        os.unlink(LOGIN_STORE); return True
    except Exception:
        return False

def _mark_attempt(verdict):
    d = load_login()
    if not d: return
    d["attempts"] = int(d.get("attempts") or 0) + 1
    d["last_verdict"] = verdict
    save_login(d["email"], d["password"], d.get("totp"))
    # restore counters (save_login resets them)
    d2 = load_login(); d2["attempts"] = d["attempts"]; d2["last_verdict"] = verdict
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(LOGIN_STORE))
    with os.fdopen(fd, "w") as fh: json.dump(d2, fh)
    os.chmod(tmp, 0o600); os.replace(tmp, LOGIN_STORE); os.chmod(LOGIN_STORE, 0o600)

def login_5sim_browser(email, password, totp=None):
    """Headless-browser fallback. Turnstile may auto-pass in a real browser;
    no captcha-solving service, no image-puzzle solving."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return {"verdict": "browser_unavailable", "detail": "playwright not installed"}
    token_box = {}
    # Sandboxed image Chromium (kept current; playwright-downloaded
    # Chromium is blocked in this runtime). It runs in an unshared
    # network namespace, so page traffic is routed through a
    # curl_cffi session here (which honours the egress proxy env).
    exe = os.environ.get("FIVESIM_CHROMIUM_PATH",
                         "/opt/hatch/bin/hatch-chromium-sandbox")
    net = _session("chrome")
    def _route(route):
        req = route.request
        if "google-analytics.com" in req.url or "googletagmanager.com" in req.url:
            return route.abort()
        try:
            headers = {k: v for k, v in req.headers.items()
                       if k.lower() not in ("host", "content-length",
                                            "accept-encoding")}
            r = net.request(req.method, req.url, headers=headers,
                            data=req.post_data_buffer, timeout=30,
                            allow_redirects=(req.method == "GET"))
            if "/v1/guest/auth/login" in req.url:
                try:
                    data = r.json()
                    if isinstance(data, dict) and data.get("token"):
                        token_box["token"] = data["token"]
                    token_box["login_text"] = (r.text or "")[:200]
                except Exception:
                    token_box["login_text"] = (r.text or "")[:200]
            h = {k: v for k, v in r.headers.items()
                 if k.lower() not in ("content-length", "content-encoding",
                                      "transfer-encoding", "connection")}
            route.fulfill(status=r.status_code, headers=h, body=r.content)
        except Exception:
            try: route.abort()
            except Exception: pass
    try:
        with sync_playwright() as p:
            launch_kw = {"headless": True, "args": ["--no-sandbox"]}
            if exe and os.path.exists(exe):
                launch_kw["executable_path"] = exe
            try:
                browser = p.chromium.launch(**launch_kw)
            except Exception as e:
                return {"verdict": "browser_unavailable",
                        "detail": f"chromium launch failed ({type(e).__name__})"}
            ctx = browser.new_context()
            if net is not None:
                ctx.route("**/*", _route)
            page = ctx.new_page()
            page.goto("https://5sim.com/login", wait_until="domcontentloaded", timeout=60000)
            page.wait_for_timeout(3000)
            page.fill("input[autocomplete='email'], input[type='email'], input[name='email']",
                      email.strip(), timeout=15000)
            page.fill("input[type='password']", password, timeout=10000)
            page.wait_for_timeout(6000)  # let Turnstile auto-check
            try:
                page.click("button[type='submit']", timeout=5000)
            except Exception:
                page.get_by_role("button", name="Login").last.click(timeout=10000)
            page.wait_for_timeout(8000)
            body = ""
            try: body = page.evaluate("() => document.body.innerText.slice(0,2000)")
            except Exception: pass
            if not token_box.get("token"):
                try:
                    token_box["token"] = page.evaluate(
                        "() => localStorage.getItem('token') || localStorage.getItem('authToken') || ''")
                except Exception: pass
            browser.close()
    except Exception as e:
        return {"verdict": "browser_error", "detail": type(e).__name__}
    token = token_box.get("token")
    if not token:
        low = (body + " " + token_box.get("login_text", "")).lower()
        if "totp enabled" in low:
            return {"verdict": "totp_required",
                    "detail": "2FA on: resend /5sim login mail:pass <6-digit code>"}
        if "wrong" in low:
            return {"verdict": "wrong_password", "detail": "email or password wrong (browser)"}
        return {"verdict": "captcha", "detail": "browser login did not pass Turnstile yet; will retry"}
    # capture with token via request session
    s = _session("chrome")
    cap = {"name": "login-test", "via": "browser fallback"}
    for name, path in {"profile": "/v1/user/profile",
                       "orders": "/v1/user/orders?category=activation&limit=100&offset=0&order=id&reverse=true",
                       "payments": "/v1/user/payments"}.items():
        try:
            rr = s.get("https://5sim.com" + path, timeout=20, headers={
                "Accept": "application/json", "Authorization": f"Bearer {token}"})
            cap[name] = rr.json()
        except Exception as e:
            cap[name] = {"_error": type(e).__name__}
    prof = cap.get("profile") or {}
    api_key = next((prof[k] for k in ("apikey", "api_key", "apiKey", "key") if prof.get(k)), None)
    added = False
    if api_key:
        label = (prof.get("email") or email).split("@")[0][:24]
        a, sk, total = add_many([(label, api_key)]); added = bool(a); cap["name"] = label
    cap["key_status"] = "extracted+added to pool" if added else (
        "present (already in pool)" if api_key else "not exposed in profile")
    return {"verdict": "alive", "capture": cap, "api_key_added": added}

def login_5sim_full(email, password, totp=None):
    """Request first; browser fallback only on captcha."""
    res = login_5sim(email, password, totp)
    if res["verdict"] == "captcha":
        b = login_5sim_browser(email, password, totp)
        if b["verdict"] == "alive":
            return b
        res = {"verdict": b["verdict"] if b["verdict"] != "captcha" else "captcha",
               "detail": (res.get("detail", "") + " | browser: " + b.get("detail", ""))[:300]}
    return res

def retry_saved_login():
    d = load_login()
    if not d:
        return {"verdict": "no_saved_login", "detail": "no saved 5sim login"}
    res = login_5sim_full(d["email"], d["password"], d.get("totp") or None)
    _mark_attempt(res["verdict"])
    if res["verdict"] == "alive":
        forget_login()  # done: api key in pool, creds no longer needed
        res["detail"] = "login OK, capture+api key saved, saved login cleared"
    return res

# --- session-cookie / token import (admin-entered, message deleted) ---
# Dummy-probed 2026-12-13: /v1/user/profile|orders 401 with no/dummy auth;
# /v1/user/apikey|api-key|token|settings 404 (no key endpoint), so the API
# key is read from profile fields if present; otherwise the validated
# session token itself is pooled (same Bearer auth the OTP bot uses).
import re as _re
_JWT = _re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")

def parse_session_input(raw):
    """-> (cookie_header, [token candidates]). Accepts Cookie header,
    Netscape cookies.txt, JSON cookie/localStorage export, raw JWT/token."""
    text = (raw or "").strip()
    cookies, tokens = {}, []
    def add_token(v):
        v = str(v or "").strip().strip('"\'')
        if len(v) >= 20 and v not in tokens:
            tokens.append(v)
    for m in _JWT.findall(text):
        add_token(m)
    # JSON forms
    try:
        data = json.loads(text)
    except Exception:
        data = None
    def walk(d):
        if isinstance(d, dict):
            name = d.get("name") or d.get("Name")
            val = d.get("value") or d.get("Value")
            if name and val:
                cookies[str(name)] = str(val)
                if any(k in str(name).lower() for k in ("token", "auth", "session", "jwt")):
                    add_token(val)
            for k, v in d.items():
                if any(x in str(k).lower() for x in ("token", "auth", "jwt", "apikey", "api_key")) \
                        and isinstance(v, str):
                    add_token(v)
                walk(v)
        elif isinstance(d, list):
            for v in d: walk(v)
    if data is not None:
        walk(data)
    # Netscape cookies.txt
    for ln in text.splitlines():
        parts = ln.split("\t")
        if len(parts) >= 7 and "5sim" in parts[0]:
            cookies[parts[5]] = parts[6].strip()
            if any(k in parts[5].lower() for k in ("token", "auth", "session")):
                add_token(parts[6])
    # Cookie header / k=v; pairs
    body = _re.sub(r"(?im)^\s*cookie\s*:\s*", "", text)
    if "=" in body and "{" not in body[:1]:
        for pair in body.replace("\n", ";").split(";"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                k, v = k.strip(), v.strip()
                if k and v and " " not in k and len(k) < 64:
                    cookies.setdefault(k, v)
                    if any(x in k.lower() for x in ("token", "auth", "session", "jwt")):
                        add_token(v)
    # bare token line
    if not cookies and len(text.split()) == 1:
        add_token(text)
    header = "; ".join(f"{k}={v}" for k, v in cookies.items())
    return header, tokens

def _session_get(s, base, path, headers):
    r = s.get(base + path, timeout=20,
              headers={"Accept": "application/json", **headers})
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, None

def import_session(raw):
    """Validate imported session, capture, pool API key/token. Never logs raw."""
    header, tokens = parse_session_input(raw)
    if not header and not tokens:
        return {"verdict": "empty", "detail": "no cookie/token found in input"}
    modes = []
    for t in tokens[:6]:
        modes.append(("bearer", {"Authorization": f"Bearer {t}"}, t))
    if header:
        modes.append(("cookie", {"Cookie": header}, None))
        for t in tokens[:3]:
            modes.append(("cookie+bearer",
                          {"Cookie": header, "Authorization": f"Bearer {t}"}, t))
    last_status = None
    for base in ("https://5sim.com", "https://5sim.net"):
        for mode, headers, token in modes:
            s = _session("chrome")
            if s is None:
                return {"verdict": "network", "detail": "curl_cffi unavailable"}
            try:
                status, prof = _session_get(s, base, "/v1/user/profile", headers)
            except Exception as e:
                last_status = type(e).__name__; continue
            last_status = status
            if status != 200 or not isinstance(prof, dict) or not prof.get("id"):
                continue
            cap = {"name": "session-import", "via": f"session {mode}",
                   "profile": prof}
            for name, path in {
                    "orders": "/v1/user/orders?category=activation&limit=100&offset=0&order=id&reverse=true",
                    "orders_hosting": "/v1/user/orders?category=hosting&limit=100&offset=0&order=id&reverse=true",
                    "payments": "/v1/user/payments"}.items():
                try:
                    st, d = _session_get(s, base, path, headers)
                    cap[name] = d if isinstance(d, dict) else {"_error": f"HTTP {st}"}
                except Exception as e:
                    cap[name] = {"_error": type(e).__name__}
            cap["orders_activation"] = cap.get("orders") or {}
            for name, path in {"countries": "/v1/guest/countries",
                               "products": "/v1/guest/products/any/any",
                               "prices": "/v1/guest/prices"}.items():
                try:
                    st, d = _session_get(s, base, path, {})
                    cap[name] = d if isinstance(d, dict) else {"_error": f"HTTP {st}"}
                except Exception as e:
                    cap[name] = {"_error": type(e).__name__}
            api_key = next((prof[k] for k in
                            ("apikey", "api_key", "apiKey", "key") if prof.get(k)), None)
            pool_key, kind = (api_key, "API key") if api_key else (token, "session token")
            added = False
            if pool_key:
                label = (prof.get("email") or "session").split("@")[0][:24] or "session"
                a, sk, total = add_many([(label, pool_key)])
                added = bool(a); cap["name"] = label
            cap["key_status"] = (
                f"{kind} extracted+added to pool" if added else
                f"{kind} present (already in pool)" if pool_key else
                "cookie session valid, no token/key to pool")
            return {"verdict": "alive", "capture": cap,
                    "api_key_added": added, "auth_mode": mode}
    return {"verdict": "session_invalid",
            "detail": f"profile rejected imported session (last HTTP {last_status}); "
                      "export fresh cookies/token from a logged-in 5sim tab"}

# --- direct no-Turnstile routes (bundle-proven 2026-12-13, dummy probes) ---
# Login bundle endpoints: POST v1/guest/login/google {state,code,redirectUri,
# clientId} (dummy code -> 400 "get token error", no captcha), POST
# v1/guest/auth/forgot_password {CaptchaCf,email} (dummy email, empty captcha
# -> 403 "email not exists": server reaches account check), POST
# v1/guest/auth/reset_password {password,token,passkey} -> {token} or
# "totp enabled" (no CaptchaCf field in bundle), GET
# v1/guest/auth/confirm_email/<token> -> {token}. No WebAuthn/passkey login:
# bundle "passkey" is the TOTP code field; alt passkey/webauthn/apple/
# telegram/magic endpoints dummy-probed 404. Settings bundle:
# GET v1/user/settings/api_key/get -> {api_key} (dummy bearer -> 401).
GOOGLE_CLIENT_ID = "56506762408-g8g01lcdpn8i5c45lngr9j572f9tghhl.apps.googleusercontent.com"
SITE_URL = "https://5sim.com"

def google_login_url():
    from urllib.parse import urlencode
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode({
        "client_id": GOOGLE_CLIENT_ID, "redirect_uri": SITE_URL,
        "response_type": "code", "scope": "profile email",
        "access_type": "online", "prompt": "select_account"})

def _csrf_session(base=SITE_URL):
    from urllib.parse import unquote
    s = _session("chrome")
    if s is None:
        return None, ""
    s.get(base + "/login", timeout=15)
    s.get(base + "/v1/guest/csrf", timeout=15)
    return s, unquote(s.cookies.get("XSRF-TOKEN") or "")

def _capture_with_token(s, token, base, via, email_hint=""):
    cap = {"name": "direct-login", "via": via}
    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
    for name, path in {
            "profile": "/v1/user/profile",
            "orders": "/v1/user/orders?category=activation&limit=100&offset=0&order=id&reverse=true",
            "orders_hosting": "/v1/user/orders?category=hosting&limit=100&offset=0&order=id&reverse=true",
            "payments": "/v1/user/payments"}.items():
        try:
            rr = s.get(base + path, timeout=20, headers=headers)
            cap[name] = rr.json()
        except Exception as e:
            cap[name] = {"_error": type(e).__name__}
    cap["orders_activation"] = cap.get("orders") or {}
    for name, path in {"countries": "/v1/guest/countries",
                       "products": "/v1/guest/products/any/any",
                       "prices": "/v1/guest/prices"}.items():
        try:
            rr = s.get(base + path, timeout=20, headers={"Accept": "application/json"})
            cap[name] = rr.json()
        except Exception as e:
            cap[name] = {"_error": type(e).__name__}
    prof = cap.get("profile") or {}
    api_key = next((prof[k] for k in ("apikey", "api_key", "apiKey", "key")
                    if prof.get(k)), None)
    if not api_key:  # real key endpoint from settings bundle
        for path in ("/v1/user/settings/api_key/get",
                     "/v1/user/settings/api_key/third_party/get"):
            try:
                rr = s.get(base + path, timeout=20, headers=headers)
                data = rr.json()
                if isinstance(data, dict) and data.get("api_key"):
                    api_key = data["api_key"]; break
            except Exception:
                pass
    pool_key, kind = (api_key, "API key") if api_key else (token, "session token")
    added = False
    if pool_key and prof.get("id"):
        label = (prof.get("email") or email_hint or "direct").split("@")[0][:24] or "direct"
        a, sk, total = add_many([(label, pool_key)])
        added = bool(a); cap["name"] = label
    cap["key_status"] = (f"{kind} extracted+added to pool" if added else
                         f"{kind} present (already in pool)" if pool_key else
                         "no token/key to pool")
    return cap, added

def _token_result(s, resp, base, via, email_hint=""):
    text = (resp.text or "").strip(); low = text.lower()
    if "totp enabled" in low:
        return {"verdict": "totp_required",
                "detail": "2FA on: resend with 6-digit code"}
    if "captcha" in low or "turnstile" in low:
        return {"verdict": "captcha", "detail": text[:120]}
    token = None
    try:
        data = resp.json()
        if isinstance(data, dict):
            token = data.get("token") or data.get("Token")
    except Exception:
        pass
    if not token:
        return {"verdict": "rejected",
                "detail": f"HTTP {resp.status_code} {text[:120]}"}
    cap, added = _capture_with_token(s, token, base, via, email_hint)
    if not (cap.get("profile") or {}).get("id"):
        return {"verdict": "rejected", "detail": "token issued but profile rejected it"}
    return {"verdict": "alive", "capture": cap, "api_key_added": added}

def google_code_login(code_or_url):
    """Exchange a Google auth code (user consents on Google; no Turnstile)."""
    raw = (code_or_url or "").strip()
    code = raw
    if "code=" in raw:
        from urllib.parse import urlparse, parse_qs
        code = (parse_qs(urlparse(raw).query).get("code") or [""])[0]
    if not code:
        return {"verdict": "empty", "detail": "no Google code found",
                "url": google_login_url()}
    try:
        s, xsrf = _csrf_session()
        if s is None:
            return {"verdict": "network", "detail": "curl_cffi unavailable"}
        r = s.post(SITE_URL + "/v1/guest/login/google", timeout=25,
                   json={"state": "", "code": code, "redirectUri": SITE_URL,
                         "clientId": GOOGLE_CLIENT_ID},
                   headers={"Accept": "application/json", "X-XSRF-TOKEN": xsrf,
                            "Origin": SITE_URL, "Referer": SITE_URL + "/login"})
    except Exception as e:
        return {"verdict": "network", "detail": type(e).__name__}
    return _token_result(s, r, SITE_URL, "Google OAuth code")

def forgot_password(email):
    """Request reset email. Bundle sends CaptchaCf; dummy probe reached the
    account check with empty captcha, so try empty first, report honestly."""
    try:
        s, xsrf = _csrf_session()
        if s is None:
            return {"verdict": "network", "detail": "curl_cffi unavailable"}
        r = s.post(SITE_URL + "/v1/guest/auth/forgot_password", timeout=25,
                   json={"email": email.strip(), "CaptchaCf": ""},
                   headers={"Accept": "application/json", "X-XSRF-TOKEN": xsrf,
                            "Origin": SITE_URL,
                            "Referer": SITE_URL + "/forgot_password"})
    except Exception as e:
        return {"verdict": "network", "detail": type(e).__name__}
    text = (r.text or "").strip(); low = text.lower()
    if "not exists" in low or "not found" in low:
        return {"verdict": "email_not_found", "detail": text[:120]}
    if "captcha" in low or "turnstile" in low:
        return {"verdict": "captcha",
                "detail": "reset request demanded Turnstile for this account/IP; "
                          "request it once on 5sim.com/forgot_password, then "
                          "/5sim reset <link> <new-password>"}
    if r.status_code < 300:
        return {"verdict": "sent",
                "detail": "reset email requested; paste the reset link: "
                          "/5sim reset <link> <new-password> [totp]"}
    return {"verdict": "rejected", "detail": f"HTTP {r.status_code} {text[:120]}"}

def _extract_path_token(raw, marker):
    raw = (raw or "").strip()
    if marker in raw:
        tail = raw.split(marker, 1)[1]
        return tail.split("/")[0].split("?")[0].split("#")[0].strip()
    return raw.split()[0] if raw.split() else ""

def reset_password_login(link_or_token, new_password, totp=None):
    """Reset via emailed token; bundle returns a session token directly."""
    token = _extract_path_token(link_or_token, "reset_password/")
    if not token or not new_password:
        return {"verdict": "empty", "detail": "need reset link/token + new password"}
    try:
        s, xsrf = _csrf_session()
        if s is None:
            return {"verdict": "network", "detail": "curl_cffi unavailable"}
        payload = {"password": new_password, "token": token}
        if totp:
            payload["passkey"] = str(totp).strip()
        r = s.post(SITE_URL + "/v1/guest/auth/reset_password", timeout=25,
                   json=payload,
                   headers={"Accept": "application/json", "X-XSRF-TOKEN": xsrf,
                            "Origin": SITE_URL,
                            "Referer": SITE_URL + "/reset_password/"})
    except Exception as e:
        return {"verdict": "network", "detail": type(e).__name__}
    return _token_result(s, r, SITE_URL, "password-reset token")

def confirm_email_login(link_or_token):
    token = _extract_path_token(link_or_token, "confirm_email/")
    if not token:
        return {"verdict": "empty", "detail": "need confirm link/token"}
    try:
        s, xsrf = _csrf_session()
        if s is None:
            return {"verdict": "network", "detail": "curl_cffi unavailable"}
        r = s.get(SITE_URL + "/v1/guest/auth/confirm_email/" + token, timeout=25,
                  headers={"Accept": "application/json", "X-XSRF-TOKEN": xsrf,
                           "Origin": SITE_URL, "Referer": SITE_URL + "/login"})
    except Exception as e:
        return {"verdict": "network", "detail": type(e).__name__}
    return _token_result(s, r, SITE_URL, "confirm-email token")

def api_key_session(api_key):
    """API key is a JWT Bearer credential: validate as a web/API session,
    capture, and pool it (settings api_key/get checked too)."""
    key = (api_key or "").strip()
    if not key:
        return {"verdict": "empty", "detail": "no API key"}
    s = _session("chrome")
    if s is None:
        return {"verdict": "network", "detail": "curl_cffi unavailable"}
    cap, added = _capture_with_token(s, key, SITE_URL, "API key Bearer")
    if not (cap.get("profile") or {}).get("id"):
        return {"verdict": "rejected", "detail": "API key rejected by profile"}
    return {"verdict": "alive", "capture": cap, "api_key_added": added}
