"""SQLite store (mode-600): stock, orders, payments, settings.

Stock status: available -> reserved (pending order, expiry) -> sold;
dead/free never enter stock (premium-only), recheck failures flip
reserved/available to dead. All multi-row transitions run in
BEGIN IMMEDIATE transactions so two buyers can never reserve or buy
the same account.
"""
import json
import os
import sqlite3
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(HERE, "crunchy_seller.db")

DEFAULT_SETTINGS = {
    # per-product overrides; defaults come from products.py
    "price_crunchy_cents": "500",   # per bundle of 100 = $5.00
    "min_qty_crunchy": "100",
    "price_exitlag_cents": "300",   # per bundle of 10 = $3.00
    "min_qty_exitlag": "10",
    "price_paramount_cents": "500",  # per bundle of 100 = $5.00
    "min_qty_paramount": "100",
    "price_disney_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_disney": "100",
    "price_duolingo_cents": "25",  # per 1 = $0.25 always
    "min_qty_duolingo": "1",
    "price_shudder_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_shudder": "1",
    "price_anghami_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_anghami": "1",
    "price_dazn_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_dazn": "1",
    "price_deezer_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_deezer": "1",
    "price_render_cents": "500",  # PLACEHOLDER per 1 = $5.00
    "min_qty_render": "1",
    "price_purevpn_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_purevpn": "1",
    "price_steam_cents": "6",  # per 1 = $0.06 any-plan (Mohamad 2026-12-15)
    # Steam per-plan: 1-5 $0.01, 6-20 $0.03, 21-50 $0.05, 50+ $0.08, 100+ $0.10
    "price_steam_g1_5_cents": "1",
    "price_steam_g6_20_cents": "3",
    "price_steam_g21_50_cents": "5",
    "price_steam_g50p_cents": "8",
    "price_steam_g100p_cents": "10",
    "price_steam_clean_cents": "6",
    "price_steam_wallet_cents": "3",
    "price_steam_game_cents": "6",
    "min_qty_steam": "1",
    "price_watchit_cents": "200",  # per 100 = $2.00 (Mohamad 2026-12-15)
    "min_qty_watchit": "1",
    "price_vyprvpn_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_vyprvpn": "1",
    "price_tradingview_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_tradingview": "1",
    "price_cyberghost_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_cyberghost": "1",
    "price_hotspotshield_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_hotspotshield": "1",
    "price_tunnelbear_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_tunnelbear": "1",
    "price_fox_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_fox": "1",
    "price_vix_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_vix": "1",
    "price_nba_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_nba": "1",
    "price_viki_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_viki": "1",
    "price_hidive_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_hidive": "1",
    "price_amcplus_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_amcplus": "1",
    "price_bilibili_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_bilibili": "1",
    "price_pandora_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_pandora": "1",
    "price_kocowa_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_kocowa": "1",
    "price_tabii_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_tabii": "1",
    "price_plutotv_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_plutotv": "1",
    "price_chaupal_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_chaupal": "1",
    "price_fastestvpn_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_fastestvpn": "1",
    "price_expressvpn_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_expressvpn": "1",
    "price_piavpn_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_piavpn": "1",
    "price_plexpass_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_plexpass": "1",
    "price_nordvpn_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_nordvpn": "1",
    "price_chess_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_chess": "1",
    "price_elevenlabs_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_elevenlabs": "1",
    "price_mistral_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_mistral": "1",
    "price_ipvanish_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_ipvanish": "1",
    "price_ilovepdf_cents": "500",  # PLACEHOLDER per 100 = $5.00
    "min_qty_ilovepdf": "1",
    # per-product visibility: "1" = hidden from buyers (stock and
    # orders preserved; admin still sees it marked 🚫 hidden)
    "hidden_crunchy": "0", "hidden_paramount": "0",
    "hidden_exitlag": "0", "hidden_disney": "0",
    "hidden_duolingo": "0", "hidden_shudder": "0",
    "hidden_anghami": "0", "hidden_dazn": "0",
    "hidden_deezer": "0", "hidden_render": "0",
    "hidden_purevpn": "0", "hidden_steam": "0",
    "hidden_watchit": "0", "hidden_vyprvpn": "0", "hidden_tradingview": "0", "hidden_cyberghost": "0", "hidden_hotspotshield": "0", "hidden_tunnelbear": "0", "hidden_fox": "0", "hidden_vix": "0", "hidden_nba": "0", "hidden_viki": "0", "hidden_hidive": "0", "hidden_amcplus": "0", "hidden_bilibili": "0", "hidden_pandora": "0", "hidden_kocowa": "0", "hidden_tabii": "0", "hidden_plutotv": "0", "hidden_chaupal": "0", "hidden_fastestvpn": "0", "hidden_expressvpn": "0", "hidden_piavpn": "0", "hidden_plexpass": "0", "hidden_nordvpn": "0", "hidden_chess": "0", "hidden_elevenlabs": "0", "hidden_mistral": "0", "hidden_ipvanish": "0", "hidden_ilovepdf": "0",
    # per-product Notes/Hints override; "" = products.py default
    "notes_crunchy": "", "notes_paramount": "",
    "notes_exitlag": "", "notes_disney": "",
    "notes_duolingo": "", "notes_shudder": "",
    "notes_anghami": "", "notes_dazn": "",
    "notes_deezer": "", "notes_render": "",
    "notes_purevpn": "", "notes_steam": "", "notes_watchit": "",
    "notes_vyprvpn": "", "notes_tradingview": "", "notes_cyberghost": "", "notes_hotspotshield": "", "notes_tunnelbear": "", "notes_fox": "", "notes_vix": "", "notes_nba": "", "notes_viki": "", "notes_hidive": "", "notes_amcplus": "", "notes_bilibili": "", "notes_pandora": "", "notes_kocowa": "", "notes_tabii": "", "notes_plutotv": "", "notes_chaupal": "", "notes_fastestvpn": "", "notes_expressvpn": "", "notes_piavpn": "", "notes_plexpass": "", "notes_nordvpn": "", "notes_chess": "", "notes_elevenlabs": "", "notes_mistral": "", "notes_ipvanish": "", "notes_ilovepdf": "",
    # Allow buying below the product minimum when available
    # stock itself is below it (smart small quantities 1/3/5/7/10
    # at stock 10). "1" = on (Mohamad 2026-12-15), admin toggle.
    "allow_below_min_low_stock": "1",
    "order_expiry_min": "30",
    # Pre-payment rocket check freshness: skip rechecking an
    # account checked within this many minutes (0 = always check).
    "precheck_fresh_min": "30",
    # Background stock auto-recheck interval (minutes).
    # 15m default per Mohamad; 0 = off.
    "stock_recheck_min": "15",
    "emoji_mode": "unicode",
    "custom_emoji_ids": "{}",
    # coin -> address; empty = coin not offered until admin sets it
    "addr_LTC": "", "addr_BTC": "", "addr_ETH": "", "addr_TRX": "",
    "addr_USDT_TRC20": "", "addr_USDT_ERC20": "",
    # Invite Center: bonus (cents) to referrer on the invited
    # user's FIRST delivered order. 0 = tracking only (default,
    # admin can raise via setting referral_bonus_cents).
    "referral_bonus_cents": "0",
    "bot_policy": "",
    "reseller_api_base": "",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS stock(
  id INTEGER PRIMARY KEY,
  product TEXT NOT NULL DEFAULT 'crunchy',
  email TEXT NOT NULL, email_lc TEXT NOT NULL,
  password TEXT NOT NULL,
  capture_json TEXT NOT NULL DEFAULT '{}',
  plan TEXT, country TEXT,
  status TEXT NOT NULL DEFAULT 'available',
  reserved_order INTEGER, reserved_until REAL,
  added_at REAL, checked_at REAL, sold_at REAL, sold_order INTEGER,
  UNIQUE(product, email_lc));
CREATE INDEX IF NOT EXISTS idx_stock_status ON stock(product,status);
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY,
  product TEXT NOT NULL DEFAULT 'crunchy',
  buyer_id INTEGER NOT NULL, buyer_name TEXT,
  qty INTEGER NOT NULL, delivered INTEGER NOT NULL DEFAULT 0,
  owed INTEGER NOT NULL DEFAULT 0,
  usd_cents INTEGER NOT NULL,
  coin TEXT, address TEXT, coin_amount TEXT, coin_rate TEXT,
  status TEXT NOT NULL DEFAULT 'pending_payment',
  txid TEXT, created_at REAL, expires_at REAL, paid_at REAL,
  delivered_at REAL);
CREATE TABLE IF NOT EXISTS payments(
  id INTEGER PRIMARY KEY,
  order_id INTEGER NOT NULL, coin TEXT, txid TEXT NOT NULL,
  amount TEXT, seen_at REAL,
  UNIQUE(coin, txid));
CREATE TABLE IF NOT EXISTS intake_jobs(
  id INTEGER PRIMARY KEY,
  product TEXT NOT NULL, chat_id INTEGER,
  accounts_json TEXT NOT NULL DEFAULT '[]',
  done_json TEXT NOT NULL DEFAULT '[]',
  counts_json TEXT NOT NULL DEFAULT '{}',
  hits_json TEXT NOT NULL DEFAULT '[]',
  free_json TEXT NOT NULL DEFAULT '[]',
  on_hold_json TEXT NOT NULL DEFAULT '[]',
  expired_json TEXT NOT NULL DEFAULT '[]',
  problem_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'running',
  created_at REAL, updated_at REAL);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT, first_seen REAL,
  orders_count INTEGER DEFAULT 0, spent_cents INTEGER DEFAULT 0,
  balance_cents INTEGER NOT NULL DEFAULT 0,
  banned INTEGER NOT NULL DEFAULT 0, banned_reason TEXT,
  deleted_at REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS balance_ledger(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL,
  delta_cents INTEGER NOT NULL, balance_after INTEGER NOT NULL,
  reason TEXT, admin_id INTEGER, order_id INTEGER, created_at REAL);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, admin_id INTEGER, action TEXT NOT NULL,
  target TEXT, detail TEXT, created_at REAL);
CREATE TABLE IF NOT EXISTS referrals(
  user_id INTEGER PRIMARY KEY, referrer_id INTEGER NOT NULL,
  created_at REAL, rewarded_at REAL);
CREATE TABLE IF NOT EXISTS redeem_codes(
  code TEXT PRIMARY KEY, amount_cents INTEGER NOT NULL,
  uses_left INTEGER NOT NULL DEFAULT 1,
  created_by INTEGER, created_at REAL);
CREATE TABLE IF NOT EXISTS redeem_uses(
  code TEXT NOT NULL, user_id INTEGER NOT NULL, used_at REAL,
  PRIMARY KEY(code, user_id));
CREATE TABLE IF NOT EXISTS api_keys(
  user_id INTEGER PRIMARY KEY, key_hash TEXT NOT NULL,
  created_at REAL, last_used REAL);
CREATE TABLE IF NOT EXISTS topups(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL,
  usd_cents INTEGER NOT NULL, coin TEXT, address TEXT,
  coin_amount TEXT, status TEXT NOT NULL DEFAULT 'pending',
  txid TEXT, created_at REAL, expires_at REAL, paid_at REAL);
"""


class Store:
    """Thread-safe store: one SQLite connection PER THREAD
    (thread-local) over WAL, so many users/jobs read in parallel
    and never share a cursor/transaction. Writes additionally
    take self.lock (short critical sections) and multi-row
    transitions use BEGIN IMMEDIATE — atomic reservation, no
    double-sell under concurrency."""

    def __init__(self, path=DEFAULT_DB):
        self.path = path
        self._local = threading.local()
        self.lock = threading.RLock()
        self._shared = None
        if path == ":memory:":
            self._shared = self._connect()
        # initialise schema/settings on this thread's connection
        _ = self.db
        with self.lock:
            # Durability: WAL + FULL sync so stock/orders/payments
            # and intake progress survive restart/VM reboot.
            try:
                self.db.execute("PRAGMA journal_mode=WAL")
                self.db.execute("PRAGMA synchronous=FULL")
                self.db.execute("PRAGMA busy_timeout=10000")
            except Exception:
                pass
            self.db.executescript(SCHEMA)
            ocols = {r["name"] for r in self.db.execute(
                "PRAGMA table_info(orders)")}
            if "country" not in ocols:
                self.db.execute(
                    "ALTER TABLE orders ADD COLUMN country TEXT")
            if "prechecked_at" not in ocols:
                self.db.execute(
                    "ALTER TABLE orders ADD COLUMN prechecked_at REAL")
            if "plan" not in ocols:
                # Steam plan code (g1-5/g6-20/g21-50/g50p/clean/
                # wallet/game<appid>); NULL for other products.
                self.db.execute(
                    "ALTER TABLE orders ADD COLUMN plan TEXT")
            for table in ("stock", "orders"):
                cols = {r["name"] for r in self.db.execute(
                    "PRAGMA table_info(%s)" % table)}
                if "product" not in cols:
                    self.db.execute(
                        "ALTER TABLE %s ADD COLUMN product TEXT "
                        "NOT NULL DEFAULT 'crunchy'" % table)
            # Admin-panel expansion migrations (idempotent).
            ucols = {r["name"] for r in self.db.execute(
                "PRAGMA table_info(users)")}
            for col, ddl in (
                    ("balance_cents",
                     "INTEGER NOT NULL DEFAULT 0"),
                    ("banned", "INTEGER NOT NULL DEFAULT 0"),
                    ("banned_reason", "TEXT"),
                    ("deleted_at", "REAL"),
                    ("last_seen", "REAL")):
                if col not in ucols:
                    self.db.execute(
                        "ALTER TABLE users ADD COLUMN %s %s"
                        % (col, ddl))
            ocols = {r["name"] for r in self.db.execute(
                "PRAGMA table_info(orders)")}
            for col in ("balance_paid_cents",
                        "balance_refunded_cents"):
                if col not in ocols:
                    self.db.execute(
                        "ALTER TABLE orders ADD COLUMN %s "
                        "INTEGER NOT NULL DEFAULT 0" % col)
            icols = {r["name"] for r in self.db.execute(
                "PRAGMA table_info(intake_jobs)")}
            for col in ("free_json", "on_hold_json",
                        "expired_json", "problem_json"):
                if col not in icols:
                    self.db.execute(
                        "ALTER TABLE intake_jobs ADD COLUMN "
                        "%s TEXT NOT NULL DEFAULT '[]'" % col)
            for k, v in DEFAULT_SETTINGS.items():
                self.db.execute(
                    "INSERT OR IGNORE INTO settings(k,v) VALUES(?,?)",
                    (k, v))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _connect(self):
        conn = sqlite3.connect(self.path, check_same_thread=False,
                               isolation_level=None, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA busy_timeout=10000")
        except Exception:
            pass
        return conn

    @property
    def db(self):
        if self._shared is not None:
            return self._shared
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
        return conn

    @db.setter
    def db(self, conn):
        self._local.conn = conn

    # ------------------------------------------------ settings
    def get_setting(self, key, default=""):
        row = self.db.execute(
            "SELECT v FROM settings WHERE k=?", (key,)).fetchone()
        return row["v"] if row else default

    def set_setting(self, key, value):
        with self.lock:
            self.db.execute(
                "INSERT INTO settings(k,v) VALUES(?,?) "
                "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                (key, str(value)))

    def bundle_price_cents(self, product):
        import products
        return int(self.get_setting(
            "price_%s_cents" % product,
            str(products.get(product)["bundle_price_cents"])))

    def steam_plan_price_cents(self, plan):
        """Admin-configurable per-plan Steam price (cents)."""
        import products
        return products.steam_plan_price_cents(
            plan, get_setting=self.get_setting)

    def min_qty(self, product):
        import products
        return int(self.get_setting(
            "min_qty_%s" % product,
            str(products.get(product)["min_qty"])))

    def allow_below_min_low_stock(self):
        return self.get_setting(
            "allow_below_min_low_stock", "1").strip() == "1"

    def effective_min_qty(self, product, available=None):
        """Minimum actually enforced for an order. When stock
        (country-filtered if given) is below the product minimum
        and the admin toggle is on, the minimum is waived to 1
        so what exists can be sold in small quantities."""
        min_qty = self.min_qty(product)
        if available is None:
            available = self.available_count(product)
        if 0 < available < min_qty and \
                self.allow_below_min_low_stock():
            return 1
        return min_qty

    # ------------------------------------------------ visibility
    def is_hidden(self, product):
        return self.get_setting(
            "hidden_%s" % product, "0").strip() == "1"

    def set_hidden(self, product, hidden):
        self.set_setting("hidden_%s" % product,
                         "1" if hidden else "0")
        return bool(hidden)

    def visible_products(self):
        import products
        return [k for k in products.keys()
                if not self.is_hidden(k)]

    def hidden_products(self):
        import products
        return [k for k in products.keys() if self.is_hidden(k)]

    # ------------------------------------------------ notes/hints
    def product_notes(self, product):
        """Admin-edited notes if set, else the products.py default."""
        import products
        custom = self.get_setting(
            "notes_%s" % product, "").strip()
        if custom:
            return custom
        return (products.get(product).get("notes") or "").strip()

    def set_product_notes(self, product, text):
        """Persist admin notes; empty text resets to the default."""
        self.set_setting("notes_%s" % product,
                         (text or "").strip())
        return self.product_notes(product)

    # ------------------------------------------------ warranty
    def product_warranty(self, product):
        """Admin-edited warranty line if set, else default."""
        import products
        custom = self.get_setting(
            "warranty_%s" % product, "").strip()
        if custom:
            return custom
        return (products.get(product).get("warranty")
                or "Checked pre-pay · dead replaced").strip()

    def set_product_warranty(self, product, text):
        self.set_setting("warranty_%s" % product,
                         (text or "").strip())
        return self.product_warranty(product)

    def sold_count(self, product):
        """Real accounts delivered/sold for a product."""
        row = self.db.execute(
            "SELECT COUNT(*) c FROM stock WHERE product=? "
            "AND status='sold'", (product,)).fetchone()
        return row["c"] if row else 0

    def addresses(self):
        out = {}
        for coin in ("LTC", "BTC", "ETH", "TRX",
                     "USDT_TRC20", "USDT_ERC20"):
            addr = self.get_setting("addr_" + coin, "").strip()
            if addr:
                out[coin] = addr
        return out

    @staticmethod
    def _norm_country(country):
        c = str(country or "").strip().upper()
        return c or None

    # ------------------------------------------------ intake jobs
    # Restart-proof add-stock batches: accounts + per-account done
    # list + counts + hits persisted (DB is mode-600) as checking
    # progresses, so a restart resumes without rechecking done
    # accounts or losing hits (hits are also already in stock).
    def create_intake(self, product, chat_id, accounts):
        now = time.time()
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO intake_jobs(product,chat_id,"
                "accounts_json,status,created_at,updated_at) "
                "VALUES(?,?,?,'running',?,?)",
                (product, chat_id,
                 json.dumps([[e, p] for e, p in accounts]),
                 now, now))
            return cur.lastrowid

    def update_intake(self, job_id, done_emails, counts, hits,
                      free=None, on_hold=None, expired=None,
                      problem=None):
        with self.lock:
            self.db.execute(
                "UPDATE intake_jobs SET done_json=?,counts_json=?,"
                "hits_json=?,free_json=?,on_hold_json=?,"
                "expired_json=?,problem_json=?,updated_at=? "
                "WHERE id=?",
                (json.dumps(sorted(done_emails)),
                 json.dumps(counts),
                 json.dumps(hits), json.dumps(free or []),
                 json.dumps(on_hold or []),
                 json.dumps(expired or []),
                 json.dumps(problem or []),
                 time.time(), job_id))

    def finish_intake(self, job_id):
        with self.lock:
            # Drop stored credentials once done; counts stay.
            self.db.execute(
                "UPDATE intake_jobs SET status='done',"
                "accounts_json='[]',updated_at=? WHERE id=?",
                (time.time(), job_id))

    def pending_intakes(self):
        rows = self.db.execute(
            "SELECT * FROM intake_jobs WHERE status='running' "
            "ORDER BY id").fetchall()
        out = []
        for r in rows:
            job = dict(r)
            job["accounts"] = [tuple(a) for a in json.loads(
                job.pop("accounts_json") or "[]")]
            job["done"] = set(json.loads(job.pop("done_json")
                                         or "[]"))
            job["counts"] = json.loads(job.pop("counts_json")
                                       or "{}")
            job["hits"] = json.loads(job.pop("hits_json") or "[]")
            job["free"] = json.loads(
                job.pop("free_json", None) or "[]")
            job["on_hold"] = json.loads(
                job.pop("on_hold_json", None) or "[]")
            job["expired"] = json.loads(
                job.pop("expired_json", None) or "[]")
            job["problem"] = json.loads(
                job.pop("problem_json", None) or "[]")
            out.append(job)
        return out

    # ------------------------------------------------ stock
    def upsert_premium(self, product, email, password, capture):
        """Insert/refresh a premium account. Never resurrects sold."""
        now = time.time()
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO stock(product,email,email_lc,password,"
                "capture_json,plan,country,status,added_at,checked_at) "
                "VALUES(?,?,?,?,?,?,?,'available',?,?) "
                "ON CONFLICT(product,email_lc) DO UPDATE SET "
                "password=excluded.password,"
                "capture_json=excluded.capture_json,"
                "plan=excluded.plan,country=excluded.country,"
                "checked_at=excluded.checked_at,"
                "status=CASE WHEN stock.status='sold' THEN 'sold' "
                "WHEN stock.status='reserved' THEN 'reserved' "
                "ELSE 'available' END",
                (product, email, email.lower(), password,
                 json.dumps(capture or {}),
                 (capture or {}).get("plan"),
                 self._norm_country((capture or {}).get("country")), now, now))
            return cur.lastrowid

    def known_emails(self, product):
        return {r["email_lc"] for r in self.db.execute(
            "SELECT email_lc FROM stock WHERE product=? "
            "AND status!='dead'", (product,))}

    def stock_counts(self, product=None):
        counts = {}
        if product:
            rows = self.db.execute(
                "SELECT status, COUNT(*) c FROM stock WHERE product=? "
                "GROUP BY status", (product,))
        else:
            rows = self.db.execute(
                "SELECT status, COUNT(*) c FROM stock GROUP BY status")
        for r in rows:
            counts[r["status"]] = r["c"]
        return counts

    @staticmethod
    def _cap_of(row):
        try:
            return json.loads(row["capture_json"] or "{}")
        except (ValueError, KeyError, TypeError):
            return {}

    def _plan_rows(self, product, country=None):
        """Available rows matching a Steam plan (capture JSON
        predicate; stock volumes are small)."""
        import products as _products
        rows = self.db.execute(
            "SELECT * FROM stock WHERE product=? "
            "AND status='available' ORDER BY checked_at DESC",
            (product,))
        out = []
        for r in rows:
            if country and r["country"] != \
                    self._norm_country(country):
                continue
            out.append(r)
        return out

    def available_count(self, product, country=None, plan=None):
        if plan and plan != "any":
            import products as _products
            return sum(
                1 for r in self._plan_rows(product, country)
                if _products.steam_plan_match(
                    self._cap_of(r), plan))
        if country:
            row = self.db.execute(
                "SELECT COUNT(*) c FROM stock WHERE product=? "
                "AND status='available' AND country=?",
                (product, self._norm_country(country))).fetchone()
        else:
            row = self.db.execute(
                "SELECT COUNT(*) c FROM stock WHERE product=? "
                "AND status='available'", (product,)).fetchone()
        return row["c"]

    def stock_by_country(self, product, plan=None):
        """[(country, available_count)] desc, for country picker
        and admin view. Unknown country grouped as None."""
        if plan and plan != "any":
            import products as _products
            counts = {}
            for r in self._plan_rows(product):
                if _products.steam_plan_match(
                        self._cap_of(r), plan):
                    counts[r["country"]] = \
                        counts.get(r["country"], 0) + 1
            return sorted(counts.items(),
                          key=lambda kv: -kv[1])
        return [(r["country"], r["c"]) for r in self.db.execute(
            "SELECT country, COUNT(*) c FROM stock WHERE product=? "
            "AND status='available' GROUP BY country "
            "ORDER BY c DESC", (product,))]

    def steam_plan_counts(self):
        """{plan_code: available} for every Steam plan."""
        import products as _products
        caps = [self._cap_of(r)
                for r in self._plan_rows("steam")]
        return {code: sum(1 for c in caps
                          if _products.steam_plan_match(c, code))
                for code in _products.STEAM_PLANS}

    def steam_games_index(self, limit=200):
        """[(appid, name, available_count)] desc — the specific-
        game plan picker/search source, from stocked captures."""
        counts, names = {}, {}
        for r in self._plan_rows("steam"):
            cap = self._cap_of(r)
            appids = cap.get("games_appids") or []
            gnames = cap.get("games_names") or []
            for i, appid in enumerate(appids):
                try:
                    appid = int(appid)
                except (TypeError, ValueError):
                    continue
                counts[appid] = counts.get(appid, 0) + 1
                if i < len(gnames) and gnames[i]:
                    names.setdefault(appid, str(gnames[i]))
        out = [(appid, names.get(appid, "App %d" % appid), n)
               for appid, n in counts.items()]
        out.sort(key=lambda t: (-t[2], t[1].lower()))
        return out[:limit]

    def steam_game_name(self, appid):
        """Game name for a specific-game plan, from any stocked
        capture (available first, then reserved/sold so order
        screens keep the name after reservation)."""
        try:
            appid = int(appid)
        except (TypeError, ValueError):
            return None
        rows = self.db.execute(
            "SELECT capture_json, status FROM stock "
            "WHERE product='steam' ORDER BY "
            "CASE status WHEN 'available' THEN 0 "
            "WHEN 'reserved' THEN 1 ELSE 2 END")
        for r in rows:
            cap = self._cap_of(r)
            appids = cap.get("games_appids") or []
            names = cap.get("games_names") or []
            for i, a in enumerate(appids):
                try:
                    if int(a) == appid and i < len(names) \
                            and names[i]:
                        return str(names[i])
                except (TypeError, ValueError):
                    continue
        return None

    def available_stock(self, product):
        return [dict(r) for r in self.db.execute(
            "SELECT id,email,password,country,capture_json,plan "
            "FROM stock "
            "WHERE product=? AND status='available' ORDER BY id",
            (product,))]

    def mark_dead(self, stock_id):
        with self.lock:
            self.db.execute(
                "UPDATE stock SET status='dead',reserved_order=NULL,"
                "reserved_until=NULL WHERE id=? AND status!='sold'",
                (stock_id,))

    def refresh_capture(self, stock_id, capture):
        with self.lock:
            self.db.execute(
                "UPDATE stock SET capture_json=?,plan=?,country=?,"
                "checked_at=? WHERE id=?",
                (json.dumps(capture or {}),
                 (capture or {}).get("plan"),
                 self._norm_country((capture or {}).get("country")), time.time(), stock_id))

    # ------------------------------------------------ orders
    def create_order(self, product, buyer_id, buyer_name, qty, usd_cents,
                     expiry_min, country=None, plan=None):
        """Create order + reserve qty accounts atomically.
        Returns order id, or None if stock insufficient."""
        now = time.time()
        expires = now + expiry_min * 60
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                country = self._norm_country(country)
                if plan and plan != "any":
                    import products as _products
                    cand = [r["id"] for r in
                            self._plan_rows(product, country)
                            if _products.steam_plan_match(
                                self._cap_of(r), plan)]
                    avail = len(cand)
                else:
                    cand = None
                    if country:
                        avail = self.db.execute(
                            "SELECT COUNT(*) c FROM stock "
                            "WHERE product=? "
                            "AND status='available' AND country=?",
                            (product, country)).fetchone()["c"]
                    else:
                        avail = self.db.execute(
                            "SELECT COUNT(*) c FROM stock "
                            "WHERE product=? "
                            "AND status='available'",
                            (product,)).fetchone()["c"]
                if avail < qty:
                    self.db.execute("ROLLBACK")
                    return None
                cur = self.db.execute(
                    "INSERT INTO orders(product,buyer_id,buyer_name,"
                    "qty,usd_cents,status,created_at,expires_at,"
                    "country,plan) "
                    "VALUES(?,?,?,?,?,'pending_payment',?,?,?,?)",
                    (product, buyer_id, buyer_name, qty, usd_cents,
                     now, expires, country, plan))
                oid = cur.lastrowid
                if cand is not None:
                    ids = cand[:qty]
                    self.db.execute(
                        "UPDATE stock SET status='reserved',"
                        "reserved_order=?,reserved_until=? "
                        "WHERE id IN (%s) AND status='available'"
                        % ",".join("?" * len(ids)),
                        [oid, expires] + ids)
                else:
                    self.db.execute(
                        "UPDATE stock SET status='reserved',"
                        "reserved_order=?,reserved_until=? "
                        "WHERE id IN "
                        "(SELECT id FROM stock WHERE product=? "
                        "AND status='available' "
                        "AND (? IS NULL OR country=?) "
                        "ORDER BY checked_at DESC LIMIT ?)",
                        (oid, expires, product, country, country,
                         qty))
                self.db.execute(
                    "INSERT INTO users(id,username,first_seen) "
                    "VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET "
                    "username=excluded.username",
                    (buyer_id, buyer_name, now))
                self.db.execute("COMMIT")
                return oid
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def get_order(self, oid):
        row = self.db.execute(
            "SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
        return dict(row) if row else None

    def set_order_payment(self, oid, coin, address, coin_amount, rate):
        with self.lock:
            self.db.execute(
                "UPDATE orders SET coin=?,address=?,coin_amount=?,"
                "coin_rate=? WHERE id=? AND status='pending_payment'",
                (coin, address, str(coin_amount), str(rate), oid))

    def set_order_prechecking(self, oid):
        """pending_payment -> prechecking (no invoice issued yet).
        Reservation held for the check duration (2h ceiling); the
        real payment window starts in finish_precheck."""
        expires = time.time() + 2 * 3600
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute(
                    "UPDATE orders SET status='prechecking',coin=NULL,"
                    "address=NULL,coin_amount=NULL,coin_rate=NULL,"
                    "prechecked_at=NULL,expires_at=? WHERE id=? "
                    "AND status IN ('pending_payment','prechecking')",
                    (expires, oid))
                if cur.rowcount == 1:
                    self.db.execute(
                        "UPDATE stock SET reserved_until=? "
                        "WHERE reserved_order=? "
                        "AND status='reserved'", (expires, oid))
                self.db.execute("COMMIT")
                return cur.rowcount == 1
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def finish_precheck(self, oid, expiry_min):
        """Pre-check passed: back to pending_payment with a fresh
        payment window; reservation TTL extended to match."""
        expires = time.time() + expiry_min * 60
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute(
                    "UPDATE orders SET status='pending_payment',"
                    "prechecked_at=?,expires_at=? WHERE id=? "
                    "AND status='prechecking'",
                    (time.time(), expires, oid))
                if cur.rowcount == 1:
                    self.db.execute(
                        "UPDATE stock SET reserved_until=? "
                        "WHERE reserved_order=? "
                        "AND status='reserved'", (expires, oid))
                self.db.execute("COMMIT")
                return cur.rowcount == 1
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def release_stock(self, stock_id):
        """Reserved -> available (unknown verdict at pre-check:
        not proven dead, just not confirmable for this order)."""
        with self.lock:
            self.db.execute(
                "UPDATE stock SET status='available',"
                "reserved_order=NULL,reserved_until=NULL "
                "WHERE id=? AND status='reserved'", (stock_id,))

    def release_reserved(self, oid, keep_ids=()):
        """Release this order's leftover reservations (delivery
        surplus) back to available, atomically."""
        keep = [int(i) for i in (keep_ids or ())]
        with self.lock:
            if keep:
                self.db.execute(
                    "UPDATE stock SET status='available',"
                    "reserved_order=NULL,reserved_until=NULL "
                    "WHERE reserved_order=? AND status='reserved' "
                    "AND id NOT IN (%s)" % ",".join("?" * len(keep)),
                    [oid] + keep)
            else:
                self.db.execute(
                    "UPDATE stock SET status='available',"
                    "reserved_order=NULL,reserved_until=NULL "
                    "WHERE reserved_order=? AND status='reserved'",
                    (oid,))

    def release_stale_prechecks(self):
        """Cancel orders interrupted mid-precheck by a restart.
        Safe: no payment invoice was issued for them yet.
        Returns the cancelled order dicts (for buyer notice)."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                rows = [dict(r) for r in self.db.execute(
                    "SELECT * FROM orders WHERE status='prechecking'")]
                for row in rows:
                    self.db.execute(
                        "UPDATE stock SET status='available',"
                        "reserved_order=NULL,reserved_until=NULL "
                        "WHERE reserved_order=? AND status='reserved'",
                        (row["id"],))
                    self.db.execute(
                        "UPDATE orders SET status='cancelled' "
                        "WHERE id=?", (row["id"],))
                self.db.execute("COMMIT")
                return rows
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def pending_orders(self):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM orders WHERE status='pending_payment' "
            "AND coin IS NOT NULL ORDER BY id")]

    def buyer_orders(self, buyer_id, limit=10, offset=0):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM orders WHERE buyer_id=? ORDER BY id DESC "
            "LIMIT ? OFFSET ?", (buyer_id, limit, offset))]

    def buyer_orders_count(self, buyer_id):
        return self.db.execute(
            "SELECT COUNT(*) c FROM orders WHERE buyer_id=?",
            (buyer_id,)).fetchone()["c"]

    def reserved_stock(self, oid):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM stock WHERE reserved_order=? "
            "AND status='reserved' ORDER BY id", (oid,))]

    def claim_replacement(self, product, oid, expires_at,
                          country=None, exclude_ids=(), plan=None):
        """Atomically reserve one available account for this order."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                country = self._norm_country(country)
                exclude = [int(i) for i in (exclude_ids or ())]
                not_in = ""
                args = [product, country, country]
                if exclude:
                    not_in = "AND id NOT IN (%s) " % ",".join(
                        "?" * len(exclude))
                    args += exclude
                if plan and plan != "any":
                    import products as _products
                    row = None
                    for cand in self._plan_rows(product, country):
                        if cand["id"] in exclude:
                            continue
                        if _products.steam_plan_match(
                                self._cap_of(cand), plan):
                            row = cand
                            break
                else:
                    row = self.db.execute(
                        "SELECT * FROM stock WHERE product=? "
                        "AND status='available' "
                        "AND (? IS NULL OR country=?) " + not_in +
                        "ORDER BY checked_at DESC LIMIT 1",
                        args).fetchone()
                if not row:
                    self.db.execute("ROLLBACK")
                    return None
                self.db.execute(
                    "UPDATE stock SET status='reserved',"
                    "reserved_order=?,reserved_until=? WHERE id=?",
                    (oid, expires_at, row["id"]))
                self.db.execute("COMMIT")
                return dict(row)
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def record_payment(self, oid, coin, txid, amount):
        """True if this txid is new for the coin (anti-replay)."""
        with self.lock:
            try:
                self.db.execute(
                    "INSERT INTO payments(order_id,coin,txid,amount,"
                    "seen_at) VALUES(?,?,?,?,?)",
                    (oid, coin, txid, str(amount), time.time()))
                return True
            except sqlite3.IntegrityError:
                return False

    def mark_paid(self, oid, txid):
        """pending_payment -> paid exactly once. Returns True if won."""
        with self.lock:
            cur = self.db.execute(
                "UPDATE orders SET status='paid',txid=?,paid_at=? "
                "WHERE id=? AND status='pending_payment'",
                (txid, time.time(), oid))
            return cur.rowcount == 1

    def finish_delivery(self, oid, delivered_ids, owed):
        """Paid -> delivered/partial exactly once. Any shortfall
        is refunded in full to the buyer's wallet balance
        (balance- and crypto-paid alike) and owed is CLOSED
        (stored 0) — never both owed and refunded. Returns
        {owed, refunded_qty, refunded_cents} or False."""
        now = time.time()
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM orders WHERE id=?",
                    (oid,)).fetchone()
                if not row or row["status"] != "paid":
                    self.db.execute("ROLLBACK")
                    return False
                shortfall = owed
                for sid in delivered_ids:
                    self.db.execute(
                        "UPDATE stock SET status='sold',sold_at=?,"
                        "sold_order=?,reserved_order=NULL,"
                        "reserved_until=NULL WHERE id=? "
                        "AND status='reserved' AND reserved_order=?",
                        (now, oid, sid, oid))
                status = "delivered" if owed == 0 else "partial"
                refund_total = int(round(
                    row["usd_cents"] * owed / row["qty"])) \
                    if owed and row["qty"] else 0
                # Refund the whole shortfall to wallet balance
                # (crypto share too), minus anything already
                # refunded for this order. Owed then closes.
                bal_refund = max(
                    0, refund_total
                    - (row["balance_refunded_cents"] or 0))
                if bal_refund > 0:
                    self._credit_locked(
                        row["buyer_id"], bal_refund,
                        "shortfall refund order #%d" % oid,
                        order_id=oid)
                    self.db.execute(
                        "UPDATE orders SET "
                        "balance_refunded_cents="
                        "balance_refunded_cents+? WHERE id=?",
                        (bal_refund, oid))
                self.db.execute(
                    "UPDATE orders SET status=?,delivered=?,owed=0,"
                    "delivered_at=? WHERE id=?",
                    (status, len(delivered_ids), now, oid))
                self.db.execute(
                    "UPDATE users SET orders_count=orders_count+1,"
                    "spent_cents=spent_cents+? WHERE id=?",
                    (row["usd_cents"] - refund_total,
                     row["buyer_id"]))
                referral = None
                if len(delivered_ids) > 0:
                    referral = self._reward_referral_locked(
                        row["buyer_id"])
                self.db.execute("COMMIT")
                return {"owed": 0,
                        "refunded_qty": shortfall,
                        "refunded_cents": bal_refund,
                        "referral": referral}
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def release_expired(self, now=None):
        """Expire pending orders past deadline; release reservations.
        Returns expired order ids."""
        now = now or time.time()
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                ids = [r["id"] for r in self.db.execute(
                    "SELECT id FROM orders WHERE "
                    "status IN ('pending_payment','prechecking') "
                    "AND expires_at<?", (now,))]
                for oid in ids:
                    self.db.execute(
                        "UPDATE stock SET status='available',"
                        "reserved_order=NULL,reserved_until=NULL "
                        "WHERE reserved_order=? AND status='reserved'",
                        (oid,))
                    self.db.execute(
                        "UPDATE orders SET status='expired' WHERE id=?",
                        (oid,))
                    self._refund_hold_locked(
                        oid, "order expired — balance refunded")
                self.db.execute("COMMIT")
                return ids
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def cancel_order(self, oid, buyer_id=None):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                q = ("UPDATE orders SET status='cancelled' WHERE id=? "
                     "AND status IN ('pending_payment','prechecking')")
                args = [oid]
                if buyer_id is not None:
                    q += " AND buyer_id=?"
                    args.append(buyer_id)
                cur = self.db.execute(q, args)
                if cur.rowcount == 1:
                    self.db.execute(
                        "UPDATE stock SET status='available',"
                        "reserved_order=NULL,reserved_until=NULL "
                        "WHERE reserved_order=? AND status='reserved'",
                        (oid,))
                    self._refund_hold_locked(
                        oid, "order cancelled — balance refunded")
                self.db.execute("COMMIT")
                return cur.rowcount == 1
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    # ------------------------------------------------ users/admin
    def _ensure_user_locked(self, uid, username=None):
        now = time.time()
        self.db.execute(
            "INSERT INTO users(id,username,first_seen,last_seen) "
            "VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
            "username=COALESCE(excluded.username,users.username),"
            "last_seen=excluded.last_seen",
            (uid, username, now, now))

    def _credit_locked(self, uid, delta, reason, admin_id=None,
                       order_id=None):
        """Balance change + ledger row. Caller holds lock and,
        for multi-row transitions, an open BEGIN IMMEDIATE.
        Returns new balance; raises ValueError if it would go
        negative (caller rolls back)."""
        self._ensure_user_locked(uid)
        row = self.db.execute(
            "SELECT balance_cents FROM users WHERE id=?",
            (uid,)).fetchone()
        new = (row["balance_cents"] or 0) + int(delta)
        if new < 0:
            raise ValueError("insufficient balance")
        self.db.execute(
            "UPDATE users SET balance_cents=? WHERE id=?",
            (new, uid))
        self.db.execute(
            "INSERT INTO balance_ledger(user_id,delta_cents,"
            "balance_after,reason,admin_id,order_id,created_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (uid, int(delta), new, reason, admin_id, order_id,
             time.time()))
        return new

    def audit(self, admin_id, action, target="", detail=""):
        with self.lock:
            self.db.execute(
                "INSERT INTO audit_log(admin_id,action,target,"
                "detail,created_at) VALUES(?,?,?,?,?)",
                (admin_id, action, str(target), str(detail),
                 time.time()))

    def audit_recent(self, limit=20, offset=0):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM audit_log ORDER BY id DESC "
            "LIMIT ? OFFSET ?", (limit, offset))]

    def audit_count(self):
        return self.db.execute(
            "SELECT COUNT(*) c FROM audit_log").fetchone()["c"]

    def adjust_balance(self, uid, delta_cents, reason="",
                       admin_id=None):
        """Admin add/remove balance (delta may be negative, never
        below zero). Ledger + audit. Returns new balance."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                new = self._credit_locked(
                    uid, int(delta_cents), reason or "admin adjust",
                    admin_id=admin_id)
                self.db.execute(
                    "INSERT INTO audit_log(admin_id,action,target,"
                    "detail,created_at) VALUES(?,?,?,?,?)",
                    (admin_id, "balance_adjust", str(uid),
                     "%+d cents -> %d (%s)" % (
                         int(delta_cents), new, reason or "-"),
                     time.time()))
                self.db.execute("COMMIT")
                return new
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def set_balance(self, uid, cents, reason="", admin_id=None):
        if int(cents) < 0:
            raise ValueError("balance cannot be negative")
        with self.lock:
            self._ensure_user_locked(uid)
            cur = self.db.execute(
                "SELECT balance_cents FROM users WHERE id=?",
                (uid,)).fetchone()["balance_cents"] or 0
        return self.adjust_balance(uid, int(cents) - cur,
                                   reason or "admin set balance",
                                   admin_id=admin_id)

    def balance_of(self, uid):
        row = self.db.execute(
            "SELECT balance_cents FROM users WHERE id=?",
            (uid,)).fetchone()
        return (row["balance_cents"] or 0) if row else 0

    def balance_ledger(self, uid, limit=10, offset=0):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM balance_ledger WHERE user_id=? "
            "ORDER BY id DESC LIMIT ? OFFSET ?",
            (uid, limit, offset))]

    def balance_ledger_count(self, uid):
        return self.db.execute(
            "SELECT COUNT(*) c FROM balance_ledger "
            "WHERE user_id=?", (uid,)).fetchone()["c"]

    def is_banned(self, uid):
        row = self.db.execute(
            "SELECT banned FROM users WHERE id=?",
            (uid,)).fetchone()
        return bool(row and row["banned"])

    def set_banned(self, uid, banned, reason="", admin_id=None):
        with self.lock:
            self._ensure_user_locked(uid)
            self.db.execute(
                "UPDATE users SET banned=?,banned_reason=? "
                "WHERE id=?",
                (1 if banned else 0,
                 reason if banned else None, uid))
        self.audit(admin_id, "ban" if banned else "unban", uid,
                   reason)
        return bool(banned)

    def delete_user(self, uid, admin_id=None):
        """Soft-delete: anonymize + hide from user lists. Orders,
        payments, ledger and audit are preserved. Balance is
        kept (not confiscated); if the user returns, /start
        reactivates the same account."""
        with self.lock:
            self._ensure_user_locked(uid)
            cur = self.db.execute(
                "UPDATE users SET username=NULL,deleted_at=? "
                "WHERE id=? AND deleted_at IS NULL",
                (time.time(), uid))
            done = cur.rowcount == 1
        if done:
            self.audit(admin_id, "delete_user", uid,
                       "soft-delete (orders/audit preserved)")
        return done

    def get_user(self, uid):
        row = self.db.execute(
            "SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        return dict(row) if row else None

    def list_users(self, query="", limit=10, offset=0):
        q = str(query or "").strip().lstrip("@")
        where = "deleted_at IS NULL"
        args = []
        if q:
            if q.isdigit():
                where += " AND id=?"
                args.append(int(q))
            else:
                where += " AND username LIKE ?"
                args.append("%" + q + "%")
        total = self.db.execute(
            "SELECT COUNT(*) c FROM users WHERE " + where,
            args).fetchone()["c"]
        rows = [dict(r) for r in self.db.execute(
            "SELECT * FROM users WHERE " + where +
            " ORDER BY COALESCE(last_seen,first_seen) DESC "
            "LIMIT ? OFFSET ?", args + [limit, offset])]
        return rows, total

    def broadcast_recipients(self):
        return [r["id"] for r in self.db.execute(
            "SELECT id FROM users WHERE deleted_at IS NULL "
            "ORDER BY id")]

    def user_orders(self, uid, limit=10):
        return self.buyer_orders(uid, limit)

    # ------------------------------------------------ balance pay
    def _refund_hold_locked(self, oid, reason):
        """Refund un-refunded balance held for an order (inside
        caller's transaction). Returns refunded cents."""
        row = self.db.execute(
            "SELECT buyer_id,balance_paid_cents,"
            "balance_refunded_cents FROM orders WHERE id=?",
            (oid,)).fetchone()
        if not row:
            return 0
        due = (row["balance_paid_cents"] or 0) - \
            (row["balance_refunded_cents"] or 0)
        if due <= 0:
            return 0
        self._credit_locked(row["buyer_id"], due, reason,
                            order_id=oid)
        self.db.execute(
            "UPDATE orders SET balance_refunded_cents="
            "balance_refunded_cents+? WHERE id=?", (due, oid))
        return due

    def pay_order_with_balance(self, oid):
        """Full balance payment: deduct exact total + mark paid
        atomically, exactly once. Only after pre-check passed
        (prechecked_at set) — never before. Returns True if won."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM orders WHERE id=?",
                    (oid,)).fetchone()
                if not row or row["status"] != "pending_payment" \
                        or not row["prechecked_at"] \
                        or row["coin"]:
                    self.db.execute("ROLLBACK")
                    return False
                due = row["usd_cents"] - \
                    (row["balance_paid_cents"] or 0)
                # _credit_locked raises if balance < due
                self._credit_locked(
                    row["buyer_id"], -due,
                    "balance payment order #%d" % oid, order_id=oid)
                self.db.execute(
                    "UPDATE orders SET status='paid',coin='BALANCE',"
                    "txid='balance',paid_at=?,"
                    "balance_paid_cents=balance_paid_cents+? "
                    "WHERE id=?", (time.time(), due, oid))
                self.db.execute("COMMIT")
                return True
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def hold_partial_balance(self, oid):
        """Deduct available balance (< total) as part-payment;
        crypto invoice then covers only the exact remainder.
        Idempotent: a second call returns the existing hold.
        Refunded automatically on cancel/expire. Returns held
        cents (0 if no balance / already full)."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM orders WHERE id=?",
                    (oid,)).fetchone()
                if not row or row["status"] != "pending_payment" \
                        or not row["prechecked_at"]:
                    self.db.execute("ROLLBACK")
                    return 0
                held = row["balance_paid_cents"] or 0
                if held:
                    self.db.execute("COMMIT")
                    return held
                bal = self.balance_of(row["buyer_id"])
                hold = min(bal, row["usd_cents"] - 1)
                if hold <= 0:
                    self.db.execute("ROLLBACK")
                    return 0
                self._credit_locked(
                    row["buyer_id"], -hold,
                    "partial balance hold order #%d" % oid,
                    order_id=oid)
                self.db.execute(
                    "UPDATE orders SET balance_paid_cents=? "
                    "WHERE id=?", (hold, oid))
                self.db.execute("COMMIT")
                return hold
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def refund_order_to_balance(self, oid, admin_id=None):
        """Admin manual refund: credit the full order total to
        the buyer's balance (minus any balance already refunded),
        release reservations, mark refunded. Exactly once.
        Returns credited cents or None if not refundable."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM orders WHERE id=?",
                    (oid,)).fetchone()
                if not row or row["status"] in (
                        "refunded", "cancelled", "expired"):
                    self.db.execute("ROLLBACK")
                    return None
                # Credit only what was actually paid: full total
                # for paid/delivered orders (crypto share becomes
                # wallet balance), just the held balance for a
                # still-pending order. Never invent money.
                paid_cents = row["usd_cents"] if row["status"] in (
                    "paid", "delivered", "partial") else \
                    (row["balance_paid_cents"] or 0)
                credit = paid_cents - \
                    (row["balance_refunded_cents"] or 0)
                if credit > 0:
                    self._credit_locked(
                        row["buyer_id"], credit,
                        "admin refund order #%d" % oid,
                        admin_id=admin_id, order_id=oid)
                self.db.execute(
                    "UPDATE stock SET status='available',"
                    "reserved_order=NULL,reserved_until=NULL "
                    "WHERE reserved_order=? AND status='reserved'",
                    (oid,))
                self.db.execute(
                    "UPDATE orders SET status='refunded',"
                    "balance_refunded_cents=? WHERE id=?",
                    (paid_cents, oid))
                self.db.execute(
                    "INSERT INTO audit_log(admin_id,action,target,"
                    "detail,created_at) VALUES(?,?,?,?,?)",
                    (admin_id, "refund_order", str(oid),
                     "%d cents to balance of %d"
                     % (credit, row["buyer_id"]), time.time()))
                self.db.execute("COMMIT")
                return credit
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def mark_paid_manual(self, oid, admin_id=None):
        """Admin manual deliver: pending -> paid (no payment),
        exactly once. Delivery itself goes through shop.deliver."""
        with self.lock:
            cur = self.db.execute(
                "UPDATE orders SET status='paid',coin='MANUAL',"
                "txid='manual',paid_at=? WHERE id=? AND status IN "
                "('pending_payment','prechecking')",
                (time.time(), oid))
            won = cur.rowcount == 1
        if won:
            self.audit(admin_id, "manual_deliver", oid, "")
        return won

    def admin_orders(self, limit=15, offset=0, status=None):
        where, args = "", []
        if status:
            where = "WHERE status=?"
            args.append(status)
        total = self.db.execute(
            "SELECT COUNT(*) c FROM orders " + where,
            args).fetchone()["c"]
        rows = [dict(r) for r in self.db.execute(
            "SELECT * FROM orders " + where +
            " ORDER BY id DESC LIMIT ? OFFSET ?",
            args + [limit, offset])]
        return rows, total

    def export_stock(self, product):
        """Available stock rows (with capture) for admin export."""
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM stock WHERE product=? "
            "AND status='available' ORDER BY id", (product,))]

    def purge_dead(self, product=None):
        with self.lock:
            if product:
                cur = self.db.execute(
                    "DELETE FROM stock WHERE product=? "
                    "AND status='dead'", (product,))
            else:
                cur = self.db.execute(
                    "DELETE FROM stock WHERE status='dead'")
            return cur.rowcount

    def user_profile(self, uid, username=None):
        """Profile-table data (Nexa shop style) incl. real wallet
        balance, ban and membership inputs."""
        with self.lock:
            self._ensure_user_locked(uid, username)
            if username:
                # Returning user reactivates a soft-deleted row.
                self.db.execute(
                    "UPDATE users SET deleted_at=NULL WHERE id=?",
                    (uid,))
            row = self.db.execute(
                "SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        d = dict(row) if row else {}
        return {"id": uid, "username": d.get("username") or username,
                "orders_count": d.get("orders_count") or 0,
                "spent_cents": d.get("spent_cents") or 0,
                "balance_cents": d.get("balance_cents") or 0,
                "banned": bool(d.get("banned")),
                "banned_reason": d.get("banned_reason"),
                "first_seen": d.get("first_seen")}

    def stats(self, product=None):
        counts = self.stock_counts(product)
        row = self.db.execute(
            "SELECT COUNT(*) c, COALESCE(SUM(usd_cents),0) s "
            "FROM orders WHERE status IN ('delivered','partial')"
        ).fetchone()
        pending = self.db.execute(
            "SELECT COUNT(*) c FROM orders "
            "WHERE status='pending_payment'").fetchone()["c"]
        return {"stock": counts, "sales_orders": row["c"],
                "sales_cents": row["s"], "pending": pending}

    def dashboard_stats(self):
        """Admin dashboard: today/total sales, revenue per
        product/coin, users, stock, pending. Revenue counts the
        delivered share of delivered/partial orders."""
        import datetime
        midnight = datetime.datetime.now().replace(
            hour=0, minute=0, second=0, microsecond=0).timestamp()
        done = "status IN ('delivered','partial')"
        share = ("CAST(usd_cents * delivered AS REAL) / qty")
        today = self.db.execute(
            "SELECT COUNT(*) c, COALESCE(SUM(%s),0) s FROM orders "
            "WHERE %s AND delivered_at>=?" % (share, done),
            (midnight,)).fetchone()
        total = self.db.execute(
            "SELECT COUNT(*) c, COALESCE(SUM(%s),0) s FROM orders "
            "WHERE %s" % (share, done)).fetchone()
        by_product = [(r["product"], r["c"], int(round(r["s"])))
                      for r in self.db.execute(
                          "SELECT product, COUNT(*) c, "
                          "COALESCE(SUM(%s),0) s FROM orders "
                          "WHERE %s GROUP BY product"
                          % (share, done))]
        by_coin = [(r["coin"] or "?", r["c"],
                    int(round(r["s"])))
                   for r in self.db.execute(
                       "SELECT coin, COUNT(*) c, "
                       "COALESCE(SUM(%s),0) s FROM orders "
                       "WHERE %s GROUP BY coin" % (share, done))]
        users = self.db.execute(
            "SELECT COUNT(*) c, COALESCE(SUM(banned),0) b, "
            "COALESCE(SUM(balance_cents),0) bal FROM users "
            "WHERE deleted_at IS NULL").fetchone()
        pending = self.db.execute(
            "SELECT COUNT(*) c FROM orders WHERE status IN "
            "('pending_payment','prechecking','paid')"
        ).fetchone()["c"]
        return {"today_orders": today["c"],
                "today_cents": int(round(today["s"])),
                "total_orders": total["c"],
                "total_cents": int(round(total["s"])),
                "by_product": by_product, "by_coin": by_coin,
                "users": users["c"], "banned": users["b"],
                "wallet_cents": users["bal"],
                "pending": pending,
                "stock": self.stock_counts()}

    # ------------------------------------------------ GGSoma screens
    # Invite Center / Redeem Code / Reseller API / Top up balance
    # (Mohamad 2026-12-15, GGSoma-style redesign).
    def record_referral(self, user_id, referrer_id):
        """Record who invited a NEW user, exactly once. Self-
        referral and re-attribution are refused. Returns True
        if recorded."""
        user_id, referrer_id = int(user_id), int(referrer_id)
        if user_id == referrer_id or referrer_id <= 0:
            return False
        with self.lock:
            self._ensure_user_locked(user_id)
            self._ensure_user_locked(referrer_id)
            cur = self.db.execute(
                "INSERT OR IGNORE INTO referrals"
                "(user_id,referrer_id,created_at) VALUES(?,?,?)",
                (user_id, referrer_id, time.time()))
            return cur.rowcount == 1

    def referral_stats(self, uid):
        row = self.db.execute(
            "SELECT COUNT(*) invited, "
            "COALESCE(SUM(rewarded_at IS NOT NULL),0) rewarded "
            "FROM referrals WHERE referrer_id=?", (uid,)).fetchone()
        earned = self.db.execute(
            "SELECT COALESCE(SUM(delta_cents),0) s "
            "FROM balance_ledger WHERE user_id=? "
            "AND reason LIKE 'referral bonus%'", (uid,)).fetchone()
        return {"invited": row["invited"] or 0,
                "rewarded": row["rewarded"] or 0,
                "earned_cents": earned["s"] or 0}

    def _reward_referral_locked(self, buyer_id):
        """Inside finish_delivery's transaction: on the invited
        user's first delivered order, credit the referrer the
        configured bonus exactly once. Returns (referrer, cents)
        or None."""
        try:
            bonus = int(self.get_setting(
                "referral_bonus_cents", "0") or 0)
        except ValueError:
            bonus = 0
        row = self.db.execute(
            "SELECT referrer_id FROM referrals WHERE user_id=? "
            "AND rewarded_at IS NULL", (buyer_id,)).fetchone()
        if not row:
            return None
        self.db.execute(
            "UPDATE referrals SET rewarded_at=? WHERE user_id=?",
            (time.time(), buyer_id))
        if bonus > 0:
            self._credit_locked(
                row["referrer_id"], bonus,
                "referral bonus (user %d first order)" % buyer_id)
            return row["referrer_id"], bonus
        return row["referrer_id"], 0

    def create_redeem_code(self, code, amount_cents, uses=1,
                           admin_id=None):
        code = str(code).strip().upper()
        with self.lock:
            self.db.execute(
                "INSERT INTO redeem_codes(code,amount_cents,"
                "uses_left,created_by,created_at) VALUES(?,?,?,?,?) "
                "ON CONFLICT(code) DO UPDATE SET "
                "amount_cents=excluded.amount_cents,"
                "uses_left=excluded.uses_left",
                (code, int(amount_cents), int(uses), admin_id,
                 time.time()))
        self.audit(admin_id, "redeem_code_create", code,
                   "%d cents x%d" % (amount_cents, uses))
        return code

    def redeem_code(self, uid, code):
        """Redeem once per user, while uses remain. Credits the
        wallet atomically. Returns amount_cents or raises
        ValueError with a buyer-safe reason."""
        code = str(code or "").strip().upper()
        if not code:
            raise ValueError("empty code")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM redeem_codes WHERE code=?",
                    (code,)).fetchone()
                if not row or (row["uses_left"] or 0) <= 0:
                    raise ValueError("invalid or used-up code")
                used = self.db.execute(
                    "SELECT 1 FROM redeem_uses WHERE code=? "
                    "AND user_id=?", (code, uid)).fetchone()
                if used:
                    raise ValueError(
                        "you already redeemed this code")
                self.db.execute(
                    "INSERT INTO redeem_uses(code,user_id,used_at) "
                    "VALUES(?,?,?)", (code, uid, time.time()))
                self.db.execute(
                    "UPDATE redeem_codes SET uses_left=uses_left-1 "
                    "WHERE code=?", (code,))
                self._credit_locked(
                    uid, row["amount_cents"],
                    "redeem code %s" % code)
                self.db.execute("COMMIT")
                return row["amount_cents"]
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def set_api_key(self, uid, key_hash):
        with self.lock:
            self._ensure_user_locked(uid)
            self.db.execute(
                "INSERT INTO api_keys(user_id,key_hash,created_at) "
                "VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET "
                "key_hash=excluded.key_hash,"
                "created_at=excluded.created_at,last_used=NULL",
                (uid, key_hash, time.time()))

    def api_key_info(self, uid):
        row = self.db.execute(
            "SELECT created_at,last_used FROM api_keys "
            "WHERE user_id=?", (uid,)).fetchone()
        return dict(row) if row else None

    def create_topup(self, uid, usd_cents, coin, address,
                     coin_amount, expiry_min=30):
        now = time.time()
        with self.lock:
            self._ensure_user_locked(uid)
            cur = self.db.execute(
                "INSERT INTO topups(user_id,usd_cents,coin,address,"
                "coin_amount,status,created_at,expires_at) "
                "VALUES(?,?,?,?,?,'pending',?,?)",
                (uid, int(usd_cents), coin, address,
                 str(coin_amount), now, now + expiry_min * 60))
            return self.get_topup(cur.lastrowid)

    def get_topup(self, tid):
        row = self.db.execute(
            "SELECT * FROM topups WHERE id=?", (tid,)).fetchone()
        return dict(row) if row else None

    def pending_topups(self):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM topups WHERE status='pending' "
            "ORDER BY id")]

    def complete_topup(self, tid, txid):
        """Credit the wallet exactly once when the exact top-up
        payment is seen. Returns topup dict or None."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM topups WHERE id=?",
                    (tid,)).fetchone()
                if not row or row["status"] != "pending":
                    self.db.execute("ROLLBACK")
                    return None
                # anti-replay: same txid never credits twice
                try:
                    self.db.execute(
                        "INSERT INTO payments(order_id,coin,txid,"
                        "amount,seen_at) VALUES(?,?,?,?,?)",
                        (-int(tid), row["coin"], txid,
                         row["coin_amount"], time.time()))
                except Exception:
                    self.db.execute("ROLLBACK")
                    return None
                self.db.execute(
                    "UPDATE topups SET status='paid',txid=?,"
                    "paid_at=? WHERE id=?",
                    (txid, time.time(), tid))
                self._credit_locked(
                    row["user_id"], row["usd_cents"],
                    "crypto top-up #%d" % tid)
                self.db.execute("COMMIT")
                return self.get_topup(tid)
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def expire_topups(self, now=None):
        now = now or time.time()
        with self.lock:
            rows = [dict(r) for r in self.db.execute(
                "SELECT * FROM topups WHERE status='pending' "
                "AND expires_at<?", (now,))]
            for r in rows:
                self.db.execute(
                    "UPDATE topups SET status='expired' "
                    "WHERE id=?", (r["id"],))
            return rows
