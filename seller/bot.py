#!/usr/bin/env python3
"""Standalone premium bulk seller bot (raw Telegram Bot API).

Products (products.py): Crunchyroll 100=$5 min 100, Paramount+
100=$5 min 100, ExitLag 10=$3 min 10. Buyer: choose product + quantity -> accounts rocket-checked
BEFORE payment (dead replaced; if alive < qty buyer is told the
exact alive count, no invoice) -> choose coin ->
pay the unique amount to admin's address -> chain watcher
auto-confirms -> accounts re-checked live, dead replaced -> hits
file delivered, one horizontal pipe line per account with full
capture + country flag.
Design: Nexa shop style — banner photo on home/product screens,
profile table (Username/User ID/Membership/Balance/Total spent),
product listings with plans/prices tables, rich HTML messages,
buttons 2-per-row, premium-emoji configurable + unicode fallback.
Admin: add stock (auto-check, Premium only), set price/min qty/
addresses, hide/show any product (hidden = invisible to buyers
everywhere, stock/orders preserved, admin sees 🚫 hidden), edit
per-product Notes/Hints (shown on product + payment screens),
stats, emoji mode. Big Admin Panel: users list/search/detail,
add/remove/set balance (ledger+audit; wallet checkout after
pre-check, partial balance+crypto exact remainder), ban/unban,
soft-delete users, broadcast, orders list/detail with manual
deliver/refund/cancel, stock export/purge-dead, dashboard stats,
audit log.
"""
import hashlib
import html
import secrets
from decimal import Decimal
import io
import json
import os
import random
import re
import threading
import traceback
import time
import zipfile
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import checker
import payments
import payqr
import progress as progress_ui
import products
from capture_line import (capture_line, country_label, flag_emoji,
                          render_category_file, render_hits_file)
from classify import classify_capture
from emojis import Emoji, chunk_rows, fit_rows, keyboard
from shop import Shop, ShopError
from store import Store

HERE = os.path.dirname(os.path.abspath(__file__))
ADMIN = 8550198013


def read_token():
    env = os.environ.get("CRUNCHY_SELLER_TOKEN", "").strip()
    if env:
        return env
    try:
        with open(os.path.join(HERE, "bot_token.txt")) as fh:
            return fh.read().strip()
    except OSError:
        return ""


TOKEN = read_token()
store = Store(os.environ.get("CRUNCHY_SELLER_DB") or os.path.join(HERE, "crunchy_seller.db"))
shop = Shop(store, checker.check)
state = {}          # uid -> (mode, data)
steam_search_state = {}  # uid -> last game query (pagination)
product_search_state = {}  # uid -> last product query (pages)
state_lock = threading.Lock()
# Multi-user concurrency: updates run on a thread pool; a striped
# per-user lock keeps ONE user's taps in order while different
# users (and admin intake vs buyers) run fully in parallel.
update_pool = ThreadPoolExecutor(max_workers=16,
                                 thread_name_prefix="upd")
_user_locks = [threading.Lock() for _ in range(64)]
_order_locks = [threading.Lock() for _ in range(64)]


_error_log_lock = threading.Lock()
_last_admin_error_notice = [0.0]


def log_error(where, exc=None, notify=True):
    """Traceback to errors.log (mode 600), never to chat. Admin
    notified at most once per 10 min for repeated errors."""
    try:
        with _error_log_lock:
            path = os.path.join(HERE, "errors.log")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT
                         | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as fh:
                fh.write("%s %s\n" % (
                    time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                  time.gmtime()), where))
                if exc is not None:
                    fh.write("".join(traceback.format_exception(
                        type(exc), exc, exc.__traceback__)))
    except Exception:
        pass
    print("error in %s: %s" % (
        where, type(exc).__name__ if exc else "?"), flush=True)
    now = time.time()
    if notify and now - _last_admin_error_notice[0] > 600:
        _last_admin_error_notice[0] = now
        try:
            send(ADMIN, "⚠️ Bot error in <b>%s</b> (%s) — logged, "
                        "bot kept running and recovered."
                 % (esc(where),
                    esc(type(exc).__name__ if exc else "?")))
        except Exception:
            pass


def user_lock(uid):
    return _user_locks[hash(uid) % len(_user_locks)]


def order_lock(oid):
    return _order_locks[hash(oid) % len(_order_locks)]


intake_lock = threading.Lock()
intake_running = [0]    # count of live intake batches


def intake_started():
    with intake_lock:
        intake_running[0] += 1


def intake_finished():
    with intake_lock:
        intake_running[0] = max(0, intake_running[0] - 1)


def intake_active():
    with intake_lock:
        return intake_running[0] > 0


intake_active_jobs = set()   # job ids checking right now
intake_retry_scheduled = set()  # job ids with a delayed retry
intake_stop_events = {}     # job_id -> threading.Event (🛑 Stop)


def request_intake_stop(job_id):
    """Set 🛑 Stop for one intake job; True if it is running."""
    with intake_lock:
        ev = intake_stop_events.get(job_id)
    if ev is None:
        return False
    ev.set()
    return True


def schedule_intake_retry(job_id, chat_id, product,
                          delay_s=600):
    """A batch still blocked after every in-process cooldown
    retries by itself after a delay — no restart, no /resume.
    The saved job is re-read then, so nothing is rechecked or
    lost; a restart meanwhile resumes it on startup instead."""
    with intake_lock:
        if job_id in intake_retry_scheduled:
            return False
        intake_retry_scheduled.add(job_id)

    def _retry():
        with intake_lock:
            intake_retry_scheduled.discard(job_id)
        try:
            for job in store.pending_intakes():
                if job["id"] == job_id:
                    add_stock_flow(chat_id, product, job=job)
                    return
        except Exception as exc:
            print("intake retry error: %s" % type(exc).__name__,
                  flush=True)

    timer = threading.Timer(delay_s, _retry)
    timer.daemon = True
    timer.start()
    return True


recheck_lock = threading.Lock()     # one stock recheck at a time
precheck_active = set()             # uids with a pre-payment check running
precheck_lock = threading.Lock()
photo_lock = threading.Lock()


def emoji():
    try:
        ids = json.loads(store.get_setting("custom_emoji_ids", "{}"))
    except ValueError:
        ids = {}
    return Emoji(store.get_setting("emoji_mode", "unicode"), ids)


# ------------------------------------------------------------ TG API
# Stability layer (2026-12-15): Telegram API transient timeouts /
# 502s / 429s must NEVER kill the process or a handler. Every call
# retries with exponential backoff + jitter over a per-thread
# keepalive session (fresh TLS handshake per call was a big part
# of the perceived slowness). Only real 4xx auth/bad-request
# errors raise immediately.
try:
    import requests as _requests
    from requests.adapters import HTTPAdapter as _HTTPAdapter
except Exception:  # pragma: no cover - venv always has requests
    _requests = None

_tls = threading.local()
API_ATTEMPTS = 5


def _session():
    sess = getattr(_tls, "session", None)
    if sess is None:
        sess = _requests.Session()
        adapter = _HTTPAdapter(pool_connections=4, pool_maxsize=8,
                               max_retries=0)
        sess.mount("https://", adapter)
        sess.headers.update({"Connection": "keep-alive"})
        _tls.session = sess
    return sess


def _backoff(attempt, retry_after=None):
    if retry_after:
        delay = min(float(retry_after), 30.0)
    else:
        delay = min(0.5 * (2 ** attempt), 8.0)
    time.sleep(delay + random.uniform(0, 0.3))


def _api_once(method, params, timeout):
    """One HTTP attempt. Returns (status, parsed_json)."""
    url = "https://api.telegram.org/bot%s/%s" % (TOKEN, method)
    data = {k: (json.dumps(v) if isinstance(v, (dict, list)) else v)
            for k, v in params.items() if v is not None}
    if _requests is not None:
        resp = _session().post(url, data=data, timeout=timeout)
        try:
            body = resp.json()
        except ValueError:
            body = {}
        return resp.status_code, body
    req = urllib.request.Request(
        url, data=urllib.parse.urlencode(data).encode())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        except Exception:
            return exc.code, {}


def _strip_button_styles(params):
    """Copy of params with inline-button `style` removed, or
    None if there was no style to strip. Fallback for clients/
    API versions that reject the style field — the 🟢/🔴 label
    dot still shows stock state, user never sees an error."""
    markup = params.get("reply_markup")
    if not isinstance(markup, dict):
        return None
    rows = markup.get("inline_keyboard") or []
    if not any(isinstance(b, dict) and "style" in b
               for row in rows for b in row):
        return None
    clean = dict(params)
    clean["reply_markup"] = {"inline_keyboard": [
        [{k: v for k, v in b.items() if k != "style"}
         if isinstance(b, dict) else b for b in row]
        for row in rows]}
    return clean


def api(method, **params):
    """Telegram API call with retry/backoff. Network errors,
    timeouts, 429 and 5xx retry (429 honours retry_after);
    other 4xx raise RuntimeError with the Telegram description.
    getUpdates gets a read timeout above its long-poll window."""
    if method == "getUpdates":
        timeout = float(params.get("timeout") or 20) + 10
        attempts = 1          # polling loop backs off + retries
    elif method == "answerCallbackQuery":
        timeout = 8
        attempts = 2          # must stay snappy, never block a tap
    elif method == "getMe":
        timeout = 8
        attempts = 2          # startup loop retries forever anyway
    else:
        timeout = 10
        attempts = 3
    last_exc = None
    for attempt in range(attempts):
        try:
            status, body = _api_once(method, params, timeout)
        except Exception as exc:      # URLError/timeout/conn reset
            last_exc = exc
            if attempt + 1 < attempts:
                _backoff(attempt)
                continue
            raise
        if body.get("ok"):
            return body
        code = body.get("error_code") or status
        if code == 429 and attempt + 1 < attempts:
            _backoff(attempt, (body.get("parameters") or {})
                     .get("retry_after"))
            continue
        if (code >= 500 or status >= 500) and attempt + 1 < attempts:
            _backoff(attempt)
            continue
        stripped = _strip_button_styles(params)
        if stripped is not None:
            params = stripped      # retry once without style
            if attempt + 1 >= attempts:
                status, body = _api_once(method, params, timeout)
                if body.get("ok"):
                    return body
                raise RuntimeError("Telegram %s %s: %s" % (
                    method, body.get("error_code") or status,
                    body.get("description") or status))
            continue
        raise RuntimeError("Telegram %s %s: %s" % (
            method, code, body.get("description") or status))
    raise last_exc or RuntimeError("Telegram %s failed" % method)


def _post_multipart(method, fields, file_field, filename,
                    file_bytes, content_type, timeout=60,
                    attempts=3):
    """Multipart upload (sendDocument/sendPhoto) with the same
    retry/backoff policy as api()."""
    url = "https://api.telegram.org/bot%s/%s" % (TOKEN, method)
    last_exc = None
    for attempt in range(attempts):
        try:
            if _requests is not None:
                resp = _session().post(
                    url, data=fields,
                    files={file_field: (filename, file_bytes,
                                        content_type)},
                    timeout=timeout)
                body = resp.json()
                if body.get("ok"):
                    return body
                code = body.get("error_code") or resp.status_code
                if code == 429 or code >= 500:
                    if attempt + 1 < attempts:
                        _backoff(
                            attempt,
                            (body.get("parameters") or {})
                            .get("retry_after"))
                    continue
                # style-field fallback: resend markup w/o style
                raw = fields.get("reply_markup")
                if isinstance(raw, str) and '"style"' in raw:
                    try:
                        stripped = _strip_button_styles(
                            {"reply_markup": json.loads(raw)})
                    except ValueError:
                        stripped = None
                    if stripped is not None:
                        fields = dict(fields)
                        fields["reply_markup"] = json.dumps(
                            stripped["reply_markup"])
                        continue
                raise RuntimeError("Telegram %s %s" % (method, code))
            boundary = "----crunchy%d" % int(time.time() * 1000)
            buf = io.BytesIO()
            for name, value in fields.items():
                buf.write(("--%s\r\nContent-Disposition: form-data; "
                           "name=\"%s\"\r\n\r\n%s\r\n"
                           % (boundary, name, value)).encode())
            buf.write(("--%s\r\nContent-Disposition: form-data; "
                       "name=\"%s\"; filename=\"%s\"\r\n"
                       "Content-Type: %s\r\n\r\n"
                       % (boundary, file_field, filename,
                          content_type)).encode())
            buf.write(file_bytes)
            buf.write(("\r\n--%s--\r\n" % boundary).encode())
            req = urllib.request.Request(
                url, data=buf.getvalue(),
                headers={"Content-Type":
                         "multipart/form-data; boundary=%s"
                         % boundary})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read())
        except RuntimeError:
            raise
        except Exception as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                _backoff(attempt)
    raise last_exc or RuntimeError("Telegram %s failed" % method)


def _get_bytes(url, timeout=60):
    last_exc = None
    for attempt in range(3):
        try:
            if _requests is not None:
                resp = _session().get(url, timeout=timeout)
                resp.raise_for_status()
                return resp.content
            with urllib.request.urlopen(url, timeout=timeout) as r:
                return r.read()
        except Exception as exc:
            last_exc = exc
            if attempt + 1 < 3:
                _backoff(attempt)
    raise last_exc


def _strip_markup(rows):
    """Copy of keyboard rows without newer Bot API fields
    (style / icon_custom_emoji_id). If Telegram ever rejects
    those fields the whole markup fails and the button looks
    dead — retrying stripped keeps the screen working."""
    if not rows:
        return rows
    return [[{k: v for k, v in btn.items()
              if k not in ("style", "icon_custom_emoji_id")}
             for btn in row] for row in rows]


def send(chat_id, text, rows=None):
    params = {"chat_id": chat_id, "text": text, "parse_mode": "HTML",
              "disable_web_page_preview": True}
    if rows:
        params["reply_markup"] = keyboard(rows)
    try:
        return api("sendMessage", **params)
    except Exception:
        pass
    if "<blockquote expandable>" in text:
        try:
            params["text"] = text.replace(
                "<blockquote expandable>", "<blockquote>")
            return api("sendMessage", **params)
        except Exception:
            params["text"] = text
    if rows:
        try:
            params["reply_markup"] = keyboard(_strip_markup(rows))
            return api("sendMessage", **params)
        except Exception:
            pass
    return None


def edit(chat_id, message_id, text, rows=None):
    """Edit a message, NEVER dead-end silently.

    Root cause of 'Users button not working': photo_messages is
    in-memory, so after a restart an old banner/photo message is
    edited with editMessageText, Telegram rejects it ('no text
    in the message to edit'), the exception was swallowed and
    nothing visibly happened. Now: try caption/text in the
    right order, retry with stripped markup, and finally send
    a fresh message so the tap always produces the screen."""
    with photo_lock:
        is_photo = (chat_id, message_id) in photo_messages
    variants = []
    texts = [text]
    if "<blockquote expandable>" in text:
        texts.append(text.replace(
            "<blockquote expandable>", "<blockquote>"))
    for text in texts:
        for use_rows in (rows, _strip_markup(rows)):
             caption = {"chat_id": chat_id, "message_id": message_id,
                        "caption": text, "parse_mode": "HTML"}
             plain = {"chat_id": chat_id, "message_id": message_id,
                      "text": text, "parse_mode": "HTML",
                      "disable_web_page_preview": True}
             if use_rows:
                 caption["reply_markup"] = keyboard(use_rows)
                 plain["reply_markup"] = keyboard(use_rows)
             pair = [("editMessageCaption", caption),
                     ("editMessageText", plain)]
             if len(text) > 1024:
                 # Photo captions cap at 1024: never slice a
                 # sentence — edit as full text instead (fresh
                 # message fallback below if photo rejects it).
                 pair = [("editMessageText", plain)]
             elif not is_photo:
                 pair.reverse()
             variants.extend(pair)
    for method, params in variants:
        try:
            result = api(method, **params)
            if method == "editMessageCaption":
                with photo_lock:
                    photo_messages.add((chat_id, message_id))
            return result
        except Exception as exc:
            if "message is not modified" in str(exc).lower():
                return {"ok": True, "result": True}
            continue
    # Message deleted / too old / uneditable: fresh screen.
    return send(chat_id, text, rows)


def edit_progress(chat_id, message_id, text, rows=None):
    """Edit a progress card. Returns Telegram retry_after seconds
    on 429 (caller must not edit until it expires), else None.
    'message is not modified' counts as success."""
    params = {"chat_id": chat_id, "message_id": message_id,
              "text": text, "parse_mode": "HTML",
              "disable_web_page_preview": True}
    if rows:
        params["reply_markup"] = keyboard(rows)
    try:
        api("editMessageText", **params)
    except Exception as exc:
        low = str(exc).lower()
        if ("message to edit not found" in low
                or "message_id_invalid" in low
                or "message can't be edited" in low):
            return "deleted"   # caller recreates the card
        # api() already retried; next tick re-offers
    return None


class ProgressReporter:
    """Live big progress card: throttled edits, recent hits,
    breakdowns. Used for stock intake + buyer re-check."""

    def __init__(self, chat_id, product, title="Checking",
                 initial_total=0, rows=None):
        self.chat_id = chat_id
        self.cfg = products.get(product)
        self.title = title
        self.hits = []
        self.free = []
        self.on_hold = []
        self.expired = []
        self.problem = []
        self.rows = rows
        self.mid = None
        self.lock = threading.Lock()
        self.editor = progress_ui.ThrottledEditor(
            self._edit, async_mode=True)
        if initial_total:
            card = progress_ui.progress_card(
                self.cfg["name"], emoji().text(self.cfg["icon"]),
                {"checked": 0, "premium": 0, "free": 0,
                 "failed": 0}, initial_total, stage="Starting…",
                title=title)
            msg = send(chat_id, card, self.rows)
            self.mid = ((msg or {}).get("result") or {}).get(
                "message_id")

    def _edit(self, text):
        try:
            if not self.mid:
                msg = send(self.chat_id, text, self.rows)
                self.mid = ((msg or {}).get("result") or {}).get(
                    "message_id")
                return None
            res = edit_progress(self.chat_id, self.mid, text,
                                self.rows)
            if res == "deleted":
                self.mid = None
                msg = send(self.chat_id, text, self.rows)
                self.mid = ((msg or {}).get("result") or {}).get(
                    "message_id")
            return None
        except Exception:
            return None  # progress never kills the batch

    def __call__(self, counts, total, speed, event=None):
        try:
            with self.lock:
                self._call(counts, total, speed, event)
        except Exception:
            pass  # progress failure never stops checking

    def _call(self, counts, total, speed, event=None):
        event = event or {}
        if event.get("hit"):
            self.hits.append(event["hit"])
        if event.get("free"):
            self.free.append(event["free"])
        if event.get("on_hold"):
            self.on_hold.append(event["on_hold"])
        if event.get("expired"):
            self.expired.append(event["expired"])
        if event.get("problem"):
            self.problem.append(event["problem"])
        card = progress_ui.progress_card(
            self.cfg["name"], emoji().text(self.cfg["icon"]),
            counts, total, speed_per_s=speed,
            elapsed=event.get("elapsed", 0.0),
            recent_hits=self.hits, all_hits=self.hits,
            stage=event.get("stage", "Checking accounts"),
            title=self.title)
        self.editor.offer(card)

    def finish(self, text, rows=None):
        try:
            with self.lock:
                self._finish(text, rows)
        except Exception:
            try:
                send(self.chat_id, text, rows)
            except Exception:
                pass

    def _finish(self, text, rows=None):
        self.rows = rows
        self.editor.offer(text)
        if not self.editor.flush_blocking():
            send(self.chat_id, text, rows)


def send_file(chat_id, filename, text, caption, timeout=60):
    return _post_multipart(
        "sendDocument",
        {"chat_id": str(chat_id), "caption": caption,
         "parse_mode": "HTML"},
        "document", filename, text.encode(), "text/plain",
        timeout=timeout)


def send_document_bytes(chat_id, filename, data, caption,
                        timeout=45, attempts=2):
    """Binary document upload (e.g. /src zip). Bounded: 45s x 2
    attempts worst case — the old 120s x 3 read as "stuck" for up
    to 6 silent minutes on a slow egress."""
    return _post_multipart(
        "sendDocument",
        {"chat_id": str(chat_id), "caption": caption,
         "parse_mode": "HTML"},
        "document", filename, data, "application/zip",
        timeout=timeout, attempts=attempts)


# ------------------------------------------------------------ /src
# Admin-only full source zip, same contract as the checker bot.
# Explicit allowlist ONLY: bot_token.txt, .env, the DB (+wal/shm),
# logs and __pycache__ are NEVER included. Every text file is
# secret-scanned before zipping; on any hit the whole zip is
# refused and only pattern labels are reported, never values.
_SRC_FILES = [
    "bot.py", "capture_line.py", "checker.py", "classify.py",
    "emojis.py", "launch.py", "payments.py", "payqr.py",
    "products.py", "progress.py", "set_token.py", "shop.py",
    "store.py", "assets/make_banners.py",
    "README.md", "watch.sh",
]
_SRC_SECRET_PATTERNS = [
    ("telegram-token",
     re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b")),
    ("bot-token-assign", re.compile(
        r"BOT_TOKEN\s*=\s*['\"][^'\"]+['\"]")),
    ("api-key-assign", re.compile(
        r"(?i)\b(api[_-]?key|secret|access[_-]?token)\s*=\s*"
        r"['\"][^'\"]{8,}['\"]")),
    ("password-literal", re.compile(
        r"(?i)\bpassword\s*=\s*['\"][^'\"]+['\"]")),
    ("bearer-token",
     re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{16,}")),
    ("private-key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
]


def _scan_src_secrets(data):
    """Labels of secret patterns found in source bytes (never the
    values). Also flags the live bot token verbatim if it ever
    leaked into a source file."""
    text = data.decode("utf-8", "replace")
    hits = [label for label, pat in _SRC_SECRET_PATTERNS
            if pat.search(text)]
    if TOKEN and re.fullmatch(r"\d{8,10}:[A-Za-z0-9_-]{30,}",
                               TOKEN) and TOKEN in text:
        hits.append("live-token")
    return hits


def _src_entries():
    """(arcname, path) for every allowlisted source file present:
    _SRC_FILES + tests/*.py + assets/banner_*.png."""
    entries = [(name, os.path.join(HERE, name))
               for name in _SRC_FILES]
    tests_dir = os.path.join(HERE, "tests")
    if os.path.isdir(tests_dir):
        entries += [("tests/%s" % f, os.path.join(tests_dir, f))
                    for f in sorted(os.listdir(tests_dir))
                    if f.endswith(".py")]
    assets_dir = os.path.join(HERE, "assets")
    if os.path.isdir(assets_dir):
        entries += [("assets/%s" % f, os.path.join(assets_dir, f))
                    for f in sorted(os.listdir(assets_dir))
                    if f.startswith("banner_")
                    and f.endswith(".png")]
    return [(arc, path) for arc, path in entries
            if os.path.isfile(path)]


_SRC_CACHE = {"sig": None, "result": None}
_src_lock = threading.Lock()


def _build_src_zip():
    """Zip the seller bot's full source in memory (allowlist only,
    secret-scanned). Cached by (path, mtime, size) signature so
    repeat /src reuses the zip. Returns (filename, bytes). Raises
    ValueError with file + pattern labels if the scan hits."""
    entries = _src_entries()
    sig = tuple((arc, os.stat(p).st_mtime_ns, os.stat(p).st_size)
                for arc, p in entries)
    if _SRC_CACHE["sig"] == sig and _SRC_CACHE["result"]:
        return _SRC_CACHE["result"]
    buf = io.BytesIO()
    stamp = time.strftime("%Y%m%d_%H%M%S")
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED,
                         compresslevel=6) as zf:
        for arcname, path in entries:
            with open(path, "rb") as fh:
                data = fh.read()
            if not arcname.endswith(".png"):
                hits = _scan_src_secrets(data)
                if hits:
                    raise ValueError(
                        "secret scan hit in %s: %s"
                        % (arcname, ", ".join(hits)))
            zf.writestr(arcname, data,
                        compress_type=(zipfile.ZIP_STORED
                                       if arcname.endswith(".png")
                                       else zipfile.ZIP_DEFLATED))
    result = ("nexahits_seller_src_%s.zip" % stamp,
              buf.getvalue())
    _SRC_CACHE.update(sig=sig, result=result)
    return result


def send_src(chat_id, uid):
    """/src: ack immediately, build (cached) + upload bounded
    45s x 2, report any failure to the admin. Runs in a daemon
    thread from handle_message so a slow upload never blocks the
    admin's other commands behind the per-user lock."""
    if uid != ADMIN:
        send(chat_id, "⛔ /src is admin-only.")
        return
    if not _src_lock.acquire(blocking=False):
        send(chat_id, "⏳ /src already uploading — wait for it.")
        return
    try:
        _send_src_inner(chat_id)
    finally:
        _src_lock.release()


def _send_src_inner(chat_id):
    send(chat_id, "⏳ Building source zip…")
    try:
        filename, data = _build_src_zip()
    except ValueError as exc:
        log_error("src scan", exc, notify=False)
        send(chat_id, "⛔ Refused: %s — zip not sent." % esc(exc))
        return
    except Exception as exc:
        log_error("src build", exc, notify=False)
        send(chat_id, "❌ Could not build the source zip (%s) — "
                      "try /src again." % esc(type(exc).__name__))
        return
    send(chat_id, "📦 Built %d KB — uploading…"
         % (len(data) // 1024))
    try:
        send_document_bytes(
            chat_id, filename, data,
            "📦 Full source — @NexaHitsSeller_bot\n"
            "Admin only. Secret-scanned clean; token/DB/.env "
            "not included.",
            timeout=45, attempts=2)
    except Exception as exc:
        log_error("src send (%d bytes)" % len(data), exc,
                  notify=False)
        send(chat_id, "❌ Source zip built (%d KB) but sending "
                      "failed: %s\nTry /src again."
             % (len(data) // 1024, esc(type(exc).__name__)))
        return
    print("/src sent %s (%d bytes) to admin"
          % (filename, len(data)), flush=True)


photo_messages = set()   # (chat_id, message_id) sent as photo+caption


def banner_cache_key(banner_key, rel_path):
    """Versioned by file size+mtime: regenerating a banner (e.g.
    removing Eldorado) must not keep serving the old cached
    Telegram file_id forever."""
    try:
        st = os.stat(os.path.join(HERE, rel_path))
        return "banner_%s_%d_%d_file_id" % (
            banner_key, st.st_size, int(st.st_mtime))
    except OSError:
        return "banner_%s_file_id" % banner_key


def send_photo(chat_id, banner_key, rel_path, caption, rows=None):
    """Banner photo with caption+keyboard (shop style). file_id is
    cached in settings after first upload. Returns result or None
    (caller falls back to a text message). Caption limit 1024."""
    if len(caption) > 1024:
        return None   # caller sends full text; never truncate
    params = {"chat_id": chat_id, "caption": caption,
              "parse_mode": "HTML"}
    if rows:
        params["reply_markup"] = keyboard(rows)
    cache_key = banner_cache_key(banner_key, rel_path)
    cached = store.get_setting(cache_key, "")
    try:
        if cached:
            params["photo"] = cached
            resp = api("sendPhoto", **params)
        else:
            path = os.path.join(HERE, rel_path)
            with open(path, "rb") as fh:
                data = fh.read()
            fields = {k: (json.dumps(v) if k == "reply_markup"
                          else str(v)) for k, v in params.items()}
            resp = _post_multipart("sendPhoto", fields, "photo",
                                   "banner.png", data, "image/png")
            photos = ((resp.get("result") or {}).get("photo") or [])
            if photos:
                store.set_setting(cache_key,
                                  photos[-1]["file_id"])
        mid = ((resp.get("result") or {}).get("message_id"))
        if mid:
            with photo_lock:
                photo_messages.add((chat_id, mid))
        return resp
    except Exception:
        return None


def edit_media(chat_id, message_id, banner_key, rel_path, caption,
               rows=None):
    """Swap banner+caption on a photo message (product screens).
    Falls back to caption/text edit when media edit is impossible."""
    cache_key = banner_cache_key(banner_key, rel_path)
    cached = store.get_setting(cache_key, "")
    with photo_lock:
        is_photo = (chat_id, message_id) in photo_messages
    if len(caption) > 1024:
        return edit(chat_id, message_id, caption, rows)
    if is_photo:
        media = {"type": "photo",
                 "media": cached or "attach://banner",
                 "caption": caption,
                 "parse_mode": "HTML"}
        params = {"chat_id": chat_id, "message_id": message_id,
                  "media": media}
        if rows:
            params["reply_markup"] = keyboard(rows)
        try:
            if cached:
                return api("editMessageMedia", **params)
            # First use of this banner version: upload it with
            # the media edit (attach://) and cache the file_id,
            # instead of leaving the previous screen's banner
            # (e.g. home/Eldorado) on the product screen.
            path = os.path.join(HERE, rel_path)
            with open(path, "rb") as fh:
                data = fh.read()
            fields = {
                "chat_id": str(chat_id),
                "message_id": str(message_id),
                "media": json.dumps(media)}
            if rows:
                fields["reply_markup"] = json.dumps(
                    keyboard(rows))
            resp = _post_multipart(
                "editMessageMedia", fields, "banner",
                "banner.png", data, "image/png")
            photos = ((resp.get("result") or {}).get("photo")
                      or [])
            if photos:
                store.set_setting(cache_key,
                                  photos[-1]["file_id"])
            return resp
        except Exception:
            pass
    return edit(chat_id, message_id, caption, rows)


def esc(text):
    return html.escape(str(text if text is not None else ""))


def usd(cents):
    return "$%.2f" % (cents / 100.0)


# ------------------------------------------------------------ screens
# Nexa shop style: banner + profile table + product listings/tables.
def membership(spent_cents):
    """Tier by lifetime spend (display only, no discount logic)."""
    if spent_cents >= 10000:
        return "👑 VIP"
    if spent_cents >= 5000:
        return "🥇 Gold"
    if spent_cents >= 1000:
        return "🥈 Silver"
    return "🥉 Bronze"


def profile_table(e, uid, name=""):
    """Username / User ID / Membership / Balance / Total spent —
    values copyable in <code>, like the original Nexa shop."""
    prof = store.user_profile(uid, name or None)
    uname = "@%s" % prof["username"] if prof["username"] else "—"
    rows = [
        ("%s Username" % e.text("profile"), esc(uname)),
        ("%s User ID" % e.text("id"), str(uid)),
        ("%s Membership" % e.text("membership"),
         membership(prof["spent_cents"])),
        ("%s Balance" % e.text("wallet"),
         usd(prof["balance_cents"])),
        ("%s Total spent" % e.text("spent"), usd(prof["spent_cents"])),
    ]
    return "\n".join("%s — <code>%s</code>" % r for r in rows)


def product_line(e, key):
    cfg = products.get(key)
    avail = store.available_count(key)
    return ("%s <b>%s</b> — %d in stock · %d = %s (min %d)"
            % (e.text(cfg["icon"]), cfg["name"], avail,
               cfg["bundle_qty"],
               usd(store.bundle_price_cents(key)),
               store.effective_min_qty(key, avail)))


def product_listing(e, key, country=None):
    """Qamify-style info table (Mohamad 2026-12-15): emoji rows
    Price / In stock / Warranty / Type / Delivery / Sold."""
    cfg = products.get(key)
    avail = store.available_count(key, country)
    rows = [
        ("%s Price" % e.text("tag"),
         "%d = %s · min %d" % (
             cfg["bundle_qty"],
             usd(store.bundle_price_cents(key)),
             store.effective_min_qty(key, avail))),
        ("%s In stock" % e.text("chart"),
         "%d accounts" % avail),
        ("%s Warranty" % e.text("shield"),
         esc(store.product_warranty(key))),
        ("%s Type" % e.text("tag"),
         esc(cfg.get("type", "Ready Account · mail:pass"))),
        ("%s Delivery" % e.text("check"), "Automatic"),
        ("%s Sold" % e.text("fire"),
         str(store.sold_count(key))),
    ]
    table = "\n".join("%s — <b>%s</b>" % r for r in rows)
    return ("%s <b>%s</b>\n<i>%s</i>\n%s"
            % (e.text(cfg["icon"]), cfg["name"],
               esc(cfg.get("tagline", "")), table))


def about_block(e, product, max_chars=None):
    """📄 About this product: FULL notes/hints in an expandable
    blockquote (Mohamad 2026-12-15: full sentences visible, no
    ellipsis cuts); send/edit fall back to plain blockquote /
    full text message if Telegram limits reject the caption."""
    notes = store.product_notes(product)
    if not notes:
        return ""
    return ("%s <b>About this product</b>\n"
            "<blockquote expandable>%s</blockquote>"
            % (e.text("doc"), esc(notes)))

def sorted_product_keys(keys=None):
    """Product keys by available stock (desc), then name (A-Z).

    Mohamad 2026-12-15: "الترتيب يكون حسب المتاح وهيك" — every
    product list/paginated screen sorts BEFORE page slicing, so
    stocked products lead page 1 instead of sitting behind empty
    ones in catalogue order. Ties (including all zero-stock
    products) are alphabetical by full product name.
    """
    keys = list(products.keys() if keys is None else keys)
    counts = {k: store.available_count(k) for k in keys}
    return sorted(
        keys,
        key=lambda k: (-counts[k],
                       products.get(k)["name"].casefold(), k))


def visible_keys():
    """Products buyers may see/order (admin-hidden excluded),
    available-stock-first then name."""
    return sorted_product_keys(store.visible_products())


def product_available(product):
    return product in products.PRODUCTS \
        and not store.is_hidden(product)


def stock_style(count):
    """Button colour by stock (Mohamad 2026-12-15): hits in
    stock = green ('success'), none = red ('danger')."""
    return "success" if (count or 0) > 0 else "danger"


def stock_dot(count):
    """Visible fallback if a client ignores button style."""
    return "🟢" if (count or 0) > 0 else "🔴"


# ------------------------------------------------------ pagination
# Mohamad 2026-12-15: "hide product مش مبين واعمل صفحات لانو
# رساله طويله كثير" — with 22 products the admin/stock/product
# messages grew so long the Hide buttons were buried/lost.
# Every long list now pages: short text, Prev / 📄 x/y / Next.
def page_slice(items, page, per):
    """(chunk, page, pages) with page clamped into range."""
    items = list(items)
    pages = max(1, -(-len(items) // per))
    try:
        page = int(page or 0)
    except (TypeError, ValueError):
        page = 0
    page = min(max(0, page), pages - 1)
    return items[page * per:(page + 1) * per], page, pages


def page_count(total, per):
    return max(1, -(-max(0, int(total or 0)) // per))


def clamp_page(page, pages):
    try:
        page = int(page or 0)
    except (TypeError, ValueError):
        page = 0
    return min(max(0, page), max(1, pages) - 1)


def page_nav(prefix, page, pages):
    """[⬅ Prev | 📄 page x/y | Next ➡] row, or [] if 1 page.
    prefix + ':' + n is the callback for page n."""
    if pages <= 1:
        return []
    row = []
    if page > 0:
        row.append({"text": "⬅ Prev",
                    "callback_data": "%s:%d" % (prefix, page - 1)})
    row.append({"text": "📄 %d/%d" % (page + 1, pages),
                "callback_data": "noop"})
    if page < pages - 1:
        row.append({"text": "Next ➡",
                    "callback_data": "%s:%d" % (prefix, page + 1)})
    return [row]


def page_line(page, pages, total=None, noun=""):
    if pages <= 1:
        return ""
    return "\n<i>📄 Page %d/%d%s</i>" % (
        page + 1, pages,
        (" · %d %s" % (total, noun)) if total is not None else "")


def notes_block(e, product, max_chars=None):
    """Per-product Notes/Hints (admin-editable, products.py
    default). Plain text, escaped, shown IN FULL — never
    ellipsis-truncated (Mohamad 2026-12-15)."""
    notes = store.product_notes(product)
    if not notes:
        return ""
    return ("%s <b>Notes / Hints</b>\n%s"
            % (e.text("note"), esc(notes)))


def banned_notice(e, uid):
    prof = store.user_profile(uid)
    reason = prof.get("banned_reason")
    return ("%s <b>You are banned from this shop.</b>%s\n"
            "Contact the admin if you think this is a mistake."
            % (e.text("ban"),
               ("\nReason: %s" % esc(reason)) if reason else ""))


BOT_USERNAME = "NexaHitsSeller_bot"

# GGSoma-style persistent reply keyboard (Mohamad 2026-12-15
# screenshots): Products full row, then pairs. Redeem/Reseller NOT added (Mohamad correction).
REPLY_MENU = [
    ["🛒 Products"],
    ["👤 Profile"],
    ["💲 Top up balance", "🧾 My Orders"],
    ["🛡️ Bot Policy", "❓ Help"],
]
_reply_menu_sent = set()


def send_reply_menu(chat_id, uid):
    """Persistent bottom keyboard like GGSoma. Sent once per
    user per process; Telegram keeps it until replaced."""
    if uid in _reply_menu_sent:
        return
    _reply_menu_sent.add(uid)
    try:
        api("sendMessage", chat_id=chat_id,
            text="⌨️ Menu",
            reply_markup={
                "keyboard": [[{"text": t} for t in row]
                             for row in REPLY_MENU],
                "resize_keyboard": True,
                "is_persistent": True})
    except Exception:
        _reply_menu_sent.discard(uid)


def home_menu_rows(uid):
    """GGSoma home layout exactly: Products full row,
    Profile, Top up balance | My Orders,
    Bot Policy | Help. Invite Center removed
    (Mohamad 2026-12-16); Redeem Code / Reseller API NOT added."""
    e = emoji()
    rows = [
        [e.button("buy", "Products", "products", "primary")],
        [e.button("profile", "Profile", "profile")],
        [e.button("topup", "Top up balance", "topup"),
         e.button("orders", "My Orders", "orders")],
        [e.button("policy", "Bot Policy", "policy"),
         e.button("help", "Help", "help")],
        [e.button("price", "Pricing", "pricing")],
    ]
    if uid == ADMIN:
        rows.append([e.button("admin", "Admin Panel", "admin",
                              "primary")])
    return rows


def main_menu(uid, name=""):
    e = emoji()
    if uid != ADMIN and store.is_banned(uid):
        text = ("%s <b>Nexa Premium Shop</b>\n"
                "━━━━━━━━━━━━━━━━━━\n%s\n"
                "━━━━━━━━━━━━━━━━━━\n%s"
                % (e.text("shop"), profile_table(e, uid, name),
                   banned_notice(e, uid)))
        return text, [[e.button("orders", "My Orders", "orders")],
                      [e.button("policy", "Bot Policy", "policy"),
                       e.button("help", "Help", "help")]]
    text = (
        "%s <b>Welcome to Nexa Premium Shop</b>%s\n"
        "━━━━━━━━━━━━━━━━━━\n"
        "%s\n"
        "━━━━━━━━━━━━━━━━━━\n"
        "%s <b>Delivery:</b> auto · re-checked live · full capture\n"
        "%s Tap <b>Products</b> below to choose a service 👇"
        % (e.text("sparkles"),
           (", <b>%s</b>" % esc(name)) if name else "",
           profile_table(e, uid, name),
           e.text("pay"), e.text("rocket")))
    return text, home_menu_rows(uid)


def send_home(chat_id, uid, name=""):
    """Banner photo + profile caption + GGSoma menu; text
    fallback. Persistent reply keyboard sent once."""
    send_reply_menu(chat_id, uid)
    text, rows = main_menu(uid, name)
    if not send_photo(chat_id, "home", "assets/banner_home.png",
                      text, rows):
        send(chat_id, text, rows)


def products_screen(uid, query="", page=0):
    """GGSoma 'Choose a service:': Search products full row,
    products 2 PER ROW with logo/icon + full short name
    (3-per-row truncated "Crunc.../Param..." on phone,
    Mohamad screenshot IMG_6047), paginated 10/page,
    What's Available + Back full rows.
    Green/red stock style kept on each product button."""
    e = emoji()
    query = (query or "").strip()
    with state_lock:
        product_search_state[uid] = query
    keys = visible_keys()
    if query:
        q = query.lower()
        keys = [k for k in keys
                if q in products.get(k)["name"].lower()
                or q in products.get(k)["short"].lower()
                or q in k.lower()]
    title = "Choose a service:"
    if query:
        title = "Search results for \"%s\":" % query
    chunk, page, pages = page_slice(keys, page, 10)
    if keys:
        text = "%s <b>%s</b>%s" % (
            e.text("shop"), esc(title),
            page_line(page, pages, len(keys), "products"))
    else:
        text = ("%s <b>%s</b>\nNo products match — try another "
                "name, or tap What's Available."
                % (e.text("warn"), esc(title)))
    rows = [
        [e.button("search", "Search products", "search")],
    ]
    buttons = []
    for k in chunk:
        cfg = products.get(k)
        avail = store.available_count(k)
        buttons.append(e.button(
            cfg["icon"], cfg["short"], "buy:%s" % k,
            stock_style(avail)))
    rows += fit_rows(buttons, 2)
    rows += page_nav("products", page, pages)
    rows.append([e.button("available", "What's Available",
                          "available", "success")])
    rows.append([e.button("back", "Back", "home")])
    return text, rows


def available_screen(uid, mode="available", page=0):
    """GGSoma What's Available: rich table product (stock) |
    price, ON Available (n) | OFF Out of stock (n) toggles,
    Back. Counts are product counts in each group.
    Paginated 10/page (22 products = one very long message)."""
    e = emoji()
    avail_keys, out_keys = [], []
    for k in visible_keys():
        (avail_keys if store.available_count(k) > 0
         else out_keys).append(k)
    show_all = avail_keys if mode == "available" else out_keys
    show, page, pages = page_slice(show_all, page, 10)
    lines = []
    for k in show:
        cfg = products.get(k)
        n = store.available_count(k)
        left = "%s %s (%d)" % (e.glyph(cfg["icon"]),
                               cfg["name"], n)
        right = "%d = %s" % (cfg["bundle_qty"],
                             usd(store.bundle_price_cents(k)))
        lines.append("%s | %s" % (left, right))
    head = ("🟢 <b>What's Available</b>" if mode == "available"
            else "🔴 <b>Out of stock</b>")
    if lines:
        table = "\n".join(esc(l) for l in lines)
        text = ("%s%s\n<blockquote>%s</blockquote>"
                % (head, page_line(page, pages, len(show_all),
                                   "products"), table))
    else:
        text = ("%s\nNothing here right now — check the other "
                "tab below." % head)
    rows = [[
        {"text": "🟢 In stock (%d)" % len(avail_keys),
         "callback_data": "available",
         "style": "success" if mode == "available" else "danger"},
        {"text": "🔴 Out (%d)" % len(out_keys),
         "callback_data": "available:out",
         "style": "danger" if mode == "out" else "success"},
    ]]
    rows += page_nav("available:%s" % mode, page, pages)
    rows.append([e.button("back", "Back", "products")])
    return text, rows


def profile_screen(uid, name=""):
    e = emoji()
    prof = store.user_profile(uid, name or None)
    text = ("%s <b>Profile</b>\n━━━━━━━━━━━━━━━━━━\n%s\n"
            "━━━━━━━━━━━━━━━━━━\n"
            "%s Orders: <b>%d</b> · Member since: <b>%s</b>"
            % (e.text("profile"), profile_table(e, uid, name),
               e.text("orders"), prof["orders_count"],
               _fmt_ts(prof["first_seen"])
               if prof.get("first_seen") else "—"))
    rows = [
        [e.button("orders", "My Orders", "orders"),
         e.button("topup", "Top up balance", "topup")],
        [e.button("back", "Back", "home")],
    ]
    return text, rows



def topup_screen(uid):
    e = emoji()
    balance = store.balance_of(uid)
    coins = store.addresses()
    text = ("%s <b>Top up balance</b>\n"
            "━━━━━━━━━━━━━━━━━━\n"
            "%s Current balance: <b>%s</b>\n"
            "Choose an amount, then a coin. You get an exact "
            "crypto invoice with QR; balance is credited "
            "automatically when the exact payment confirms."
            % (e.text("topup"), e.text("wallet"), usd(balance)))
    if not coins:
        text += ("\n%s Crypto top-up is not set up yet — "
                 "contact the admin." % e.text("warn"))
    amounts = [500, 1000, 2500, 5000, 10000]
    buttons = [{"text": usd(c),
                "callback_data": "topupamt:%d" % c,
                "style": "primary"} for c in amounts]
    rows = fit_rows(buttons, 3)
    rows.append([e.button("custom", "Custom Amount",
                          "topupcustom")])
    rows.append([e.button("back", "Back", "home")])
    return text, rows


def topup_coin_screen(uid, cents):
    e = emoji()
    text = ("%s <b>Top up %s</b>\nChoose payment coin:"
            % (e.text("topup"), usd(cents)))
    icon = {"BTC": "btc", "LTC": "ltc", "ETH": "eth",
            "TRX": "trx"}
    buttons = [e.button(icon.get(c, "usdt"),
                        payments.COINS[c]["label"],
                        "topupcoin:%d:%s" % (cents, c))
               for c in store.addresses()]
    buttons.append(e.button("back", "Back", "topup"))
    return text, fit_rows(buttons, 2)


def start_topup(uid, chat_id, cents, coin):
    """Create exact-amount crypto top-up invoice + QR.
    Watcher credits the wallet on confirmation."""
    e = emoji()
    address = store.addresses().get(coin)
    if not address:
        send(chat_id, "%s That coin is not set up yet."
             % e.text("warn"),
             [[e.button("back", "Back", "topup")]])
        return
    try:
        amount, _rate = payments.quote(
            coin, cents, random.randint(1, 9999))
    except Exception as exc:
        send(chat_id, "%s Could not quote %s right now (%s) — "
                      "try again in a minute."
             % (e.text("warn"), esc(coin),
                esc(type(exc).__name__)),
             [[e.button("back", "Back", "topup")]])
        return
    topup = store.create_topup(uid, cents, coin, address,
                               str(amount))
    text = ("%s <b>Top up #%d — %s</b>\n"
            "━━━━━━━━━━━━━━━━━━\n"
            "%s <b>Send exactly:</b>\n<code>%s</code> %s\n"
            "%s <b>To address:</b>\n<code>%s</code>\n"
            "━━━━━━━━━━━━━━━━━━\n"
            "%s Exact amount only — it identifies top-up "
            "<code>#%d</code>. Balance is credited automatically "
            "on confirmation; underpayment is not credited."
            % (e.text("topup"), topup["id"], usd(cents),
               e.text("money"), esc(str(amount)),
               esc(coin.replace("_", " ")),
               e.text("wallet"), esc(address),
               e.text("warn"), topup["id"]))
    rows = [
        [{"text": "%s Copy Amount" % e.glyph("copy"),
          "copy_text": {"text": str(amount)}},
         {"text": "%s Copy Address" % e.glyph("copy"),
          "copy_text": {"text": address}}],
        [e.button("check", "I Paid",
                  "topupcheck:%d" % topup["id"], "success"),
         e.button("back", "Back", "home")],
    ]
    uri = payqr.payment_uri(coin, address, str(amount),
                            topup["id"])
    try:
        png = payqr.qr_png_bytes(uri)
        _post_multipart(
            "sendPhoto",
            {"chat_id": str(chat_id), "caption": text,
             "parse_mode": "HTML",
             "reply_markup": json.dumps(keyboard(rows))},
            "photo", "topup-qr.png", png, "image/png")
    except Exception:
        send(chat_id, text, rows)


def check_topup(topup):
    """True if exact payment found + wallet credited."""
    try:
        found = payments.find_payment(
            topup["coin"], topup["address"],
            topup["coin_amount"],
            since_ts=topup.get("created_at") or 0)
    except Exception:
        return False
    if not found:
        return False
    txid, _amount = found
    done = store.complete_topup(topup["id"], txid)
    if not done:
        return False
    e = emoji()
    send(done["user_id"],
         "%s <b>Top-up confirmed</b> — %s added. "
         "New balance: <b>%s</b>"
         % (e.text("done"), usd(done["usd_cents"]),
            usd(store.balance_of(done["user_id"]))),
         home_menu_rows(done["user_id"]))
    send(ADMIN, "%s Top-up #%d by user <code>%d</code>: %s "
                "via %s confirmed."
         % (e.text("money"), done["id"], done["user_id"],
            usd(done["usd_cents"]), esc(done["coin"])))
    return True


def policy_screen():
    e = emoji()
    custom = store.get_setting("bot_policy", "").strip()
    body = custom or (
        "• Premium/active accounts only — every account is "
        "re-checked live before payment and at delivery; dead "
        "ones are replaced automatically, otherwise the "
        "shortfall is refunded to your balance.\n"
        "• Pay the exact crypto amount shown: it identifies "
        "your order. Underpayment is never delivered; send "
        "the exact remainder to the same address.\n"
        "• Orders expire unpaid after the timer shown; the "
        "reservation is then released.\n"
        "• Balance top-ups are credited to "
        "your shop wallet and can pay for orders.\n"
        "• Change the email/password of delivered accounts "
        "where the service allows it, and keep your delivery "
        "file private.\n"
        "• Abuse, chargeback fraud or reselling dead stock "
        "as checked may get the account banned.")
    text = "%s <b>Bot Policy</b>\n━━━━━━━━━━━━━━━━━━\n%s" % (
        e.text("policy"), esc(body))
    return text, [[e.button("back", "Back", "home")]]


def help_screen():
    e = emoji()
    text = ("%s <b>Help</b>\n━━━━━━━━━━━━━━━━━━\n"
            "%s <b>Products</b> — choose a service, country and "
            "quantity. Accounts are checked live before you "
            "pay; no invoice is issued if stock is short.\n"
            "%s <b>Top up balance</b> — add crypto to your "
            "wallet and pay orders instantly from balance.\n"
            "%s Stuck? Send /start to reopen the menu, or "
            "contact the admin with your order number."
            % (e.text("help"), e.text("buy"), e.text("topup"),
               e.text("support")))
    return text, [[e.button("back", "Back", "home")]]


def pricing_text(page=0):
    e = emoji()
    all_keys = visible_keys()
    keys, page, pages = page_slice(all_keys, page, 4)
    blocks = []
    for k in keys:
        cfg = products.get(k)
        rows = ["%-6d accounts   %s" % (q, usd(shop.price_cents(k, q)))
                for q in cfg["qty_presets"]]
        # compact: full listings for 4 products overflow the
        # 1024-char photo-caption limit on this screen
        blocks.append("%s\n<pre>%s</pre>"
                      % (product_line(e, k), "\n".join(rows)))
    coins = ", ".join(payments.COINS[c]["label"]
                      for c in store.addresses()) or "—"
    if not blocks:
        blocks = ["%s No products available right now."
                  % e.text("warn")]
    return ("%s <b>Pricing</b>%s\n%s\n"
            "%s <b>Pay with:</b> %s\n"
            "%s Premium/active only, rocket-checked before you "
            "pay and re-checked live at delivery; dead ones "
            "replaced automatically."
            % (e.text("price"),
               page_line(page, pages, len(all_keys),
                         "products"),
               "\n".join(blocks),
               e.text("coin"), esc(coins), e.text("shield")))


def pricing_screen(page=0):
    e = emoji()
    _keys, page, pages = page_slice(visible_keys(), page, 4)
    rows = page_nav("pricing", page, pages)
    rows.append([e.button("back", "Back", "home")])
    return pricing_text(page), rows


def plan_label(plan):
    """Steam plan label with the real game name for specific-
    game plans (never just Game #730 on buyer screens)."""
    if plan and str(plan).startswith("game"):
        name = store.steam_game_name(str(plan)[4:])
        return products.steam_plan_label(plan, name)
    return products.steam_plan_label(plan)


def steam_plan_screen(uid):
    """Steam plans organized (Mohamad 2026-12-15): by games
    count, clean/wallet, or a specific game from stock.
    Finding a game: search by name (partial/typo/abbreviation
    ok) or tap a top game — full names in the text, short
    numbered buttons (no truncated buttons)."""
    e = emoji()
    counts = store.steam_plan_counts()
    games = store.steam_games_index(limit=10)
    text = ("%s\n"
            "🎮 <b>Choose your Steam plan</b> — by how many "
            "games, clean/wallet, or a specific game:\n%s"
            % (product_listing(e, "steam"),
               about_block(e, "steam")))
    if games:
        text += ("\n\n🎲 <b>Top games in stock</b> — tap a "
                 "number:\n" + "\n".join(
                     "%d. %s (%d)" % (i + 1, esc(name), n)
                     for i, (_a, name, n) in enumerate(games)))
    buttons = []
    for code in ("any", "g1-5", "g6-20", "g21-50", "g50p", "g100p",
                 "clean", "wallet"):
        n = counts.get(code, 0)
        buttons.append({
            "text": "%s (%d) · %s" % (
                products.steam_plan_label(code), n,
                usd(store.steam_plan_price_cents(code))),
            "callback_data": "splan:%s" % code,
            "style": stock_style(n)})
    rows = fit_rows(buttons, 2)
    rows.append([
        {"text": "🎯 Specific game", "callback_data": "ssearch",
         "style": "primary"},
        {"text": "🎲 Top games", "callback_data": "sgames",
         "style": "primary"}])
    if games:
        grows = [{"text": "🎯 %d (%d)" % (i + 1, n),
                  "callback_data": "sgame:%d" % appid,
                  "style": stock_style(n)}
                 for i, (appid, _name, n) in enumerate(games)]
        rows += fit_rows(grows, 3)
    rows.append([e.button("back", "Back", "home")])
    return text, rows


STEAM_GAMES_PAGE = 10


def steam_games_screen(uid, query="", page=0):
    """Specific-game picker. query='' = top games in stock;
    otherwise ranked search (partial/case/typo/abbreviation)
    over stocked games. Full names in text, short numbered
    buttons, pagination, did-you-mean on no results."""
    e = emoji()
    query = (query or "").strip()
    with state_lock:
        steam_search_state[uid] = query
    games = store.steam_games_index(limit=100000)
    price = usd(store.steam_plan_price_cents("game"))
    if not games:
        text = ("🎮 <b>No Steam games in stock yet.</b>\n"
                "Pick a games-count plan, or check back after "
                "stock is added.")
        return text, [[e.button("back", "« Steam plans",
                                "buy:steam")]]
    ranked = products.search_steam_games(games, query)
    if query and not ranked:
        sugg = products.suggest_steam_games(games, query)
        text = ("🎮 <b>No stock game matches</b> <code>%s</code>"
                " yet.\nType part of the name — e.g. "
                "<code>counter</code>, <code>gta</code>, "
                "<code>dota</code> — spelling does not need "
                "to be perfect." % esc(query))
        rows = []
        if sugg:
            text += "\n\n💡 <b>Did you mean?</b> Tap a number:\n" \
                + "\n".join(
                    "%d. %s (%d in stock)" % (i + 1, esc(name), n)
                    for i, (_a, name, n) in enumerate(sugg))
            rows += fit_rows(
                [{"text": "🎯 %d (%d)" % (i + 1, n),
                  "callback_data": "sgame:%d" % appid,
                  "style": stock_style(n)}
                 for i, (appid, _name, n) in enumerate(sugg)], 3)
        rows.append([e.button("search", "Search again",
                              "ssearch"),
                     {"text": "🎲 Top games",
                      "callback_data": "sgames"}])
        rows.append([e.button("back", "« Steam plans",
                              "buy:steam")])
        return text, rows
    pages = max(1, -(-len(ranked) // STEAM_GAMES_PAGE))
    page = min(max(0, int(page or 0)), pages - 1)
    chunk = ranked[page * STEAM_GAMES_PAGE:
                   (page + 1) * STEAM_GAMES_PAGE]
    first = page * STEAM_GAMES_PAGE + 1
    if query:
        head = ("🎯 <b>%d game(s) match</b> <code>%s</code> — "
                "tap a number (%s/account):"
                % (len(ranked), esc(query), price))
    else:
        head = ("🎲 <b>Top games in stock</b> — tap a number "
                "(%s/account):" % price)
    text = head + "\n" + "\n".join(
        "%d. %s (%d in stock)" % (first + i, esc(name), n)
        for i, (_a, name, n) in enumerate(chunk))
    if pages > 1:
        text += "\n<i>Page %d/%d</i>" % (page + 1, pages)
    rows = fit_rows(
        [{"text": "🎯 %d (%d)" % (first + i, n),
          "callback_data": "sgame:%d" % appid,
          "style": stock_style(n)}
         for i, (appid, _name, n) in enumerate(chunk)], 3)
    nav = []
    if page > 0:
        nav.append({"text": "« Prev",
                    "callback_data": "spage:%d" % (page - 1)})
    if page < pages - 1:
        nav.append({"text": "Next »",
                    "callback_data": "spage:%d" % (page + 1)})
    if nav:
        rows.append(nav)
    rows.append([e.button("search", "Search game", "ssearch"),
                 {"text": "🎲 Top games",
                  "callback_data": "sgames"}])
    rows.append([e.button("back", "« Steam plans", "buy:steam")])
    return text, rows


def country_screen(uid, product, plan=None, page=0):
    """Country picker: any country, or one country with its exact
    available count (flag + count on every button).
    Paginated 10 countries/page — none silently dropped."""
    e = emoji()
    cfg = products.get(product)
    total = store.available_count(product, plan=plan)
    by_country_all = sorted(
        ((c, n) for c, n in
         store.stock_by_country(product, plan=plan) if c),
        key=lambda cn: (-cn[1], cn[0]))
    by_country, page, pages = page_slice(by_country_all, page, 10)
    text = ("%s\n"
            "%s <b>Choose country</b> — or any country:\n"
            "<i>Only accounts from the country you pick will be "
            "reserved, re-checked and delivered.</i>\n%s"
            % (product_listing(e, product), e.text("country"),
               about_block(e, product)))
    suffix = (":" + plan) if plan else ""
    if plan:
        text = ("🎮 <b>Plan:</b> %s · %s/account\n%s"
                % (esc(plan_label(plan)),
                   usd(shop.price_cents(product, 1, plan)), text))
    # Short single-emoji labels (Mohamad: no truncated
    # buttons); green/red style already shows stock.
    buttons = [{"text": "🌍 Any (%d)" % total,
                "callback_data": "country:%s:ANY%s"
                                 % (product, suffix),
                "style": stock_style(total)}]
    for code, count in by_country:
        buttons.append({
            "text": "%s %s (%d)" % (flag_emoji(code), code,
                                    count),
            "callback_data": "country:%s:%s%s"
                             % (product, code, suffix),
            "style": stock_style(count)})
    rows = fit_rows(buttons, 2)
    if pages > 1:
        text += page_line(page, pages, len(by_country_all),
                          "countries")
        rows += page_nav(
            "cpage:%s%s" % (product, suffix), page, pages)
    rows.append([e.button(
        "back", "Back",
        "buy:steam" if product == "steam" else "home")])
    return text, rows


def buy_screen(uid, product, country=None, plan=None):
    """Qamify-style product screen: info table, About, blue
    quantity preset buttons (3 per row) + All + Custom,
    Refresh / Change Country / Back to Shop / Home."""
    e = emoji()
    cfg = products.get(product)
    avail = store.available_count(product, country, plan=plan)
    min_qty = store.min_qty(product)
    eff_min = store.effective_min_qty(product, avail)
    where = (country_label(country) if country else "🌍 Any country")
    text = ("%s\n"
            "%s <b>Country:</b> %s — <b>%d available</b>\n"
            "%s\n"
            "%s Choose a quantity below to order "
            "(min %d), or tap Custom Quantity:"
            % (product_listing(e, product, country),
               e.text("country"), where, avail,
               about_block(e, product), e.text("rocket"),
               eff_min))
    if 0 < avail < min_qty:
        if eff_min < min_qty:
            text += ("\n%s Only <b>%d</b> %s accounts available — "
                     "small quantities are open: order "
                     "<b>1–%d</b> now (normal %d minimum waived "
                     "while stock is low)."
                     % (e.text("warn"), avail, where, avail,
                        min_qty))
        else:
            text += ("\n%s Only <b>%d</b> %s accounts available — "
                     "below the %d minimum. Choose another "
                     "country or any country."
                     % (e.text("warn"), avail, where, min_qty))
    if plan:
        text = ("🎮 <b>Plan:</b> %s · %s/account\n%s"
                % (esc(plan_label(plan)),
                   usd(shop.price_cents(product, 1, plan)), text))
    code = country or "ANY"
    suffix = (":" + plan) if plan else ""
    qty_buttons = []
    # Smart ladder from available stock (country-filtered):
    # stock 10 -> 1/3/5/7 + All(10), all blue/buyable.
    for qty in products.qty_ladder(
            avail, min_qty, cfg.get("qty_presets", ())):
        style = "primary" if eff_min <= qty <= avail else "danger"
        qty_buttons.append({
            "text": str(qty),
            "callback_data": "qty:%s:%s:%d%s"
                             % (product, code, qty, suffix),
            "style": style})
    qty_buttons.append({
        "text": "All (%d)" % avail,
        "callback_data": "qty:%s:%s:%d%s"
                         % (product, code, avail, suffix),
        "style": "primary" if avail >= eff_min and avail > 0
        else "danger"})
    rows = fit_rows(qty_buttons, 3)
    rows.append([
        e.button("custom", "Custom Qty",
                 "custom:%s:%s%s" % (product, code, suffix)),
        e.button("replace", "Refresh",
                 "refresh:%s:%s%s" % (product, code, suffix))])
    rows.append([
        e.button("country", "Change Country",
                 ("splan:%s" % plan) if plan
                 else "buy:%s" % product),
        e.button("back", "« Back to Shop",
                 "buy:steam" if product == "steam"
                 else "buy:%s" % product)])
    rows.append([e.button("home", "Home", "home")])
    with state_lock:
        state[uid] = ("qty", {"product": product,
                              "country": country, "plan": plan})
    return text, rows

def coin_screen(order):
    e = emoji()
    where = (country_label(order["country"])
             if order.get("country") else "🌍 Any country")
    text = ("%s <b>Order #%d</b> — %s × %d = <b>%s</b>\n"
            "%s <b>Country:</b> %s\n%s\n\n"
            "Choose payment coin:"
            % (e.text("orders"), order["id"],
               products.get(order["product"])["name"], order["qty"],
               usd(order["usd_cents"]), e.text("country"), where,
               notes_block(e, order["product"])))
    if order.get("plan"):
        text = ("🎮 <b>Plan:</b> %s\n%s"
                % (esc(plan_label(order["plan"])), text))
    icon = {"BTC": "btc", "LTC": "ltc", "ETH": "eth", "TRX": "trx"}
    balance = store.balance_of(order.get("buyer_id") or 0)
    held = order.get("balance_paid_cents") or 0
    text += ("\n%s <b>Your balance:</b> %s"
             % (e.text("wallet"), usd(balance)))
    buttons = []
    if balance + held >= order["usd_cents"]:
        buttons.append(e.button(
            "wallet", "Pay with Balance (%s)"
            % usd(order["usd_cents"]),
            "paybal:%d" % order["id"], "success"))
    elif balance > 0 and not held:
        text += ("\n<i>Use your balance and pay only the exact "
                 "remainder %s in crypto.</i>"
                 % usd(order["usd_cents"] - balance))
        for coin in store.addresses():
            buttons.append(e.button(
                icon.get(coin, "usdt"),
                "Balance + %s" % payments.COINS[coin]["label"],
                "coinbal:%d:%s" % (order["id"], coin), "success"))
    for coin in store.addresses():
        buttons.append(e.button(icon.get(coin, "usdt"),
                                payments.COINS[coin]["label"],
                                "coin:%d:%s" % (order["id"], coin)))
    buttons.append(e.button("cancel", "Cancel Order",
                            "cancel:%d" % order["id"], "danger"))
    return text, fit_rows(buttons, 2)


COIN_ICON = {"BTC": "btc", "LTC": "ltc", "ETH": "eth",
             "TRX": "trx", "USDT_TRC20": "usdt",
             "USDT_ERC20": "usdt"}


def payment_screen(order, status=None):
    """Beautiful advanced payment card (caption under QR photo):
    coin logo/emoji, order summary table, USD+coin exact amount,
    address, expiry countdown, live paid-check status, copy
    buttons (amount/address/order id), TXID + cancel. Buttons
    2-per-row; premium emojis configurable + unicode fallback."""
    e = emoji()
    coin = order.get("coin") or ""
    cfg = products.get(order["product"])
    where = (country_label(order["country"])
             if order.get("country") else "🌍 Any country")
    secs = max(0, int((order["expires_at"] or 0) - time.time()))
    countdown = "%d:%02d" % (secs // 60, secs % 60)
    summary = ("Product   %s\n"
               "Country   %s\n"
               "Quantity  %d accounts\n"
               "Total     %s"
               % (cfg["name"], where, order["qty"],
                  usd(order["usd_cents"])))
    held = order.get("balance_paid_cents") or 0
    if held:
        summary += ("\nBalance   -%s\nDue       %s"
                    % (usd(held),
                       usd(order["usd_cents"] - held)))
    status_line = status or ("%s <b>Status:</b> ⏳ waiting for "
                             "payment — auto-detected"
                             % e.text("loading"))
    text = (
        "%s %s <b>Pay with %s</b>\n"
        "━━━━━━━━━━━━━━━━━━\n"
        "<pre>%s</pre>\n"
        "━━━━━━━━━━━━━━━━━━\n"
        "%s <b>Send exactly:</b>\n"
        "<code>%s</code> %s\n"
        "%s <b>To address:</b>\n<code>%s</code>\n"
        "━━━━━━━━━━━━━━━━━━\n"
        "%s <b>Exact amount only</b> — it identifies order "
        "<code>#%d</code>. Underpayment = no delivery.\n"
        "%s <b>Expires in:</b> %s · scan the QR or copy below 👇\n"
        "%s"
        % (e.text("pay"), e.text(COIN_ICON.get(coin, "coin")),
           esc(payments.COINS.get(coin, {}).get("label", coin)),
           esc(summary),
           e.text("money"), esc(order["coin_amount"]),
           esc(coin.replace("_", " ")),
           e.text("wallet"), esc(order["address"]),
           e.text("warn"), order["id"],
           e.text("clock"), countdown, status_line))
    # Notes/Hints on the payment screen too — in FULL when they
    # fit the QR caption, omitted (never ellipsis-cut) when not;
    # full notes already showed on product/coin screens.
    block = notes_block(e, order["product"])
    if block and len(text) + 1 + len(block) <= 1024:
        text = text + "\n" + block
    rows = [
        [{"text": "%s Copy Amount" % e.glyph("copy"),
          "copy_text": {"text": str(order["coin_amount"])}},
         {"text": "%s Copy Address" % e.glyph("copy"),
          "copy_text": {"text": str(order["address"])}}],
        [{"text": "%s Copy Order ID" % e.glyph("copy"),
          "copy_text": {"text": str(order["id"])}},
         e.button("check", "I Paid",
                  "checkpay:%d" % order["id"], "success")],
        [e.button("txid", "Paste TXID", "txid:%d" % order["id"]),
         e.button("cancel", "Cancel Order",
                  "cancel:%d" % order["id"], "danger")],
    ]
    return text, rows


def send_payment_qr(chat_id, order, status=None):
    """QR photo (address+amount URI per coin) with the rich
    payment caption + buttons. Falls back to a text card if QR
    generation/upload fails. Returns message_id or None."""
    text, rows = payment_screen(order, status=status)
    if len(text) > 1024:
        msg = send(chat_id, text, rows)
        return ((msg or {}).get("result") or {}).get("message_id")
    uri = payqr.payment_uri(order["coin"], order["address"],
                            order["coin_amount"], order["id"])
    try:
        png = payqr.qr_png_bytes(uri)
    except Exception:
        msg = send(chat_id, text, rows)
        return ((msg or {}).get("result") or {}).get("message_id")
    try:
        result = _post_multipart(
            "sendPhoto",
            {"chat_id": str(chat_id), "caption": text,
             "parse_mode": "HTML",
             "reply_markup": json.dumps(keyboard(rows))},
            "photo", "pay-qr.png", png, "image/png")
    except Exception:
        msg = send(chat_id, text, rows)
        return ((msg or {}).get("result") or {}).get("message_id")
    mid = ((result.get("result") or {}).get("message_id"))
    if mid:
        with photo_lock:
            photo_messages.add((chat_id, mid))
    return mid


def orders_screen(uid, page=0):
    e = emoji()
    total = store.buyer_orders_count(uid)
    if not total:
        return ("%s No orders yet." % e.text("orders"),
                [[e.button("back", "Back", "home")]])
    pages = page_count(total, 10)
    page = clamp_page(page, pages)
    orders = store.buyer_orders(uid, 10, page * 10)
    lines = []
    for o in orders:
        lines.append("#%d %s × %d — %s — %s" % (
            o["id"], products.get(o["product"])["name"], o["qty"],
            usd(o["usd_cents"]), o["status"]))
    rows = page_nav("orders", page, pages)
    rows.append([e.button("back", "Back", "home")])
    return ("%s <b>My Orders</b> — %d total%s\n<pre>%s</pre>"
            % (e.text("history"), total,
               page_line(page, pages), esc("\n".join(lines))),
            rows)


def admin_screen(page=0):
    """Admin panel, products paginated 6/page — the old
    all-products message was so long the Hide buttons were
    buried at the bottom (Mohamad 2026-12-15). A clear
    🚫 Hide / Show Product button sits at the top and opens
    its own paginated picker; per-page toggles stay below."""
    e = emoji()
    s_all = store.stats()
    addrs = store.addresses()
    addr_lines = "\n".join(
        "%s: %s" % (c, addrs.get(c, "— not set —"))
        for c in payments.COINS)
    all_keys = sorted_product_keys()
    keys, page, pages = page_slice(all_keys, page, 6)
    prod_lines = []
    for k in keys:
        cfg = products.get(k)
        c = store.stock_counts(k)
        prod_lines.append(
            "%s <b>%s</b>: %d avail · %d reserved · %d sold · %d dead"
            " · %d=%s min %d%s"
            % (e.text(cfg["icon"]), cfg["name"],
               c.get("available", 0), c.get("reserved", 0),
               c.get("sold", 0), c.get("dead", 0), cfg["bundle_qty"],
               usd(store.bundle_price_cents(k)), store.min_qty(k),
               (" 🚫 <b>hidden</b>" if store.is_hidden(k) else "")
               + ("" if checker.checker_available(k)
                  else " ⚠️ checker not loaded yet")))
        by_c = store.stock_by_country(k)
        if by_c:
            prod_lines.append("   %s %s%s" % (
                e.text("country"), " · ".join(
                    "%s %s %d" % (flag_emoji(code or "ZZ"),
                                  code or "??", n)
                    for code, n in by_c[:6]),
                (" · +%d more" % (len(by_c) - 6))
                if len(by_c) > 6 else ""))
        if k == "steam":
            pc = store.steam_plan_counts()
            prod_lines.append("   🎮 plans: " + " · ".join(
                "%s %d %s" % (products.steam_plan_label(code),
                              pc.get(code, 0),
                              usd(store.steam_plan_price_cents(
                                  code)))
                for code in products.STEAM_PLANS)
                + " · 🎯 Specific game %s"
                % usd(store.steam_plan_price_cents("game")))
    hidden_n = len(store.hidden_products())
    text = (
        "%s <b>Admin Panel</b>%s\n"
        "━━━━━━━━━━━━━━━━━━\n"
        % (e.text("admin"),
           page_line(page, pages, len(all_keys),
                     "products")
           + (" · 🚫 %d hidden" % hidden_n if hidden_n else ""))
        + "\n".join(prod_lines) + "\n"
        + recheck_status_line() + "\n"
        "%s Sales: %d orders · %s · pending %d · emoji: %s\n"
        "<pre>%s</pre>"
        % (e.text("stats"), s_all["sales_orders"],
           usd(s_all["sales_cents"]), s_all["pending"],
           store.get_setting("emoji_mode", "unicode"),
           esc(addr_lines)))
    buttons = [
        e.button("users", "Users", "adm:users", "primary"),
        e.button("orders", "Orders", "adm:orders", "primary"),
        e.button("broadcast", "Broadcast", "adm:broadcast"),
        e.button("stats", "Stats", "adm:stats"),
        e.button("stock", "Stock", "adm:stock"),
        e.button("audit", "Audit Log", "adm:audit"),
        e.button("add", "Add Stock", "adm:add", "success"),
        e.button("wallet", "Set Address", "adm:addr"),
        e.button("price", "Set Price", "adm:price"),
        e.button("stock", "Set Min Qty", "adm:minqty"),
        e.button("replace", "Recheck Stock", "adm:recheck"),
        e.button("clock", "Auto-Check %s" % recheck_label(
            recheck_interval_min()), "adm:recheckhrs"),
        e.button("rocket", "Pre-Pay %sm" % store.get_setting(
            "precheck_fresh_min", "30"), "adm:precheckfresh"),
        e.button("star", "Emoji Mode", "adm:emoji"),
        e.button("note", "Edit Notes", "adm:notes"),
        e.button("shield", "Edit Warranty", "adm:warranty"),
        e.button("stock", "Below-Min: %s" % (
            "ON" if store.allow_below_min_low_stock() else "OFF"),
            "adm:belowmin",
            "success" if store.allow_below_min_low_stock()
            else "danger"),
    ]
    # Per-product Hide/Show toggle for THIS page, coloured by
    # stock: green with hits, red when empty. Products one per
    # row with full names (Mohamad 2026-12-15); short admin
    # actions above stay 2-per-row. The full-row Hide/Show
    # button on top opens the dedicated paginated picker so
    # it is always visible, never buried under 22 products.
    rows = [[{"text": "🚫 Hide / Show Product",
              "callback_data": "adm:hide",
              "style": "primary"}]]
    rows += fit_rows(buttons, 2)
    for k in keys:
        cfg = products.get(k)
        avail = store.available_count(k)
        if store.is_hidden(k):
            rows.append([{"text": "%s Show %s (%d) 🚫" % (
                              stock_dot(avail), cfg["short"],
                              avail),
                          "callback_data": "adm:toggle:%s" % k,
                          "style": stock_style(avail)}])
        else:
            rows.append([{"text": "%s Hide %s (%d)" % (
                              stock_dot(avail), cfg["short"],
                              avail),
                          "callback_data": "adm:toggle:%s" % k,
                          "style": stock_style(avail)}])
    rows += page_nav("adm:panel", page, pages)
    rows.append([e.button("back", "Back", "home")])
    return text, rows


def hide_screen(page=0):
    """Dedicated Hide/Show picker: every product, 8/page,
    one full-width toggle row each with stock + hidden mark.
    This is the screen Mohamad could not find before."""
    e = emoji()
    all_keys = sorted_product_keys()
    keys, page, pages = page_slice(all_keys, page, 8)
    lines, rows = [], []
    for k in keys:
        cfg = products.get(k)
        avail = store.available_count(k)
        hidden = store.is_hidden(k)
        lines.append("%s %s <b>%s</b> — %d in stock%s"
                     % (stock_dot(avail), e.text(cfg["icon"]),
                        cfg["name"], avail,
                        " · 🚫 <b>hidden</b>" if hidden
                        else " · 👁 visible"))
        rows.append([{"text": "%s %s %s (%d)%s" % (
                          stock_dot(avail),
                          "👁 Show" if hidden else "🚫 Hide",
                          cfg["short"], avail,
                          " 🚫" if hidden else ""),
                      "callback_data": "adm:toggle:%s" % k,
                      "style": stock_style(avail)}])
    text = ("%s <b>Hide / Show Product</b>%s\n"
            "━━━━━━━━━━━━━━━━━━\n%s\n"
            "<i>Hidden = invisible to buyers everywhere; "
            "stock and orders are preserved. Tap to toggle.</i>"
            % (e.text("hide"),
               page_line(page, pages, len(all_keys),
                         "products"),
               "\n".join(lines)))
    rows += page_nav("adm:hide", page, pages)
    rows.append([e.button("back", "Admin Panel", "admin")])
    return text, rows


# ------------------------------------------------------ admin screens
def _fmt_ts(ts):
    if not ts:
        return "—"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def users_screen(page=0, query=""):
    e = emoji()
    per = 8
    _r, total = store.list_users(query, 1, 0)
    pages = page_count(total, per)
    page = clamp_page(page, pages)
    rows, total = store.list_users(query, per, page * per)
    lines = []
    buttons = []
    for u in rows:
        uname = "@%s" % u["username"] if u["username"] else "—"
        lines.append("%s <code>%d</code> %s · %s · spent %s · "
                     "%d orders%s"
                     % (e.text("profile"), u["id"], esc(uname),
                        usd(u["balance_cents"] or 0),
                        usd(u["spent_cents"] or 0),
                        u["orders_count"] or 0,
                        " ⛔ BANNED" if u["banned"] else ""))
        buttons.append({"text": "👤 %s" % (
                            uname if u["username"]
                            else u["id"]),
                        "callback_data": "adm:user:%d"
                                         % u["id"]})
    head = ("%s <b>Users</b> — %d total%s%s\n"
            "━━━━━━━━━━━━━━━━━━\n%s"
            % (e.text("users"), total,
               (" · search: <code>%s</code>" % esc(query))
               if query else "",
               page_line(page, pages),
               "\n".join(lines) or "No users found."))
    rows_out = fit_rows(buttons, 2)
    rows_out += page_nav("adm:users", page, pages)
    rows_out += fit_rows([
        e.button("search", "Search User", "adm:usersearch"),
        e.button("back", "Admin Panel", "admin")], 2)
    return head, rows_out


def user_card(uid):
    e = emoji()
    u = store.get_user(uid)
    if not u:
        return ("%s User <code>%d</code> not found."
                % (e.text("warn"), uid),
                [[e.button("back", "Users", "adm:users")]])
    uname = "@%s" % u["username"] if u["username"] else "—"
    orders = store.user_orders(uid, 5)
    olines = ["#%d %s ×%d %s %s" % (
        o["id"], products.get(o["product"])["short"], o["qty"],
        usd(o["usd_cents"]), o["status"]) for o in orders]
    text = (
        "%s <b>User</b> %s\n━━━━━━━━━━━━━━━━━━\n"
        "%s User ID — <code>%d</code>\n"
        "%s Membership — <code>%s</code>\n"
        "%s Balance — <code>%s</code>\n"
        "%s Total spent — <code>%s</code> · %d orders\n"
        "%s Joined — <code>%s</code> · last seen %s\n"
        "%s Status — <code>%s</code>%s\n"
        "%s <b>Recent orders</b>\n<pre>%s</pre>"
        % (e.text("profile"), esc(uname), e.text("id"), uid,
           e.text("membership"),
           membership(u["spent_cents"] or 0),
           e.text("wallet"), usd(u["balance_cents"] or 0),
           e.text("spent"), usd(u["spent_cents"] or 0),
           u["orders_count"] or 0, e.text("member"),
           _fmt_ts(u["first_seen"]), _fmt_ts(u["last_seen"]),
           e.text("ban" if u["banned"] else "check"),
           "BANNED" if u["banned"] else "active",
           (" (%s)" % esc(u["banned_reason"]))
           if u["banned"] and u["banned_reason"] else "",
           e.text("orders"),
           esc("\n".join(olines) or "no orders")))
    buttons = [
        e.button("add", "Add Balance", "adm:baladd:%d" % uid,
                 "success"),
        e.button("cancel", "Remove Balance",
                 "adm:balremove:%d" % uid),
        e.button("wallet", "Set Balance", "adm:balset:%d" % uid),
        e.button("history", "History",
                 "adm:balhist:%d" % uid),
    ]
    if uid != ADMIN:
        if u["banned"]:
            buttons.append(e.button("unban", "Unban",
                                    "adm:unban:%d" % uid,
                                    "success"))
        else:
            buttons.append(e.button("ban", "Ban",
                                    "adm:ban:%d" % uid, "danger"))
        buttons.append(e.button("trash", "Delete User",
                                "adm:deluser:%d" % uid, "danger"))
    buttons.append(e.button("back", "Users", "adm:users"))
    buttons.append(e.button("back", "Admin Panel", "admin"))
    return text, fit_rows(buttons, 2)


def orders_admin_screen(page=0):
    e = emoji()
    per = 10
    _r, total = store.admin_orders(1, 0)
    pages = page_count(total, per)
    page = clamp_page(page, pages)
    rows, total = store.admin_orders(per, page * per)
    lines, buttons = [], []
    for o in rows:
        lines.append("#%-5d %s ×%-5d %s %-16s buyer %d" % (
            o["id"], products.get(o["product"])["short"],
            o["qty"], usd(o["usd_cents"]), o["status"],
            o["buyer_id"]))
        buttons.append(e.button(
            "orders", "#%d %s %s" % (o["id"], o["status"],
                                     usd(o["usd_cents"])),
            "adm:order:%d" % o["id"]))
    text = ("%s <b>Orders</b> — %d total%s\n"
            "━━━━━━━━━━━━━━━━━━\n<pre>%s</pre>"
            % (e.text("orders"), total, page_line(page, pages),
               esc("\n".join(lines) or "no orders")))
    rows_out = fit_rows(buttons, 2)
    rows_out += page_nav("adm:orders", page, pages)
    rows_out.append([e.button("back", "Admin Panel", "admin")])
    return text, rows_out


def order_card(oid):
    e = emoji()
    o = store.get_order(oid)
    if not o:
        return ("%s Order #%d not found." % (e.text("warn"), oid),
                [[e.button("back", "Orders", "adm:orders")]])
    where = (country_label(o["country"]) if o.get("country")
             else "🌍 Any")
    text = (
        "%s <b>Order #%d</b> — %s\n━━━━━━━━━━━━━━━━━━\n"
        "<pre>Product   %s\nCountry   %s\nQuantity  %d "
        "(delivered %d, owed %d)\nTotal     %s\n"
        "Balance   %s paid · %s refunded\n"
        "Coin      %s %s\nBuyer     %d %s\n"
        "Created   %s\nExpires   %s\nPaid      %s</pre>"
        % (e.text("orders"), oid, esc(o["status"]),
           products.get(o["product"])["name"], where, o["qty"],
           o["delivered"] or 0, o["owed"] or 0,
           usd(o["usd_cents"]),
           usd(o.get("balance_paid_cents") or 0),
           usd(o.get("balance_refunded_cents") or 0),
           esc(o.get("coin") or "—"),
           esc(o.get("coin_amount") or ""),
           o["buyer_id"], esc(o.get("buyer_name") or ""),
           _fmt_ts(o["created_at"]), _fmt_ts(o["expires_at"]),
           _fmt_ts(o["paid_at"])))
    buttons = []
    if o["status"] in ("pending_payment", "prechecking"):
        buttons.append(e.button(
            "deliver", "Deliver Now",
            "adm:odeliver:%d" % oid, "success"))
        buttons.append(e.button(
            "cancel", "Cancel Order", "adm:ocancel:%d" % oid,
            "danger"))
    if o["status"] not in ("refunded", "cancelled", "expired"):
        buttons.append(e.button(
            "refund", "Refund",
            "adm:orefund:%d" % oid, "danger"))
    buttons.append(e.button("profile", "Buyer",
                            "adm:user:%d" % o["buyer_id"]))
    buttons.append(e.button("back", "Orders", "adm:orders"))
    buttons.append(e.button("back", "Admin Panel", "admin"))
    return text, fit_rows(buttons, 2)


def stats_screen(page=0):
    e = emoji()
    d = store.dashboard_stats()
    order = {k: i for i, k in enumerate(sorted_product_keys())}
    by_product = sorted(
        d["by_product"],
        key=lambda row: (order.get(row[0], len(order)), row[0]))
    by_prod, page, pages = page_slice(by_product, page, 8)
    prod = "\n".join(
        "%s %-12s %d orders  %s" % (
            e.text(products.get(k)["icon"]),
            products.get(k)["short"], c, usd(s))
        for k, c, s in by_prod) or "no sales yet"
    coins = "\n".join(
        "%s %-12s %d orders  %s" % (e.text("coin"), coin, c,
                                    usd(s))
        for coin, c, s in d["by_coin"]) or "no sales yet"
    stock = " · ".join("%s %d" % (k, v)
                        for k, v in sorted(d["stock"].items())) \
        or "empty"
    text = (
        "%s <b>Stats Dashboard</b>\n━━━━━━━━━━━━━━━━━━\n"
        "%s <b>Today:</b> %d orders · %s\n"
        "%s <b>Total:</b> %d orders · %s\n"
        "%s <b>Pending:</b> %d orders\n"
        "%s <b>Users:</b> %d (%d banned) · wallets %s\n"
        "%s <b>Stock:</b> %s\n"
        "━━━━━━━━━━━━━━━━━━\n<b>Revenue by product</b>%s\n%s\n"
        "━━━━━━━━━━━━━━━━━━\n<b>Revenue by coin</b>\n%s"
        % (e.text("stats"), e.text("clock"), d["today_orders"],
           usd(d["today_cents"]), e.text("money"),
           d["total_orders"], usd(d["total_cents"]),
           e.text("loading"), d["pending"], e.text("users"),
           d["users"], d["banned"], usd(d["wallet_cents"]),
           e.text("stock"), esc(stock),
           page_line(page, pages, len(by_product),
                     "products"), prod, coins))
    rows = page_nav("adm:stats", page, pages)
    rows += fit_rows([
        e.button("replace", "Recheck Stock", "adm:recheck"),
        e.button("back", "Admin Panel", "admin")], 2)
    return text, rows


def stock_admin_screen(page=0):
    e = emoji()
    all_keys = sorted_product_keys()
    keys, page, pages = page_slice(all_keys, page, 6)
    lines, buttons = [], []
    for k in keys:
        cfg = products.get(k)
        c = store.stock_counts(k)
        lines.append(
            "%s <b>%s</b>%s: %d avail · %d reserved · %d sold · "
            "%d dead" % (e.text(cfg["icon"]), cfg["name"],
                         " 🚫 hidden" if store.is_hidden(k) else "",
                         c.get("available", 0),
                         c.get("reserved", 0), c.get("sold", 0),
                         c.get("dead", 0)))
        by_c = store.stock_by_country(k)
        if by_c:
            lines.append("   %s %s%s" % (e.text("country"),
                         " · ".join("%s %s %d" % (
                             flag_emoji(code or "ZZ"),
                             code or "??", n)
                             for code, n in by_c[:6]),
                         (" · +%d more" % (len(by_c) - 6))
                         if len(by_c) > 6 else ""))
        avail = c.get("available", 0)
        buttons.append([{"text": "%s Export %s (%d)" % (
                             stock_dot(avail), cfg["short"],
                             avail),
                         "callback_data": "adm:export:%s" % k,
                         "style": stock_style(avail)}])
        buttons.append([{"text": "%s %s %s (%d)" % (
                             stock_dot(avail),
                             "Show" if store.is_hidden(k)
                             else "Hide",
                             cfg["short"], avail),
                         "callback_data": "adm:toggle:%s" % k,
                         "style": stock_style(avail)}])
    text = ("%s <b>Stock Management</b>%s\n"
            "━━━━━━━━━━━━━━━━━━\n%s"
            % (e.text("stock"),
               page_line(page, pages, len(all_keys),
                         "products"),
               "\n".join(lines)))
    nav = [
        e.button("add", "Add Stock", "adm:add", "success"),
        e.button("replace", "Recheck Stock", "adm:recheck"),
        e.button("trash", "Remove Dead", "adm:purgedead",
                 "danger"),
        e.button("back", "Admin Panel", "admin")]
    return (text, buttons + page_nav("adm:stock", page, pages)
            + fit_rows(nav, 2))


def audit_screen(page=0):
    e = emoji()
    total = store.audit_count()
    pages = page_count(total, 10)
    page = clamp_page(page, pages)
    rows = store.audit_recent(10, page * 10)
    lines = ["%s %s %s %s" % (_fmt_ts(r["created_at"]),
                              r["action"], r["target"] or "",
                              r["detail"] or "") for r in rows]
    text = ("%s <b>Audit Log</b> — %d total%s\n"
            "━━━━━━━━━━━━━━━━━━\n<pre>%s</pre>"
            % (e.text("audit"), total, page_line(page, pages),
               esc("\n".join(lines) or "no admin actions yet")))
    out = page_nav("adm:audit", page, pages)
    out.append([e.button("back", "Admin Panel", "admin")])
    return text, out


def balance_history_screen(target, page=0):
    e = emoji()
    total = store.balance_ledger_count(target)
    pages = page_count(total, 10)
    page = clamp_page(page, pages)
    rows = store.balance_ledger(target, 10, page * 10)
    lines = ["%s %+0.2f -> %s  %s" % (
        _fmt_ts(r["created_at"]), r["delta_cents"] / 100.0,
        usd(r["balance_after"]), r["reason"] or "")
        for r in rows]
    text = ("%s <b>Balance history</b> user <code>%d</code> — "
            "now %s · %d total%s\n<pre>%s</pre>"
            % (e.text("history"), target,
               usd(store.balance_of(target)), total,
               page_line(page, pages),
               esc("\n".join(lines) or "no movements yet")))
    out = page_nav("adm:balhist:%d" % target, page, pages)
    out += fit_rows([e.button("back", "User",
                               "adm:user:%d" % target),
                     e.button("back", "Admin Panel",
                              "admin")], 2)
    return text, out


def send_result(chat_id, text):
    """Broadcast send: 'sent' | 'blocked' | 'failed'."""
    try:
        api("sendMessage", chat_id=chat_id, text=text,
            parse_mode="HTML", disable_web_page_preview=True)
        return "sent"
    except urllib.error.HTTPError as exc:
        return "blocked" if exc.code in (400, 403) else "failed"
    except Exception:
        return "failed"


def run_broadcast(chat_id, message_id, text):
    """Broadcast to all non-deleted users with live progress;
    blocked users counted, never fatal."""
    e = emoji()
    recipients = store.broadcast_recipients()
    counts = {"sent": 0, "blocked": 0, "failed": 0}
    for i, uid in enumerate(recipients, 1):
        if uid != ADMIN:
            counts[send_result(uid, text)] += 1
        if i % 10 == 0 or i == len(recipients):
            edit(chat_id, message_id,
                 "%s <b>Broadcasting…</b> %d/%d\n"
                 "✅ sent %d · ⛔ blocked %d · ❌ failed %d"
                 % (e.text("broadcast"), i, len(recipients),
                    counts["sent"], counts["blocked"],
                    counts["failed"]))
        time.sleep(0.05)  # stay under Telegram flood limits
    store.audit(ADMIN, "broadcast", len(recipients),
                "sent=%d blocked=%d failed=%d"
                % (counts["sent"], counts["blocked"],
                   counts["failed"]))
    edit(chat_id, message_id,
         "%s <b>Broadcast done</b> — %d users\n"
         "✅ sent %d · ⛔ blocked %d · ❌ failed %d"
         % (e.text("broadcast"), len(recipients),
            counts["sent"], counts["blocked"], counts["failed"]),
         [[e.button("back", "Admin Panel", "admin")]])
    return counts


# ------------------------------------------- admin purchase notices
# Mohamad: "if someone buys, send me a message with TXID, amount
# and everything." Every purchase event -> one rich admin message
# (order created/invoice, payment detected, confirmed+delivered,
# underpayment, expired, cancelled, refund). Sent on a single
# background queue: Telegram/chain latency never delays delivery,
# and notices keep their order. Counts only — account credentials
# are NEVER included.
_notify_pool = ThreadPoolExecutor(max_workers=1,
                                  thread_name_prefix="admin-notify")

_EVENT_TITLES = {
    "created": ("buy", "🛒 New order — invoice created"),
    "detected": ("loading", "🔎 Payment detected — confirming"),
    "confirmed": ("done", "✅ Payment confirmed + delivered"),
    "underpaid": ("warn", "⚠️ Underpayment received"),
    "expired": ("clock", "⏳ Order expired unpaid"),
    "cancelled": ("cancel", "❌ Order cancelled"),
    "refund": ("refund", "↩️ Refund to buyer balance"),
}


def _mask_address(address):
    address = str(address or "")
    if len(address) <= 12:
        return address or "—"
    return "%s…%s" % (address[:6], address[-4:])


def _buyer_label(order):
    name = str(order.get("buyer_name") or "")
    try:
        user = store.get_user(order["buyer_id"]) or {}
        name = user.get("username") or name
    except Exception:
        pass
    if name and not name.isdigit():
        return "@%s (<code>%d</code>)" % (esc(name.lstrip("@")),
                                          order["buyer_id"])
    return "<code>%d</code>" % order["buyer_id"]


def admin_purchase_message(event, order, txid=None, amount=None,
                           remaining=None, delivery=None,
                           credit_cents=None, by=None,
                           confirmations="fetch"):
    """(text, rows) rich admin notice for one purchase event."""
    e = emoji()
    icon, title = _EVENT_TITLES[event]
    txid = txid or order.get("txid")
    if txid == "balance":
        txid = "BALANCE"
    elif txid == "manual":
        txid = "MANUAL"
    coin = order.get("coin")
    where = (country_label(order["country"])
             if order.get("country") else "🌍 Any country")
    lines = [
        "%s <b>%s</b>" % (e.text(icon), title),
        "━━━━━━━━━━━━━━━━━━",
        "%s Order — <code>#%d</code> · %s"
        % (e.text("orders"), order["id"],
           esc(order.get("status") or event)),
        "%s Buyer — %s" % (e.text("profile"), _buyer_label(order)),
        "%s Product — <b>%s</b> × %d · %s"
        % (e.text("stock"),
           esc(products.get(order["product"])["name"]),
           order["qty"], where),
        "%s Total — <b>%s</b>"
        % (e.text("money"), usd(order["usd_cents"])),
    ]
    bal_paid = order.get("balance_paid_cents") or 0
    bal_refunded = order.get("balance_refunded_cents") or 0
    if bal_paid or bal_refunded or txid == "BALANCE":
        lines.append(
            "%s Balance — %s paid%s"
            % (e.text("wallet"), usd(bal_paid),
               (" · %s refunded" % usd(bal_refunded))
               if bal_refunded else ""))
    if credit_cents is not None:
        lines.append("%s Refunded — <b>%s</b> to buyer balance"
                     % (e.text("refund"), usd(credit_cents)))
    if coin:
        lines.append(
            "%s Coin — <b>%s</b> · exact amount <code>%s</code>"
            % (e.text("coin"), esc(coin),
               esc(order.get("coin_amount") or "—")))
    if amount is not None and coin:
        received = "%s Received — <code>%s</code> %s" % (
            e.text("pay"), esc(amount), esc(coin))
        try:  # USD value at the locked invoice rate
            rate = Decimal(str(order.get("coin_rate")))
            received += " (≈ $%.2f)" % (Decimal(str(amount))
                                         * rate)
        except Exception:
            pass
        lines.append(received)
    if remaining is not None and coin:
        lines.append("%s Remaining — <code>%s</code> %s"
                     % (e.text("warn"), esc(remaining),
                        esc(coin)))
    if txid:
        for part in str(txid).split("+"):
            lines.append("%s TXID — <code>%s</code>"
                         % (e.text("txid"), esc(part)))
        if confirmations == "fetch" and coin:
            confirmations = payments.tx_confirmations(coin, txid)
        if confirmations is not None and \
                txid not in ("BALANCE", "MANUAL"):
            lines.append("%s Confirmations — <code>%s</code>"
                         % (e.text("check"), confirmations))
    if order.get("address"):
        lines.append("%s Address — <code>%s</code>"
                     % (e.text("wallet"),
                        esc(_mask_address(order["address"]))))
    if delivery is not None:
        lines.append(
            "%s Delivered — <b>%d/%d</b> accounts%s"
            % (e.text("deliver"), delivery["delivered"],
               delivery["qty"],
               (" · ⚠️ <b>%d refunded (%s), nothing owed</b>"
                % (delivery.get("refunded_qty") or 0,
                   usd(delivery.get("refunded_cents") or 0)))
               if delivery.get("refunded_qty") else ""))
    if by:
        lines.append("%s By — %s" % (e.text("profile"), esc(by)))
    lines.append(
        "%s Created %s · expires %s%s"
        % (e.text("clock"), _fmt_ts(order.get("created_at")),
           _fmt_ts(order.get("expires_at")),
           (" · paid %s" % _fmt_ts(order["paid_at"]))
           if order.get("paid_at") else ""))
    buttons = [
        e.button("orders", "View Order",
                 "adm:order:%d" % order["id"], "primary"),
        e.button("profile", "Buyer Card",
                 "adm:user:%d" % order["buyer_id"]),
    ]
    url = payments.explorer_url(coin, txid) if coin else None
    if url:
        buttons.append({"text": "%s Explorer TX"
                        % e.glyph("txid"), "url": url})
    return "\n".join(lines), fit_rows(buttons, 2)


def _send_admin_purchase(event, order, **kw):
    try:
        text, rows = admin_purchase_message(event, order, **kw)
        send(ADMIN, text, rows)
    except Exception as exc:  # a notice must never break a sale
        log_error("admin purchase notice %s" % event, exc)


def notify_admin_purchase(event, order, **kw):
    """Queue one admin purchase notice (background, ordered).
    Returns the Future (tests); callers ignore it."""
    if not order:
        return None
    snapshot = dict(order)
    return _notify_pool.submit(_send_admin_purchase, event,
                               snapshot, **kw)


# ------------------------------------------------------------ delivery
def deliver_to_buyer(order, delivery):
    e = emoji()
    caption = ("%s <b>Order #%d delivered</b> — %d/%d %s "
               "accounts\n%s One line per account: "
               "<code>mail:pass | capture</code>"
               % (e.text("done"), order["id"], delivery["delivered"],
                  delivery["qty"],
                  products.get(order["product"])["name"],
                  e.text("file")))
    if delivery["partial"]:
        caption += ("\n%s <b>%d account(s) could not be "
                    "delivered</b> — <b>%s refunded to your "
                    "balance</b>. Nothing is owed."
                    % (e.text("warn"),
                       delivery.get("refunded_qty")
                       or delivery["qty"] - delivery["delivered"],
                       usd(delivery.get("refunded_cents") or 0)))
    try:
        send_file(order["buyer_id"],
                  "%s_hits_order%d.txt" % (order["product"],
                                           order["id"]),
                  delivery["file_text"], caption)
    except Exception:
        send(order["buyer_id"], caption)
    notify_admin_purchase(
        "confirmed", order,
        txid=delivery.get("txid") or order.get("txid"),
        amount=delivery.get("amount"), delivery=delivery)


def try_confirm(order, txid=None, wait=True):
    """Confirm one order; per-order lock so watcher + buyer's
    Check-Now/TXID never confirm/deliver twice. wait=False
    (watcher) skips orders already being confirmed."""
    lock = order_lock(order["id"])
    if not lock.acquire(blocking=wait):
        return False
    try:
        return _try_confirm(order, txid)
    finally:
        lock.release()


def _try_confirm(order, txid=None):
    reporter = ProgressReporter(
        order["buyer_id"], order["product"],
        title="Preparing your delivery")
    def _detected(_event, seen_txid, seen_amount):
        key = "detected_notified_%d" % order["id"]
        if store.get_setting(key) != str(seen_txid):
            store.set_setting(key, str(seen_txid))
            notify_admin_purchase("detected", order,
                                  txid=seen_txid,
                                  amount=seen_amount)

    delivery = (shop.confirm_txid(order, txid,
                                  progress_cb=reporter,
                                  event_cb=_detected) if txid
                else shop.poll_order(order, progress_cb=reporter,
                                     event_cb=_detected))
    if delivery and delivery.get("underpaid"):
        # Exact gate: nothing delivered, order stays pending.
        key = "underpaid_notified_%d" % order["id"]
        if store.get_setting(key) != delivery["txid"]:
            store.set_setting(key, delivery["txid"])
            notify_admin_purchase(
                "underpaid", order, txid=delivery["txid"],
                amount=delivery["amount"],
                remaining=delivery["remaining"])
            send(order["buyer_id"],
                 "⚠️ <b>Underpayment for order #%d</b>\n"
                 "Received: <code>%s</code> %s\n"
                 "Exact amount needed: <code>%s</code> %s\n"
                 "Remaining: <code>%s</code> %s\n"
                 "Accounts are delivered only when the "
                 "<b>exact full amount</b> is confirmed on-chain. "
                 "Send the remaining <code>%s</code> %s to the "
                 "same address and delivery happens automatically."
                 % (order["id"], esc(delivery["amount"]),
                    esc(delivery["coin"]), esc(order["coin_amount"]),
                    esc(delivery["coin"]), esc(delivery["remaining"]),
                    esc(delivery["coin"]), esc(delivery["remaining"]),
                    esc(delivery["coin"])))
        return False
    if delivery:
        e = emoji()
        reporter.finish(
            "%s <b>Payment confirmed</b> — %d/%d accounts ready, "
            "sending your file…"
            % (e.text("done"), delivery["delivered"],
               delivery["qty"]))
        deliver_to_buyer(store.get_order(order["id"]), delivery)
        return True
    return False


def _watch_one(order):
    try:
        try_confirm(order, wait=False)
    except Exception as exc:
        log_error("payment watcher order %s" % order.get("id"),
                  exc)  # other orders keep being watched


def watcher():
    while True:
        try:
            _watcher_cycle()
        except Exception as exc:
            log_error("payment watcher", exc)
        time.sleep(30)


def _watcher_cycle():
        try:
            for oid in store.release_expired():
                order = store.get_order(oid)
                if order:
                    notify_admin_purchase("expired", order)
                    send(order["buyer_id"],
                         "⏳ Order #%d expired unpaid — reservation "
                         "released. Create a new order anytime." % oid)
            # All pending orders watched in PARALLEL: one slow
            # chain check / delivery never delays another buyer.
            for topup in store.expire_topups():
                send(topup["user_id"],
                     "⏳ Top-up #%d expired unpaid — create a "
                     "new one anytime from Top up balance."
                     % topup["id"])
            for topup in store.pending_topups():
                try:
                    check_topup(topup)
                except Exception as exc:
                    log_error("topup watcher %s" % topup["id"],
                              exc)
            pending = store.pending_orders()
            if pending:
                with ThreadPoolExecutor(
                        max_workers=min(8, len(pending)),
                        thread_name_prefix="watch") as pool:
                    list(pool.map(
                        lambda o: _watch_one(o), pending))
        except Exception as exc:
            # release_expired failing must not skip pending orders
            # forever: log; next cycle (30s) retries everything.
            log_error("payment watcher cycle", exc)


# ------------------------------------------------------------ handlers
def refuse_unavailable(chat_id, message_id):
    """Hidden/unknown product deep callback: refuse honestly,
    offer home (which only lists visible products)."""
    e = emoji()
    text = ("%s <b>This product is not available right now.</b>\n"
            "Pick another product from the main menu."
            % e.text("hide"))
    rows = [[e.button("back", "Back", "home")]]
    if message_id:
        edit(chat_id, message_id, text, rows)
    else:
        send(chat_id, text, rows)


def handle_callback(uid, chat_id, message_id, data, name,
                    cb_id=None):
    e = emoji()
    if cb_id:
        # Answer in the background: a slow Telegram egress must
        # never block the actual screen behind answerCallback
        # retries (that made buttons feel dead for seconds).
        def _answer():
            try:
                api("answerCallbackQuery", callback_query_id=cb_id)
            except Exception:
                pass
        threading.Thread(target=_answer, daemon=True).start()
    if uid != ADMIN and store.is_banned(uid) and \
            data not in ("home", "orders", "profile", "policy",
                         "help", "noop") and \
            not data.startswith("orders:"):
        edit(chat_id, message_id, banned_notice(e, uid),
             [[e.button("back", "Back", "home")]])
        return
    if data.startswith("intake_stop:"):
        if uid != ADMIN:
            send(chat_id, "⛔ Admin only.")
            return
        try:
            job_id = int(data.split(":", 1)[1])
        except ValueError:
            return
        if request_intake_stop(job_id):
            send(chat_id, "🛑 Stopping intake… partial results "
                          "coming")
        else:
            send(chat_id, "No running intake to stop.")
    elif data == "home":
        text, rows = main_menu(uid, name)
        edit_media(chat_id, message_id, "home",
                   "assets/banner_home.png", text, rows)
    elif data == "noop":
        return
    elif data == "products" or data.startswith("products:"):
        page = 0
        query = ""
        if data.startswith("products:"):
            try:
                page = int(data[9:])
            except ValueError:
                page = 0
            with state_lock:
                query = product_search_state.get(uid, "")
        text, rows = products_screen(uid, query=query, page=page)
        edit(chat_id, message_id, text, rows)
    elif data == "search":
        with state_lock:
            state[uid] = ("search", {})
        send(chat_id, "%s Type a product name to search "
                      "(e.g. <code>crunchy</code>):"
             % e.text("search"))
    elif data == "available" or data.startswith("available:"):
        parts = data.split(":")
        mode = parts[1] if len(parts) > 1 and \
            parts[1] in ("available", "out") else "available"
        try:
            page = int(parts[2]) if len(parts) > 2 else 0
        except ValueError:
            page = 0
        text, rows = available_screen(uid, mode, page)
        edit(chat_id, message_id, text, rows)
    elif data == "profile":
        text, rows = profile_screen(uid, name)
        edit(chat_id, message_id, text, rows)
    elif data == "topup":
        text, rows = topup_screen(uid)
        edit(chat_id, message_id, text, rows)
    elif data.startswith("topupamt:"):
        text, rows = topup_coin_screen(uid, int(data[9:]))
        edit(chat_id, message_id, text, rows)
    elif data == "topupcustom":
        with state_lock:
            state[uid] = ("topup_amount", {})
        send(chat_id, "%s Type the top-up amount in USD "
                      "(e.g. <code>15</code>):" % e.text("topup"))
    elif data.startswith("topupcoin:"):
        _c, cents, coin = data.split(":", 2)
        start_topup(uid, chat_id, int(cents), coin)
    elif data.startswith("topupcheck:"):
        topup = store.get_topup(int(data[11:]))
        if topup and topup["user_id"] == uid:
            if topup["status"] == "paid":
                send(chat_id, "%s Already credited. Balance: "
                              "<b>%s</b>"
                     % (e.text("check"),
                        usd(store.balance_of(uid))))
            elif not check_topup(topup):
                send(chat_id, "%s Not seen yet — the bot keeps "
                              "watching and credits automatically "
                              "on confirmation." % e.text("clock"))
    elif data == "policy":
        text, rows = policy_screen()
        edit(chat_id, message_id, text, rows)
    elif data == "help":
        text, rows = help_screen()
        edit(chat_id, message_id, text, rows)
    elif data.startswith("buy:"):
        product = data[4:]
        if not product_available(product):
            refuse_unavailable(chat_id, message_id)
            return
        if product == "steam":
            text, rows = steam_plan_screen(uid)
        else:
            text, rows = country_screen(uid, product)
        cfg = products.get(product)
        edit_media(chat_id, message_id, product,
                   cfg.get("banner", "assets/banner_home.png"),
                   text, rows)
    elif data.startswith("splan:"):
        if not product_available("steam"):
            refuse_unavailable(chat_id, message_id)
            return
        text, rows = country_screen(uid, "steam",
                                    plan=data[6:] or "any")
        cfg = products.get("steam")
        edit_media(chat_id, message_id, "steam",
                   cfg.get("banner", "assets/banner_home.png"),
                   text, rows)
    elif data.startswith("sgame:"):
        if not product_available("steam"):
            refuse_unavailable(chat_id, message_id)
            return
        text, rows = country_screen(
            uid, "steam", plan="game" + data[6:])
        cfg = products.get("steam")
        edit_media(chat_id, message_id, "steam",
                   cfg.get("banner", "assets/banner_home.png"),
                   text, rows)
    elif data == "ssearch":
        with state_lock:
            state[uid] = ("steam_game", {})
        e2 = emoji()
        send(chat_id,
             "🎯 Type a <b>game name</b> to search Steam "
             "stock.\nPart of the name is enough — e.g. "
             "<code>counter</code>, <code>gta</code>, "
             "<code>dota</code>, <code>cs2</code> — case and "
             "small typos are OK.\nOnly games with accounts "
             "in stock are shown, with live counts.",
             [[{"text": "🎲 Top games",
                "callback_data": "sgames"}],
              [e2.button("back", "« Steam plans",
                         "buy:steam")]])
    elif data == "sgames":
        with state_lock:
            state.pop(uid, None)
        text, rows = steam_games_screen(uid, query="")
        edit(chat_id, message_id, text, rows)
    elif data.startswith("spage:"):
        with state_lock:
            query = steam_search_state.get(uid, "")
        try:
            page = int(data[6:])
        except ValueError:
            page = 0
        text, rows = steam_games_screen(uid, query=query,
                                        page=page)
        edit(chat_id, message_id, text, rows)
    elif data.startswith("country:"):
        parts = data.split(":")
        product, code = parts[1], parts[2]
        plan = parts[3] if len(parts) > 3 else None
        if not product_available(product):
            refuse_unavailable(chat_id, message_id)
            return
        country = None if code == "ANY" else code
        text, rows = buy_screen(uid, product, country, plan=plan)
        cfg = products.get(product)
        edit_media(chat_id, message_id, product,
                   cfg.get("banner", "assets/banner_home.png"),
                   text, rows)
    elif data == "pricing" or data.startswith("pricing:"):
        try:
            page = int(data[8:]) if data.startswith(
                "pricing:") else 0
        except ValueError:
            page = 0
        text, rows = pricing_screen(page)
        edit(chat_id, message_id, text, rows)
    elif data == "orders" or data.startswith("orders:"):
        try:
            page = int(data[7:]) if data.startswith(
                "orders:") else 0
        except ValueError:
            page = 0
        text, rows = orders_screen(uid, page)
        edit(chat_id, message_id, text, rows)
    elif data.startswith("cpage:"):
        # cpage:<product>[:<plan>]:<page>
        parts = data.split(":")
        product = parts[1] if len(parts) > 1 else ""
        if not product_available(product):
            refuse_unavailable(chat_id, message_id)
            return
        try:
            page = int(parts[-1])
        except (ValueError, IndexError):
            page = 0
        plan = parts[2] if len(parts) > 3 else None
        text, rows = country_screen(uid, product, plan=plan,
                                    page=page)
        cfg = products.get(product)
        edit_media(chat_id, message_id, product,
                   cfg.get("banner", "assets/banner_home.png"),
                   text, rows)
    elif data.startswith("custom:") or \
            data.startswith("refresh:"):
        parts = data.split(":")
        product, code = parts[1], parts[2]
        plan = parts[3] if len(parts) > 3 else None
        if not product_available(product):
            refuse_unavailable(chat_id, message_id)
            return
        country = None if code == "ANY" else code
        if data.startswith("refresh:"):
            text, rows = buy_screen(uid, product, country,
                                    plan=plan)
            cfg = products.get(product)
            edit_media(chat_id, message_id, product,
                       cfg.get("banner",
                               "assets/banner_home.png"),
                       text, rows)
        else:
            with state_lock:
                state[uid] = ("qty", {"product": product,
                                      "country": country,
                                      "plan": plan})
            send(chat_id,
                 "%s Type the quantity for <b>%s</b> "
                 "(minimum %d, %d available):"
                 % (e.text("custom"),
                    products.get(product)["name"],
                    store.effective_min_qty(
                        product,
                        store.available_count(
                            product, country, plan=plan)),
                    store.available_count(
                        product, country, plan=plan)))
    elif data.startswith("qty:"):
        parts = data.split(":")
        product, code, qty = parts[1], parts[2], parts[3]
        plan = parts[4] if len(parts) > 4 else None
        if not product_available(product):
            refuse_unavailable(chat_id, message_id)
            return
        start_order(uid, chat_id, message_id, product, int(qty),
                    name, None if code == "ANY" else code,
                    plan=plan)
    elif data.startswith("paybal:"):
        oid = int(data[7:])
        order = store.get_order(oid)
        if not order or order["buyer_id"] != uid:
            return
        with order_lock(oid):
            reporter = ProgressReporter(
                chat_id, order["product"],
                title="Preparing your delivery")
            try:
                delivery = shop.pay_with_balance(
                    oid, progress_cb=reporter)
            except Exception as exc:
                edit(chat_id, message_id,
                     "%s %s — nothing deducted."
                     % (e.text("warn"), esc(exc)),
                     [[e.button("back", "Back", "home")]])
                return
            reporter.finish(
                "%s <b>Paid with balance</b> — %d/%d accounts "
                "ready, sending your file…"
                % (e.text("done"), delivery["delivered"],
                   delivery["qty"]))
            deliver_to_buyer(store.get_order(oid), delivery)
    elif data.startswith("coinbal:") or data.startswith("coin:"):
        use_balance = data.startswith("coinbal:")
        _c, oid, coin = data.split(":", 2)
        try:
            order = shop.choose_coin(int(oid), coin,
                                     use_balance=use_balance)
            notify_admin_purchase("created", order)
            edit(chat_id, message_id,
                 "%s <b>Invoice ready</b> — scan the QR below 👇"
                 % e.text("pay"))
            send_payment_qr(chat_id, order)
        except Exception as exc:
            edit(chat_id, message_id,
                 "%s %s" % (e.text("warn"), esc(exc)),
                 [[e.button("back", "Back", "home")]])
    elif data.startswith("checkpay:"):
        order = store.get_order(int(data[9:]))
        if order and order["buyer_id"] == uid:
            text, rows = payment_screen(
                order, status="%s <b>Status:</b> 🔎 checking the "
                "chain now…" % e.text("loading"))
            edit(chat_id, message_id, text, rows)
            if not try_confirm(order):
                fresh = store.get_order(order["id"])
                if fresh and fresh["status"] == "pending_payment":
                    text, rows = payment_screen(
                        fresh, status="%s <b>Status:</b> ⏳ not "
                        "seen yet — wait for 1 confirmation, the "
                        "bot keeps watching automatically."
                        % e.text("clock"))
                    edit(chat_id, message_id, text, rows)
    elif data.startswith("txid:"):
        with state_lock:
            state[uid] = ("txid", {"order_id": int(data[5:])})
        send(chat_id, "%s Paste the transaction ID (TXID) for "
                      "order #%s:" % (e.text("txid"), data[5:]))
    elif data.startswith("cancel:"):
        oid = int(data[7:])
        if store.cancel_order(oid, buyer_id=uid):
            notify_admin_purchase("cancelled",
                                  store.get_order(oid),
                                  by="buyer")
            edit(chat_id, message_id,
                 "%s Order #%d cancelled, reservation released."
                 % (e.text("cancel"), oid),
                 [[e.button("back", "Back", "home")]])
    elif data == "admin" and uid == ADMIN:
        try:
            text, rows = admin_screen()
            edit(chat_id, message_id, text, rows)
        except Exception as exc:
            print("admin screen error: %s" % type(exc).__name__,
                  flush=True)
            send(chat_id, "%s Admin Panel hiccup — tap again."
                 % e.text("warn"),
                 [[e.button("admin", "Admin Panel", "admin"),
                   e.button("back", "Back", "home")]])
    elif data.startswith("adm:") and uid == ADMIN:
        try:
            handle_admin(uid, chat_id, message_id, data[4:])
        except Exception as exc:
            print("admin action %s error: %s"
                  % (data[4:].split(":")[0],
                     type(exc).__name__), flush=True)
            send(chat_id,
                 "%s That admin screen hit a hiccup — "
                 "tap Users again." % e.text("warn"),
                 [[e.button("users", "Users", "adm:users"),
                   e.button("back", "Admin Panel", "admin")]])


def start_order(uid, chat_id, message_id, product, qty, name,
                country=None, plan=None):
    e = emoji()
    if not product_available(product):
        refuse_unavailable(chat_id, message_id)
        return
    try:
        order = shop.create_order(product, uid, name, qty,
                                  country=country, plan=plan)
    except ShopError as exc:
        text = "%s %s" % (e.text("warn"), esc(exc))
        rows = fit_rows([
            e.button("stock", "Adjust Quantity",
                     "country:%s:%s%s"
                     % (product, country or "ANY",
                        (":" + plan) if plan else "")),
            e.button("country", "Choose Country", "buy:%s" % product),
            e.button("back", "Back", "home")], 2)
        if message_id:
            edit(chat_id, message_id, text, rows)
        else:
            send(chat_id, text, rows)
        return
    with precheck_lock:
        if uid in precheck_active:
            store.cancel_order(order["id"], buyer_id=uid)
            send(chat_id, "%s A pre-payment check is already "
                          "running for you — wait for it to finish."
                 % e.text("loading"))
            return
        precheck_active.add(uid)
    threading.Thread(target=run_precheck,
                     args=(uid, chat_id, order),
                     daemon=True).start()


def run_precheck(uid, chat_id, order):
    """Pre-payment rocket check with big progress card. Invoice
    (coin screen) is shown ONLY after qty alive are confirmed;
    if alive < qty, buyer gets the exact alive count and
    adjust/country options — no payment address/amount."""
    e = emoji()
    product, qty = order["product"], order["qty"]
    country = order.get("country")
    plan = order.get("plan")
    suffix = (":" + plan) if plan else ""
    where = (country_label(country) if country
             else "🌍 Any country")
    reporter = ProgressReporter(
        chat_id, product,
        title="Checking your accounts before payment",
        initial_total=qty)
    try:
        result = shop.precheck_order(order["id"],
                                     progress_cb=reporter)
    except Exception as exc:
        log_error("precheck order #%s %s qty=%d"
                  % (order["id"], product, qty), exc)
        store.cancel_order(order["id"], buyer_id=uid)
        avail = store.available_count(product, country,
                                      plan=plan)
        reporter.finish(
            "%s <b>Pre-payment check hit an error</b> (%s) — "
            "no invoice issued, nothing to pay, reservation "
            "released.\n<b>%d %s accounts</b> are in stock "
            "right now. Tap below to retry the same quantity, "
            "or adjust it. Admin was notified with the exact "
            "reason." % (e.text("warn"),
                         esc(type(exc).__name__), avail, where),
            fit_rows([
                e.button("stock", "Retry %d" % qty,
                         "qty:%s:%s:%d%s" % (product,
                                             country or "ANY",
                                             qty, suffix),
                         "success"),
                e.button("stock", "Adjust Quantity",
                         "country:%s:%s%s" % (product,
                                              country or "ANY",
                                              suffix)),
                e.button("back", "Back", "home")], 2))
        return
    finally:
        with precheck_lock:
            precheck_active.discard(uid)
    if result["ok"]:
        text, rows = coin_screen(result["order"])
        reporter.finish(
            "%s <b>%d/%d accounts checked alive</b> 🚀\n\n%s"
            % (e.text("done"), result["alive"], qty, text), rows)
        return
    alive, min_qty = result["alive"], result["min_qty"]
    lines = [
        "%s <b>Only %d alive %s accounts available</b> "
        "(you asked %d)" % (e.text("warn"), alive, where, qty),
        "Checked rocket-fast before payment — dead ones were "
        "removed and replaced until stock ran out."
        + (" %d account(s) stayed unconfirmed after retries "
           "(service throttling) and were kept in stock, not "
           "counted alive or dead."
           % result["counts"].get("rate_limited", 0)
           if result["counts"].get("rate_limited") else ""),
        "<b>No payment invoice was issued</b> — nothing to pay.",
    ]
    buttons = []
    if alive >= min_qty:
        lines.append("You can order the <b>%d alive</b> accounts "
                     "now:" % alive)
        buttons.append(e.button(
            "stock", "Order %d alive — %s"
            % (alive, usd(shop.price_cents(product, alive,
                                           plan))),
            "qty:%s:%s:%d%s" % (product, country or "ANY",
                                alive, suffix),
            "success"))
    else:
        lines.append("That is below the <b>%d minimum</b>, so no "
                     "order can be placed for %s right now."
                     % (min_qty, where))
    buttons.append(e.button("stock", "Adjust Quantity",
                            "country:%s:%s%s"
                            % (product, country or "ANY",
                               suffix)))
    buttons.append(e.button("country", "Choose Country",
                            "buy:%s" % product))
    if country:
        buttons.append(e.button("country", "Any Country",
                                "country:%s:ANY%s"
                                % (product, suffix)))
    buttons.append(e.button("back", "Back", "home"))
    reporter.finish("\n".join(lines), fit_rows(buttons, 2))


def product_picker_screen(action, page=0):
    """Admin product picker (add/price/minqty/notes/warranty),
    8 products/page, one full-width row each."""
    e = emoji()
    verb = {"add": "Add stock to", "price": "Set price for",
            "minqty": "Set min qty for",
            "notes": "Edit notes for",
            "warranty": "Edit warranty for"}[action]
    all_keys = sorted_product_keys()
    keys, page, pages = page_slice(all_keys, page, 8)
    rows = [[{"text": "%s %s (%d)%s" % (
                  stock_dot(store.available_count(k)),
                  products.get(k)["short"],
                  store.available_count(k),
                  " 🚫" if store.is_hidden(k) else ""),
              "callback_data": "adm:%s:%s" % (action, k),
              "style": stock_style(store.available_count(k))}]
            for k in keys]
    rows += page_nav("adm:pick:%s" % action, page, pages)
    rows.append([e.button("back", "Back", "admin")])
    text = ("%s %s which product?%s"
            % (e.text("admin"), verb,
               page_line(page, pages, len(all_keys),
                         "products")))
    return text, rows


def handle_admin(uid, chat_id, message_id, action):
    e = emoji()
    if action.startswith("panel:"):
        try:
            page = int(action[6:])
        except ValueError:
            page = 0
        text, rows = admin_screen(page)
        edit(chat_id, message_id, text, rows)
    elif action == "hide" or action.startswith("hide:"):
        try:
            page = int(action[5:]) if action.startswith(
                "hide:") else 0
        except ValueError:
            page = 0
        text, rows = hide_screen(page)
        edit(chat_id, message_id, text, rows)
    elif action.startswith("pick:"):
        parts = action.split(":")
        pick_action = parts[1] if len(parts) > 1 else ""
        if pick_action not in ("add", "price", "minqty",
                               "notes", "warranty"):
            return
        try:
            page = int(parts[2]) if len(parts) > 2 else 0
        except ValueError:
            page = 0
        text, rows = product_picker_screen(pick_action, page)
        edit(chat_id, message_id, text, rows)
    elif action == "users" or action.startswith("users:"):
        page = int(action.split(":")[1]) if ":" in action else 0
        text, rows = users_screen(page)
        edit(chat_id, message_id, text, rows)
    elif action == "usersearch":
        with state_lock:
            state[uid] = ("usersearch", {})
        send(chat_id, "%s Send a user <b>ID</b> or <b>@username</b> "
                      "to search:" % e.text("search"))
    elif action.startswith("user:"):
        text, rows = user_card(int(action[5:]))
        edit(chat_id, message_id, text, rows)
    elif action.startswith(("baladd:", "balremove:", "balset:")):
        mode, target = action.split(":", 1)
        verb = {"baladd": "Add to", "balremove": "Remove from",
                "balset": "Set"}[mode]
        with state_lock:
            state[uid] = (mode, {"target": int(target)})
        send(chat_id,
             "%s %s balance of user <code>%s</code> "
             "(current %s).\nSend amount in USD, optionally with "
             "a reason — e.g. <code>5 welcome bonus</code>:"
             % (e.text("wallet"), verb, target,
                usd(store.balance_of(int(target)))))
    elif action.startswith("balhist:"):
        parts = action.split(":")
        target = int(parts[1])
        try:
            page = int(parts[2]) if len(parts) > 2 else 0
        except ValueError:
            page = 0
        text, rows = balance_history_screen(target, page)
        edit(chat_id, message_id, text, rows)
    elif action.startswith("ban:"):
        target = int(action[4:])
        with state_lock:
            state[uid] = ("banreason", {"target": target})
        send(chat_id, "%s Ban user <code>%d</code>? Send a reason, "
                      "or <code>-</code> for no reason. They will "
                      "not be able to buy/checkout."
             % (e.text("ban"), target))
    elif action.startswith("unban:"):
        target = int(action[6:])
        store.set_banned(target, False, admin_id=uid)
        send(target, "%s You have been <b>unbanned</b> — "
                     "welcome back!" % e.text("unban"))
        text, rows = user_card(target)
        edit(chat_id, message_id,
             "%s User <code>%d</code> unbanned.\n\n%s"
             % (e.text("unban"), target, text), rows)
    elif action.startswith("deluser:"):
        target = int(action[8:])
        edit(chat_id, message_id,
             "%s <b>Delete user <code>%d</code>?</b>\n"
             "Soft-delete: anonymized + removed from user lists. "
             "Orders, payments and audit are preserved; balance "
             "is kept if they return."
             % (e.text("trash"), target),
             fit_rows([
                 e.button("trash", "Yes, Delete",
                          "adm:deluser2:%d" % target, "danger"),
                 e.button("back", "Cancel",
                          "adm:user:%d" % target)], 2))
    elif action.startswith("deluser2:"):
        target = int(action[9:])
        if target != ADMIN and store.delete_user(target,
                                                 admin_id=uid):
            send(chat_id, "%s User <code>%d</code> deleted "
                          "(soft-delete, history preserved)."
                 % (e.text("trash"), target))
        text, rows = users_screen()
        send(chat_id, text, rows)
    elif action == "broadcast":
        with state_lock:
            state[uid] = ("broadcast", {})
        send(chat_id,
             "%s Send the <b>broadcast message</b> for all %d "
             "users (HTML allowed). You will confirm before it "
             "sends." % (e.text("broadcast"),
                         len(store.broadcast_recipients())))
    elif action == "broadcast2":
        with state_lock:
            mode, data = state.pop(uid, (None, {}))
        if mode != "broadcast_confirm":
            return
        threading.Thread(
            target=run_broadcast,
            args=(chat_id, message_id, data["text"]),
            daemon=True).start()
    elif action == "orders" or action.startswith("orders:"):
        page = int(action.split(":")[1]) if ":" in action else 0
        text, rows = orders_admin_screen(page)
        edit(chat_id, message_id, text, rows)
    elif action.startswith("order:"):
        text, rows = order_card(int(action[6:]))
        edit(chat_id, message_id, text, rows)
    elif action.startswith("odeliver:"):
        oid = int(action[9:])
        edit(chat_id, message_id,
             "%s <b>Deliver order #%d manually?</b> No payment "
             "will be taken; accounts are re-checked live and "
             "dead ones replaced." % (e.text("deliver"), oid),
             fit_rows([
                 e.button("deliver", "Yes, Deliver",
                          "adm:odeliver2:%d" % oid, "success"),
                 e.button("back", "Cancel",
                          "adm:order:%d" % oid)], 2))
    elif action.startswith("odeliver2:"):
        oid = int(action[10:])
        order = store.get_order(oid)
        if not order:
            return
        with order_lock(oid):
            if not store.mark_paid_manual(oid, admin_id=uid):
                send(chat_id, "%s Order #%d is not pending."
                     % (e.text("warn"), oid))
                return
            reporter = ProgressReporter(
                chat_id, order["product"],
                title="Preparing delivery")
            delivery = shop.deliver(oid, progress_cb=reporter)
            reporter.finish(
                "%s Manual delivery #%d: %d/%d delivered."
                % (e.text("done"), oid, delivery["delivered"],
                   delivery["qty"]))
            deliver_to_buyer(store.get_order(oid), delivery)
    elif action.startswith("orefund:"):
        oid = int(action[8:])
        order = store.get_order(oid)
        if not order:
            return
        edit(chat_id, message_id,
             "%s <b>Refund order #%d</b> (%s) to buyer "
             "<code>%d</code> balance? Reserved accounts are "
             "released; already-delivered accounts stay sold."
             % (e.text("refund"), oid, usd(order["usd_cents"]),
                order["buyer_id"]),
             fit_rows([
                 e.button("refund", "Yes, Refund",
                          "adm:orefund2:%d" % oid, "danger"),
                 e.button("back", "Cancel",
                          "adm:order:%d" % oid)], 2))
    elif action.startswith("orefund2:"):
        oid = int(action[9:])
        order = store.get_order(oid)
        with order_lock(oid):
            credit = store.refund_order_to_balance(
                oid, admin_id=uid)
        if credit is None:
            send(chat_id, "%s Order #%d cannot be refunded."
                 % (e.text("warn"), oid))
            return
        notify_admin_purchase("refund", store.get_order(oid),
                              credit_cents=credit, by="admin")
        send(order["buyer_id"],
             "%s <b>Refund:</b> %s added to your balance for "
             "order #%d. New balance: %s"
             % (e.text("refund"), usd(credit), oid,
                usd(store.balance_of(order["buyer_id"]))))
        text, rows = order_card(oid)
        edit(chat_id, message_id,
             "%s Refunded %s to buyer balance.\n\n%s"
             % (e.text("refund"), usd(credit), text), rows)
    elif action.startswith("ocancel:"):
        oid = int(action[8:])
        with order_lock(oid):
            done = store.cancel_order(oid)
        if done:
            store.audit(uid, "cancel_order", oid, "")
            order = store.get_order(oid)
            notify_admin_purchase("cancelled", order, by="admin")
            send(order["buyer_id"],
                 "%s Order #%d was cancelled by admin — any held "
                 "balance was refunded."
                 % (e.text("cancel"), oid))
        text, rows = order_card(oid)
        edit(chat_id, message_id, text, rows)
    elif action == "stats" or action.startswith("stats:"):
        try:
            page = int(action[6:]) if action.startswith(
                "stats:") else 0
        except ValueError:
            page = 0
        text, rows = stats_screen(page)
        edit(chat_id, message_id, text, rows)
    elif action == "stock" or action.startswith("stock:"):
        try:
            page = int(action[6:]) if action.startswith(
                "stock:") else 0
        except ValueError:
            page = 0
        text, rows = stock_admin_screen(page)
        edit(chat_id, message_id, text, rows)
    elif action.startswith("export:"):
        product = action[7:]
        if product not in products.PRODUCTS:
            return
        from capture_line import capture_line, render_hits_file
        rows_ = store.export_stock(product)
        lines = []
        for r in rows_:
            try:
                cap = json.loads(r["capture_json"] or "{}")
            except ValueError:
                cap = {}
            lines.append(capture_line(r["email"], r["password"],
                                      cap))
        store.audit(uid, "export_stock", product,
                    "%d accounts" % len(lines))
        try:
            send_file(chat_id, "%s_stock_export.txt" % product,
                      render_hits_file(0, lines, len(lines),
                                       products.get(product)
                                       ["name"]),
                      "%s <b>%s stock export</b> — %d available "
                      "accounts, one pipe line each."
                      % (e.text("export"),
                         products.get(product)["name"],
                         len(lines)))
        except Exception:
            send(chat_id, "%s Export failed."
                 % e.text("warn"))
    elif action == "purgedead":
        n = store.purge_dead()
        store.audit(uid, "purge_dead", "", "%d removed" % n)
        text, rows = stock_admin_screen()
        edit(chat_id, message_id,
             "%s Removed <b>%d</b> dead accounts.\n\n%s"
             % (e.text("trash"), n, text), rows)
    elif action == "audit" or action.startswith("audit:"):
        try:
            page = int(action[6:]) if action.startswith(
                "audit:") else 0
        except ValueError:
            page = 0
        text, rows = audit_screen(page)
        edit(chat_id, message_id, text, rows)
    elif action in ("add", "price", "minqty", "notes",
                    "warranty"):
        text, rows = product_picker_screen(action, 0)
        edit(chat_id, message_id, text, rows)
    elif action.startswith("add:"):
        product = action[4:]
        if not checker.checker_available(product):
            send(chat_id, "%s %s checker module not loaded yet — "
                          "stock intake opens once it lands."
                 % (e.text("warn"), products.get(product)["name"]))
            return
        with state_lock:
            state[uid] = ("addstock", {"product": product})
        send(chat_id, "%s Send <b>%s</b> stock as a <b>.txt file</b> "
                      "or paste mail:pass lines. Auto-check fast: "
                      "Premium/active only is kept."
             % (e.text("add"), products.get(product)["name"]))
    elif action.startswith("sprice:"):
        plan = action[7:]
        if plan not in products.STEAM_PLAN_SETTING_KEYS:
            return
        label = ("🎯 Specific game" if plan == "game"
                 else products.steam_plan_label(plan))
        with state_lock:
            state[uid] = ("setsteamprice", {"plan": plan})
        send(chat_id, "%s <b>Steam %s</b> price per account in "
                      "USD (now %s, e.g. <code>0.03</code>):"
             % (e.text("price"), esc(label),
                usd(store.steam_plan_price_cents(plan))))
    elif action.startswith("price:"):
        product = action[6:]
        if product == "steam":
            # Steam prices are per plan (Mohamad 2026-12-15)
            buttons = [{"text": "%s · %s" % (
                            products.steam_plan_label(code),
                            usd(store.steam_plan_price_cents(
                                code))),
                        "callback_data": "adm:sprice:%s" % code}
                       for code in products.STEAM_PLANS]
            buttons.append({
                "text": "🎯 Specific game · %s"
                        % usd(store.steam_plan_price_cents(
                            "game")),
                "callback_data": "adm:sprice:game"})
            rows = fit_rows(buttons, 2)
            rows.append([e.button("back", "Back", "admin")])
            edit(chat_id, message_id,
                 "%s Set price for which <b>Steam plan</b>?"
                 % e.text("price"), rows)
            return
        with state_lock:
            state[uid] = ("setprice", {"product": product})
        send(chat_id, "%s <b>%s</b> price per %d accounts in USD "
                      "(e.g. <code>5</code>):"
             % (e.text("price"), products.get(product)["name"],
                products.get(product)["bundle_qty"]))
    elif action.startswith("toggle:"):
        product = action[7:]
        if product not in products.PRODUCTS:
            return
        hidden = store.set_hidden(
            product, not store.is_hidden(product))
        store.audit(uid, "hide_product" if hidden else
                    "show_product", product, "")
        cfg = products.get(product)
        if hidden:
            send(chat_id,
                 "%s <b>%s hidden</b> 🚫 — invisible to buyers "
                 "everywhere (menu, pricing, buy/country). Stock "
                 "and existing orders are preserved."
                 % (e.text("hide"), cfg["name"]))
        else:
            send(chat_id,
                 "%s <b>%s shown</b> — visible to buyers again."
                 % (e.text("show"), cfg["name"]))
        # Land back on the Hide/Show page holding this product
        # (not the old giant admin message).
        page = sorted_product_keys().index(product) // 8
        text, rows = hide_screen(page)
        send(chat_id, text, rows)
    elif action.startswith("notes:"):
        product = action[6:]
        if product not in products.PRODUCTS:
            return
        with state_lock:
            state[uid] = ("editnotes", {"product": product})
        send(chat_id,
             "%s <b>%s — Notes / Hints</b>\nCurrent:\n%s\n\n"
             "Send the new notes text (max 600 characters, shown "
             "on the product + payment screens), or send "
             "<code>reset</code> for the default."
             % (e.text("note"), products.get(product)["name"],
                esc(store.product_notes(product))))
    elif action.startswith("warranty:"):
        product = action[9:]
        if product not in products.PRODUCTS:
            return
        with state_lock:
            state[uid] = ("editwarranty", {"product": product})
        send(chat_id,
             "%s <b>%s — Warranty</b>\nCurrent: %s\n\n"
             "Send the new warranty line (max 120 characters, "
             "shown in the product info table), or send "
             "<code>reset</code> for the default."
             % (e.text("shield"),
                products.get(product)["name"],
                esc(store.product_warranty(product))))
    elif action.startswith("minqty:"):
        product = action[7:]
        with state_lock:
            state[uid] = ("setminqty", {"product": product})
        send(chat_id, "%s <b>%s</b> minimum quantity per order:"
             % (e.text("stock"), products.get(product)["name"]))
    elif action == "addr":
        buttons = [e.button("wallet", payments.COINS[c]["label"],
                            "adm:setaddr:%s" % c)
                   for c in payments.COINS]
        buttons.append(e.button("back", "Back", "admin"))
        edit(chat_id, message_id, "%s Set which address?"
             % e.text("wallet"), fit_rows(buttons, 2))
    elif action.startswith("setaddr:"):
        coin = action[8:]
        with state_lock:
            state[uid] = ("setaddr", {"coin": coin})
        send(chat_id, "%s Paste your <b>%s</b> address (send "
                      "<code>clear</code> to remove):"
             % (e.text("wallet"),
                esc(payments.COINS[coin]["label"])))
    elif action == "recheck":
        send(chat_id, "%s Auto-checking <b>all stock</b> now…"
             % e.text("loading"))
        threading.Thread(target=run_stock_recheck,
                         kwargs={"manual": True},
                         daemon=True).start()
    elif action == "recheckhrs":
        cur = str(recheck_interval_min())
        nxt = {"15": "30", "30": "60", "60": "360",
               "360": "720", "720": "1440", "1440": "0",
               "0": "15"}.get(cur, "15")
        store.set_setting("stock_recheck_min", nxt)
        store.audit(uid, "stock_recheck_min", "", nxt)
        send(chat_id, "%s Auto stock check every <b>%s</b> "
                      "in the background."
             % (e.text("clock"), recheck_label(int(nxt))))
        text, rows = admin_screen()
        send(chat_id, text, rows)
    elif action == "precheckfresh":
        cur = store.get_setting("precheck_fresh_min", "30")
        nxt = {"0": "5", "5": "15", "15": "30", "30": "60",
               "60": "0"}.get(cur, "30")
        store.set_setting("precheck_fresh_min", nxt)
        store.audit(uid, "precheck_fresh_min", "", nxt)
        send(chat_id,
             "%s Pre-payment check freshness: <b>%s</b>.\n"
             "Accounts checked within this window are confirmed "
             "from cache before payment; older ones are "
             "rocket-checked live. 0 = always check live."
             % (e.text("rocket"),
                "always live" if nxt == "0" else nxt + " min"))
        text, rows = admin_screen()
        send(chat_id, text, rows)
    elif action == "belowmin":
        new = "0" if store.allow_below_min_low_stock() else "1"
        store.set_setting("allow_below_min_low_stock", new)
        store.audit(uid, "allow_below_min_low_stock", "", new)
        send(chat_id,
             "%s Below-minimum low-stock sales: <b>%s</b>.%s"
             % (e.text("stock"), "ON" if new == "1" else "OFF",
                " When stock is below a product minimum, buyers "
                "can order small smart quantities (1/3/5/7/10) "
                "at the per-account rate."
                if new == "1" else
                " Product minimums are enforced strictly again."))
        text, rows = admin_screen()
        send(chat_id, text, rows)
    elif action == "emoji":
        mode = store.get_setting("emoji_mode", "unicode")
        new = "custom" if mode == "unicode" else "unicode"
        store.set_setting("emoji_mode", new)
        store.audit(uid, "emoji_mode", "", new)
        send(chat_id,
             "%s Emoji mode: <b>%s</b>.\nCustom emoji render only if "
             "your account has Telegram Premium or the bot bought a "
             "Fragment username; otherwise Telegram drops them and "
             "Unicode shows. Set IDs with "
             "<code>/setemoji buy 123456789</code>."
             % (e.text("star"), new))
        text, rows = admin_screen()
        send(chat_id, text, rows)


def progress_bar(done, total, width=16):
    if total <= 0:
        return "░" * width
    filled = int(width * done / total)
    return "▓" * filled + "░" * (width - filled)


def intake_category_lines(product, accounts, entries,
                            category):
    """Pipe lines for one intake category (free/on_hold/
    expired): only entries classifying as that category,
    horizontal pipe capture, hide-missing."""
    passwords = {email.lower(): password
                 for email, password in (accounts or [])}
    lines, seen = [], set()
    for acc in entries or []:
        email = (acc or {}).get("email") or ""
        cap = (acc or {}).get("capture") or {}
        if not email or email.lower() in seen:
            continue
        # Entries were already categorized by shop.add_stock;
        # trust that, except premium-active must never leak
        # into a non-hit file.
        if classify_capture(cap) == "hit":
            continue
        seen.add(email.lower())
        lines.append(capture_line(
            email, passwords.get(email.lower(), ""), cap,
            category=category))
    return lines


def intake_free_lines(product, accounts, free):
    """Pipe lines for FREE intake accounts (not stocked;
    expired/on-hold go to their own files)."""
    return intake_category_lines(product, accounts, free,
                                 "free")


_CATEGORY_FILES = {
    "free": ("free", "🆓", "FREE"),
    "on_hold": ("onhold", "⏸️", "ON-HOLD"),
    "expired": ("expired", "⌛", "EXPIRED"),
    "problem": ("problem", "⛔", "PROBLEM"),
}


def send_intake_category_file(chat_id, product, accounts,
                              entries, counts, category):
    """After Add Stock: admin file for one non-hit category
    (free/on-hold/expired), separate from hits; never stocked.
    Zero in category: no file. Never raises."""
    cfg = products.get(product)
    counts = counts or {}
    slug_part, icon, label = _CATEGORY_FILES[category]
    try:
        lines = intake_category_lines(product, accounts,
                                      entries, category)
    except Exception as exc:
        log_error("intake %s file render" % category, exc,
                  notify=False)
        lines = []
    if not lines:
        if entries:
            send(chat_id,
                 "⚠️ <b>%s intake %s file</b> could not be "
                 "built for %d account(s) — counts in the "
                 "summary are final."
                 % (esc(cfg["name"]), label, len(entries)))
        return None
    slug = "".join(c for c in cfg.get("short", product).lower()
                   if c.isalnum()) or product
    filename = "%s_%s_%d_%s.txt" % (
        slug, slug_part, len(lines),
        time.strftime("%Y%m%d_%H%M%S"))
    try:
        send_file(
            chat_id, filename,
            render_category_file(category, lines, cfg["name"]),
            "%s <b>%s intake %s</b> — %d account(s), one pipe "
            "line each.\n💎 Premium kept: <b>%d</b> · "
            "🟡 Free: %d · ⏸️ On-Hold: %d · ⌛ Expired: %d · "
            "🔴 Bad: %d · ♻️ Duplicates: %d"
            % (icon, esc(cfg["name"]), label, len(lines),
               counts.get("premium", 0), counts.get("free", 0),
               counts.get("on_hold", 0),
               counts.get("expired", 0),
               counts.get("failed", 0),
               counts.get("duplicate", 0)))
    except Exception as exc:
        log_error("intake %s file send" % category, exc,
                  notify=False)
        send(chat_id,
             "⚠️ <b>%s intake %s file</b> (%s) could not be "
             "sent after retries — %d account(s) counted in "
             "the summary."
             % (esc(cfg["name"]), label, filename,
                len(lines)))
        return None
    return filename


def send_intake_free_file(chat_id, product, accounts, free,
                          counts):
    return send_intake_category_file(
        chat_id, product, accounts, free, counts, "free")


def send_intake_on_hold_file(chat_id, product, accounts,
                             on_hold, counts):
    return send_intake_category_file(
        chat_id, product, accounts, on_hold, counts, "on_hold")


def send_intake_expired_file(chat_id, product, accounts,
                             expired, counts):
    return send_intake_category_file(
        chat_id, product, accounts, expired, counts, "expired")


def send_intake_problem_file(chat_id, product, accounts,
                             problem, counts):
    return send_intake_category_file(
        chat_id, product, accounts, problem, counts, "problem")


def intake_hits_lines(product, accounts, hits):
    """Horizontal pipe lines for the premium hits an intake kept
    (mail:pass | flag country | plan | expiry | payment ...).
    Passwords come from the submitted batch, falling back to the
    stock row; free/dead never appear (hits are premium-only)."""
    passwords = {email.lower(): password
                 for email, password in (accounts or [])}
    lines, seen = [], set()
    for hit in hits or []:
        email = (hit or {}).get("email") or ""
        cap = (hit or {}).get("capture") or {}
        if not email or email.lower() in seen:
            continue
        if cap and classify_capture(cap) != "hit":
            continue
        seen.add(email.lower())
        password = passwords.get(email.lower(), "")
        if not password:
            for row in store.export_stock(product):
                if row["email"].lower() == email.lower():
                    password = row["password"]
                    if not cap:
                        try:
                            cap = json.loads(
                                row["capture_json"] or "{}")
                        except ValueError:
                            cap = {}
                    break
        lines.append(capture_line(email, password, cap))
    if not lines and hits:
        # Capture re-classification must never swallow the
        # whole hits file: shop already stocked these.
        seen = set()
        for hit in hits:
            email = (hit or {}).get("email") or ""
            if not email or email.lower() in seen:
                continue
            seen.add(email.lower())
            lines.append(capture_line(
                email,
                passwords.get(email.lower(), ""),
                (hit or {}).get("capture") or {}))
    return lines


def send_intake_hits_file(chat_id, product, accounts, hits, counts):
    """After Add Stock intake (fresh or resumed) send the admin
    the hits .txt — one horizontal pipe line per premium kept.
    Zero hits: counts-only message, no empty file. Never raises:
    a failed upload must not break the completed intake."""
    cfg = products.get(product)
    counts = counts or {}
    try:
        lines = intake_hits_lines(product, accounts, hits)
    except Exception:
        lines = []
    summary = ("💎 Premium kept: <b>%d</b> · 🟡 Free: %d · "
               "⏸️ On-Hold: %d · ⌛ Expired: %d · "
               "🔴 Bad: %d · ♻️ Duplicates: %d · "
               "📦 Available now: <b>%d</b>"
               % (len(lines), counts.get("free", 0),
                  counts.get("on_hold", 0),
                  counts.get("expired", 0),
                  counts.get("failed", 0),
                  counts.get("duplicate", 0),
                  store.available_count(product)))
    if not lines:
        send(chat_id, "📄 <b>%s intake hits</b> — no premium "
                      "hits this batch, no file.\n%s"
             % (esc(cfg["name"]), summary))
        return None
    slug = "".join(c for c in cfg.get("short", product).lower()
                   if c.isalnum()) or product
    filename = "%s_hits_%d_%s.txt" % (
        slug, len(lines), time.strftime("%Y%m%d_%H%M%S"))
    try:
        send_file(chat_id, filename,
                  render_hits_file(0, lines, len(lines),
                                   cfg["name"]),
                  "📄 <b>%s intake hits</b> — %d premium "
                  "account(s), one pipe line each.\n%s"
                  % (esc(cfg["name"]), len(lines), summary))
    except Exception:
        send(chat_id, "⚠️ <b>%s intake hits file</b> could not "
                      "be sent — hits are safe in stock, use "
                      "Admin Panel → Stock → Export.\n%s"
             % (esc(cfg["name"]), summary))
        return None
    return filename


def send_intake_zip_file(chat_id, product, accounts, reporter,
                         counts):
    """Combined ZIP of the batch: hits/free/on-hold/expired/
    problem .txt each in its own folder entry. Sent after the
    individual files so one dead upload never loses all."""
    cfg = products.get(product)
    groups = (
        ("hits", intake_hits_lines(product, accounts,
                                   reporter.hits)),
        ("free", intake_category_lines(
            product, accounts,
            reporter.free or counts.get("free_accounts") or [],
            "free")),
        ("on_hold", intake_category_lines(
            product, accounts,
            reporter.on_hold
            or counts.get("on_hold_accounts") or [],
            "on_hold")),
        ("expired", intake_category_lines(
            product, accounts,
            reporter.expired
            or counts.get("expired_accounts") or [],
            "expired")),
        ("problem", intake_category_lines(
            product, accounts,
            reporter.problem
            or counts.get("problem_accounts") or [],
            "problem")),
    )
    if not any(lines for _name, lines in groups):
        return None
    slug = "".join(c for c in cfg.get("short", product).lower()
                   if c.isalnum()) or product
    stamp = time.strftime("%Y%m%d_%H%M%S")
    filename = "%s_intake_%s.zip" % (slug, stamp)
    try:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w",
                             zipfile.ZIP_DEFLATED) as zf:
            for name, lines in groups:
                if lines:
                    zf.writestr(
                        "%s/%s_%s_%d.txt"
                        % (name, slug, name, len(lines)),
                        "\n".join(lines) + "\n")
        send_document_bytes(
            chat_id, filename, buf.getvalue(),
            "📦 <b>%s intake ZIP</b> — hits/free/on-hold/"
            "expired/problem files inside."
            % esc(cfg["name"]))
    except Exception as exc:
        log_error("intake zip send", exc, notify=False)
        send(chat_id,
             "⚠️ <b>%s intake ZIP</b> (%s) could not be sent "
             "after retries — individual files above are "
             "the same contents." % (esc(cfg["name"]),
                                     filename))
        return None
    return filename


def add_stock_flow(chat_id, product, text=None, job=None):
    """Stock intake. Fresh: parse + persist job first, then check.
    Resume (job given, after restart/reboot): continue the saved
    batch automatically — no /resume command, no rechecking done
    accounts, hits already in stock are kept."""
    if product not in products.PRODUCTS:
        # Removed product: keep any saved job untouched in the DB,
        # never crash/resume it.
        print("intake skipped: unknown product %r" % product,
              flush=True)
        return
    e = emoji()
    cfg = products.get(product)
    if not checker.checker_available(product):
        # Refuse honestly instead of discarding stock: a fresh
        # batch is not even saved as checked; a saved batch stays
        # saved (not finished) and auto-resumes after restart
        # once the checker lands.
        send(chat_id, "%s %s checker module not loaded yet — "
                      "stock was <b>not</b> checked or discarded. "
                      "Intake opens once it lands."
             % (e.text("warn"), cfg["name"]))
        return
    if job is not None:
        accounts = job["accounts"]
        job_id = job["id"]
        resume = {"done": job["done"], "counts": job["counts"],
                  "hits": job["hits"],
                  "free": job.get("free") or [],
                  "on_hold": job.get("on_hold") or [],
                  "expired": job.get("expired") or [],
                  "problem": job.get("problem") or []}
        done_n = (job["counts"] or {}).get("checked", 0)
        send(chat_id,
             "🔄 <b>Resumed %s stock check</b> automatically — "
             "continuing from <b>%d</b> checked, "
             "nothing lost, no rechecking. 🚀"
             % (cfg["name"], done_n))
    else:
        accounts = checker.parse_accounts(text, product)
        if not accounts:
            send(chat_id, "%s No %s lines found."
                 % (e.text("warn"),
                    "user:pass" if product == "steam"
                    else "mail:pass"))
            return
        job_id = store.create_intake(product, chat_id, accounts)
        resume = None
    with intake_lock:
        if job_id in intake_active_jobs:
            return  # same saved batch already checking
        intake_active_jobs.add(job_id)
    intake_started()
    stop_event = threading.Event()
    with intake_lock:
        intake_stop_events[job_id] = stop_event
    reporter = ProgressReporter(
        chat_id, product, initial_total=len(accounts),
        rows=[[{"text": "🛑 Stop",
                "callback_data": "intake_stop:%s" % job_id}]])
    if resume and resume["hits"]:
        reporter.hits = list(resume["hits"])
    if resume and resume.get("free"):
        reporter.free = list(resume["free"])
    if resume and resume.get("on_hold"):
        reporter.on_hold = list(resume["on_hold"])
    if resume and resume.get("expired"):
        reporter.expired = list(resume["expired"])
    if resume and resume.get("problem"):
        reporter.problem = list(resume["problem"])
    started = time.time()
    if resume and (resume.get("counts") or {}).get("stopped"):
        # Restart landed after Stop but before the partial
        # files were sent (job not finished yet): do NOT
        # recheck the rest — go straight to summary + files.
        counts = dict(resume["counts"])
        counts["free_accounts"] = list(resume.get("free") or [])
        counts["on_hold_accounts"] = list(
            resume.get("on_hold") or [])
        counts["expired_accounts"] = list(
            resume.get("expired") or [])
        counts["problem_accounts"] = list(
            resume.get("problem") or [])
        intake_finished()
        with intake_lock:
            intake_active_jobs.discard(job_id)
            if intake_stop_events.get(job_id) is stop_event:
                intake_stop_events.pop(job_id, None)
    else:
        try:
          counts = shop.add_stock(product, accounts,
                                  progress_cb=reporter,
                                  job_id=job_id, resume=resume,
                                  stop_event=stop_event)
        except Exception as exc:
          log_error("add_stock %s" % product, exc)
          schedule_intake_retry(job_id, chat_id, product,
                                delay_s=120)
          send(chat_id,
               "⚠️ <b>%s check hiccuped</b> — batch is saved, "
               "nothing lost or discarded, and it "
               "<b>auto-retries by itself in 2 minutes</b>. "
               "No restart needed." % cfg["name"])
          return
        finally:
          intake_finished()
          with intake_lock:
              intake_active_jobs.discard(job_id)
              if intake_stop_events.get(job_id) is stop_event:
                  intake_stop_events.pop(job_id, None)
    if counts.get("blocked"):
        # Still blocked after every automatic cooldown cycle
        # (or checker module missing): batch stays saved,
        # unchecked accounts NOT discarded, and it retries by
        # itself in 10 minutes — no restart needed (a restart
        # also auto-resumes it on startup).
        remaining = len(accounts) - counts.get("checked", 0) \
            - counts.get("duplicate", 0)
        schedule_intake_retry(job_id, chat_id, product)
        send(chat_id,
             "%s <b>%s checker blocked (%s)</b> after %d "
             "automatic cooldown(s). %d account(s) checked, "
             "%d premium kept, <b>%d not checked and NOT "
             "discarded</b>: the batch is saved and "
             "<b>auto-retries by itself in 10 minutes</b> — "
             "no restart needed. No captcha/bypass is used."
             % (e.text("warn"), cfg["name"],
                esc(counts["blocked"]),
                counts.get("cooldown_cycles", 0),
                counts.get("checked", 0),
                counts.get("premium", 0), max(0, remaining)),
             fit_rows([
                 e.button("admin", "Admin Panel", "admin"),
                 e.button("home", "Main Menu", "home")], 2))
        return
    duration = time.time() - started
    summary = progress_ui.summary_card(
        cfg["name"], e.text(cfg["icon"]), counts,
        submitted=len(accounts), duration=duration,
        available=store.available_count(product),
        by_country=store.stock_by_country(product),
        recent_hits=reporter.hits, all_hits=reporter.hits)
    if counts.get("stopped"):
        summary = ("🛑 <b>Stopped by you</b> — %d checked, "
                   "partial results below, job cleared.\n"
                   % counts.get("checked", 0) + summary)
    elif job is not None:
        summary = ("✅ <b>Resumed batch completed</b> by itself\n"
                   + summary)
    rows = fit_rows([
        e.button("admin", "Admin Panel", "admin"),
        e.button("home", "Main Menu", "home")], 2)
    reporter.finish(summary, rows)
    # Admin always gets the hits file for the batch just kept
    # (fresh intake and auto-resumed batch alike).
    send_intake_hits_file(chat_id, product, accounts,
                          reporter.hits, counts)
    send_intake_free_file(
        chat_id, product, accounts,
        reporter.free or counts.get("free_accounts") or [],
        counts)
    send_intake_on_hold_file(
        chat_id, product, accounts,
        reporter.on_hold
        or counts.get("on_hold_accounts") or [], counts)
    send_intake_expired_file(
        chat_id, product, accounts,
        reporter.expired
        or counts.get("expired_accounts") or [], counts)
    send_intake_problem_file(
        chat_id, product, accounts,
        reporter.problem
        or counts.get("problem_accounts") or [], counts)
    send_intake_zip_file(chat_id, product, accounts, reporter,
                         counts)
    # Job cleared only AFTER summary + every file attempt:
    # a restart in between resumes and re-sends the files
    # instead of losing them (Watchit stop, 2026-12-15).
    store.finish_intake(job_id)


RECHECK_OPTIONS_MIN = (15, 30, 60, 360, 720, 1440, 0)


def recheck_interval_min():
    """Background stock auto-recheck interval in minutes
    (default 15; legacy stock_recheck_hours migrated)."""
    raw = store.get_setting("stock_recheck_min", None)
    if raw is None:
        legacy = store.get_setting("stock_recheck_hours", None)
        if legacy is not None:
            try:
                return int(float(legacy) * 60)
            except (TypeError, ValueError):
                pass
        return 15
    try:
        return int(float(raw))
    except (TypeError, ValueError):
        return 15


def recheck_label(minutes):
    minutes = int(minutes or 0)
    if minutes <= 0:
        return "OFF"
    if minutes < 60:
        return "%dm" % minutes
    return "%gh" % (minutes / 60)


def blocking_intakes():
    """Pending intakes that may legitimately postpone a stock
    recheck. A saved job for a REMOVED product (e.g. Eldorado,
    deleted 2026-12-15) stays in the DB untouched and is skipped
    on resume — it must not block the 15-min auto-check forever
    (that is exactly what silently stopped it: last completed run
    11:52 IST while the scheduler kept deferring every 30s)."""
    try:
        return [j for j in store.pending_intakes()
                if j.get("product") in products.PRODUCTS]
    except Exception:
        return []


def _fmt_ist(ts):
    if not ts:
        return "never"
    try:
        from zoneinfo import ZoneInfo
        import datetime as _dt
        return _dt.datetime.fromtimestamp(
            ts, ZoneInfo("Asia/Jerusalem")).strftime("%H:%M")
    except Exception:
        return time.strftime("%H:%M", time.gmtime(ts + 2 * 3600))


def recheck_status(now=None):
    """Admin-visible auto-check status: interval, last completed
    run, next due run, and the last run's counts."""
    now = time.time() if now is None else now
    minutes = recheck_interval_min()
    try:
        last = float(store.get_setting(
            "last_stock_recheck_ts", "0") or 0)
    except (TypeError, ValueError):
        last = 0
    summary = {}
    try:
        summary = json.loads(store.get_setting(
            "last_stock_recheck_summary", "") or "{}")
    except Exception:
        summary = {}
    nxt = (last + minutes * 60) if (minutes > 0 and last) else None
    return {"interval_min": minutes, "last_ts": last or None,
            "next_ts": nxt, "due_now": bool(
                minutes > 0 and (not last or now >= nxt)),
            "summary": summary}


def recheck_status_line(now=None):
    st = recheck_status(now)
    if st["interval_min"] <= 0:
        return "🕐 Auto-Check: <b>OFF</b>"
    s = st["summary"] or {}
    counts = ""
    if s:
        counts = (" · checked %d · ✅ %d · 💀 %d · 📦 %d"
                  % (s.get("checked", 0), s.get("alive", 0),
                     s.get("removed", 0), s.get("remaining", 0)))
    nxt = ("due now" if st["due_now"]
           else _fmt_ist(st["next_ts"]) + " IST")
    return ("🕐 Auto-Check <b>%s</b> · last <b>%s IST</b> · "
            "next <b>%s</b>%s"
            % (recheck_label(st["interval_min"]),
               _fmt_ist(st["last_ts"]), nxt, counts))


def run_stock_recheck(manual=False):
    """Auto-check ALL available stock per product; dead/free are
    removed, admin notified if anything died. Yields to intake."""
    if not recheck_lock.acquire(blocking=False):
        if manual:
            send(ADMIN, "⏳ Stock check already running.")
        return None
    try:
        return _run_stock_recheck(manual)
    finally:
        recheck_lock.release()


_recheck_blocked_log_ts = [0.0]


def _log_recheck(line):
    try:
        with open(os.path.join(HERE, "recheck.log"), "a") as fh:
            fh.write(line)
    except OSError:
        pass


_RECHECK_ZIP_GROUPS = (
    ("hit", "hits"), ("free", "free"), ("on_hold", "onhold"),
    ("expired", "expired"), ("problem", "problem"),
    ("bad", "bad"), ("twofa", "twofa"),
    ("retrying", "retrying"))


def send_recheck_zip_file(chat_id, result):
    """One named ZIP per product after a stock auto-check
    (Mohamad 2026-12-15: 'hit zip وكل موقع واسمو' — the
    summary alone was not enough). Inside, one category .txt
    per non-empty category: hits (alive premium) / free /
    on-hold / expired / problem / bad / twofa / retrying,
    horizontal pipe lines with full capture. Never raises:
    a failed upload warns by filename and the summary counts
    stay final."""
    product = result["product"]
    cfg = products.get(product)
    by_cat = result.get("accounts_by_category") or {}
    slug = "".join(c for c in cfg.get("short", product).lower()
                   if c.isalnum()) or product
    groups = []
    for category, folder in _RECHECK_ZIP_GROUPS:
        lines = []
        for entry in by_cat.get(category) or []:
            try:
                lines.append(capture_line(
                    entry.get("email", ""),
                    entry.get("password", ""),
                    entry.get("capture") or {},
                    category=None if category == "hit"
                    else category))
            except Exception:
                # Never drop a checked account from its ZIP
                # because capture rendering hiccuped.
                lines.append("%s:%s" % (entry.get("email", ""),
                                        entry.get("password", "")))
        if lines:
            groups.append((category, folder, lines))
    if not groups:
        return None
    stamp = time.strftime("%Y%m%d_%H%M%S")
    filename = "%s_autocheck_%s.zip" % (slug, stamp)
    counts = result.get("counts") or {}
    try:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w",
                             zipfile.ZIP_DEFLATED) as zf:
            for category, folder, lines in groups:
                if category == "hit":
                    body = render_hits_file(
                        0, lines, len(lines), cfg["name"])
                else:
                    body = render_category_file(
                        category, lines, cfg["name"])
                zf.writestr(
                    "%s/%s_%s_%d.txt"
                    % (folder, slug, folder, len(lines)), body)
        send_document_bytes(
            chat_id, filename, buf.getvalue(),
            "📦 <b>%s auto-check ZIP</b> — ✅ alive hits %d · "
            "💀 removed %d · 📦 remaining %d\n"
            "Inside: %s"
            % (esc(cfg["name"]),
               counts.get("alive_premium", 0),
               counts.get("removed", 0),
               result.get("remaining", 0),
               " · ".join("%s %d" % (folder, len(lines))
                          for _c, folder, lines in groups)))
        _log_recheck(
            "%s recheck ZIP sent %s\n"
            % (time.strftime("%Y-%m-%dT%H:%M:%SZ",
                             time.gmtime()), filename))
    except Exception as exc:
        log_error("recheck zip send %s" % product, exc,
                  notify=False)
        send(chat_id,
             "⚠️ <b>%s auto-check ZIP</b> (%s) could not be "
             "sent after retries — counts in the summary are "
             "final, alive hits are safe in stock."
             % (esc(cfg["name"]), filename))
        return None
    return filename


def _run_stock_recheck(manual=False):
    if intake_active() or blocking_intakes():
        if manual:
            send(ADMIN, "⏳ Stock check postponed — intake running.")
        elif time.time() - _recheck_blocked_log_ts[0] >= 900:
            _recheck_blocked_log_ts[0] = time.time()
            _log_recheck(
                "%s recheck BLOCKED intake running\n"
                % time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                time.gmtime()))
        return None
    results = []
    for product in products.keys():
        if not checker.checker_available(product):
            continue
        if not store.available_count(product):
            continue
        # Yield to intake/orders between products too, and
        # stagger products so they never hammer at once. Only
        # before a product that actually has stock — sleeping
        # before every empty product added minutes per cycle.
        if results and not manual:
            if intake_active() or blocking_intakes():
                break
            time.sleep(10)
        try:
            res = shop.recheck_stock(product)
        except Exception as exc:
            log_error("stock recheck %s" % product, exc)
            continue  # other products still rechecked
        results.append(res)
        line = ("%s recheck %s checked=%d alive=%d removed=%d "
                "on_hold=%d expired=%d "
                "kept_unknown=%d remaining=%d\n"
                % (time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                 time.gmtime()),
                   product, res["counts"]["checked"],
                   res["counts"]["alive_premium"],
                   res["counts"]["removed"],
                   res["counts"].get("on_hold", 0),
                   res["counts"].get("expired", 0),
                   res["counts"]["kept_unknown"],
                   res["remaining"]))
        _log_recheck(line)
        # Named ZIP for EVERY product checked, sent right
        # after that product finishes (Mohamad 2026-12-16:
        # 'why not send all files like express and other').
        # Queuing all ZIPs until the end lost them whenever
        # the bot restarted mid-upload; immediate per-product
        # sends survive that and arrive with the summary.
        if res["counts"]["checked"]:
            send_recheck_zip_file(ADMIN, res)
    finished = time.time()
    summary = {
        "ts": finished, "manual": bool(manual),
        "checked": sum(r["counts"]["checked"] for r in results),
        "alive": sum(r["counts"]["alive_premium"]
                     for r in results),
        "removed": sum(r["counts"]["removed"] for r in results),
        "kept_unknown": sum(r["counts"]["kept_unknown"]
                            for r in results),
        "remaining": sum(r["remaining"] for r in results),
        "products": {r["product"]: {
            "checked": r["counts"]["checked"],
            "alive": r["counts"]["alive_premium"],
            "removed": r["counts"]["removed"],
            "remaining": r["remaining"]} for r in results},
    }
    store.set_setting("last_stock_recheck_ts", str(finished))
    store.set_setting("last_stock_recheck_summary",
                      json.dumps(summary))
    # One SUMMARY line per completed run — evidence the 15-min
    # cycle ran even when no product had stock to check.
    _log_recheck(
        "%s recheck SUMMARY checked=%d alive=%d removed=%d "
        "kept_unknown=%d remaining=%d products=%d manual=%d\n"
        % (time.strftime("%Y-%m-%dT%H:%M:%SZ",
                         time.gmtime(finished)),
           summary["checked"], summary["alive"],
           summary["removed"], summary["kept_unknown"],
           summary["remaining"], len(results), bool(manual)))
    dead = [r for r in results if r["counts"]["removed"]]
    if dead or manual:
        e = emoji()
        lines = ["%s <b>Stock auto-check %s</b>"
                 % (e.text("replace"),
                    "complete" if manual else "— dead removed")]
        for r in results:
            cfg = products.get(r["product"])
            lines.append(
                "%s <b>%s</b>: checked %d · ✅ alive %d · "
                "💀 removed <b>%d</b> (⏸️ on-hold %d · "
                "⌛ expired %d · 🟡 free %d · ⛔ problem %d · "
                "🔴 bad %d) · 📦 remaining <b>%d</b>"
                % (e.text(cfg["icon"]), cfg["name"],
                   r["counts"]["checked"],
                   r["counts"]["alive_premium"],
                   r["counts"]["removed"],
                   r["counts"].get("on_hold", 0),
                   r["counts"].get("expired", 0),
                   r["counts"].get("free", 0),
                   r["counts"].get("problem", 0),
                   r["counts"].get("failed", 0),
                   r["remaining"]))
            if r["removed_by_country"]:
                lines.append("   💀 by country: " + " · ".join(
                    "%s %s ×%d" % (flag_emoji(c if len(c) == 2
                                              else "ZZ"), c, n)
                    for c, n in sorted(
                        r["removed_by_country"].items(),
                        key=lambda kv: -kv[1])))
        checked_results = [r for r in results
                           if r["counts"]["checked"]]
        lines.append(
            "📦 <b>%d</b> named ZIPs sent — one per "
            "product checked." % len(checked_results))
        send(ADMIN, "\n".join(lines))
    return results


def stock_recheck_scheduler():
    """Background auto-check every 15m by default (admin:
    15m/30m/1h/6h/12h/24h/off). Silent unless dead removed.
    Last-run persisted; yields to intake; products staggered."""
    while True:
        try:
            minutes = recheck_interval_min()
            if minutes > 0:
                last = float(store.get_setting(
                    "last_stock_recheck_ts", "0") or 0)
                if time.time() - last >= minutes * 60:
                    run_stock_recheck()
        except Exception:
            pass
        time.sleep(30)


def resume_intakes():
    """On startup: auto-resume any intake batch interrupted by a
    restart/reboot. Runs by itself — admin never sends /resume."""
    try:
        jobs = store.pending_intakes()
    except Exception:
        return
    def _resume(job):
        try:
            add_stock_flow(job.get("chat_id") or ADMIN,
                           job["product"], job=job)
        except Exception as exc:
            print("intake resume error: %s" % type(exc).__name__,
                  flush=True)
    # Each interrupted batch resumes in parallel.
    for job in jobs:
        threading.Thread(target=_resume, args=(job,),
                         daemon=True).start()


def download_file(file_id):
    info = api("getFile", file_id=file_id)
    path = info["result"]["file_path"]
    url = "https://api.telegram.org/file/bot%s/%s" % (TOKEN, path)
    return _get_bytes(url).decode("utf-8", "replace")


def handle_message(msg):
    uid = (msg.get("from") or {}).get("id")
    chat_id = (msg.get("chat") or {}).get("id")
    name = (msg.get("from") or {}).get("username") or str(uid)
    text = (msg.get("text") or "").strip()
    e = emoji()
    with state_lock:
        mode, data = state.get(uid, (None, {}))

    if text.split("@")[0].split()[0:1] == ["/src"]:
        with state_lock:
            state.pop(uid, None)
        threading.Thread(target=send_src, args=(chat_id, uid),
                         daemon=True).start()
        return
    if text.startswith("/start") or text.startswith("/menu"):
        with state_lock:
            state.pop(uid, None)
        parts = text.split()
        if len(parts) > 1 and parts[1].startswith("ref_"):
            try:
                store.record_referral(uid, int(parts[1][4:]))
            except (ValueError, TypeError):
                pass
        send_home(chat_id, uid, name)
        return
    # GGSoma persistent reply-keyboard labels
    _menu_map = {
        "🛒 Products": "products", "👤 Profile": "profile",
        "💲 Top up balance": "topup",
        "🧾 My Orders": "orders",
        "🛡️ Bot Policy": "policy", "❓ Help": "help",
    }
    if text in _menu_map:
        with state_lock:
            state.pop(uid, None)
        screen = _menu_map[text]
        fn = {"products": lambda: products_screen(uid),
              "profile": lambda: profile_screen(uid, name),
              "topup": lambda: topup_screen(uid),
              "policy": policy_screen,
              "help": help_screen,
              "orders": lambda: orders_screen(uid)}.get(screen)
        if fn:
            text_out, rows = fn()
            send(chat_id, text_out, rows)
        return
    if mode == "steam_game" and text:
        with state_lock:
            state.pop(uid, None)
        if text.strip().lower() in ("/cancel", "cancel",
                                    "back", "stop"):
            text_out, rows = steam_plan_screen(uid)
        else:
            text_out, rows = steam_games_screen(uid,
                                                query=text)
        send(chat_id, text_out, rows)
        return
    if mode == "search" and text:
        with state_lock:
            state.pop(uid, None)
        text_out, rows = products_screen(uid, query=text)
        send(chat_id, text_out, rows)
        return
    if mode == "topup_amount" and text:
        try:
            cents = int(round(
                float(text.replace("$", "")) * 100))
            if cents <= 0:
                raise ValueError
        except ValueError:
            send(chat_id, "%s Bad amount — send e.g. "
                          "<code>15</code>." % e.text("warn"))
            return
        with state_lock:
            state.pop(uid, None)
        text_out, rows = topup_coin_screen(uid, cents)
        send(chat_id, text_out, rows)
        return
    if uid != ADMIN and store.is_banned(uid):
        send(chat_id, banned_notice(e, uid),
             [[e.button("orders", "My Orders", "orders")]])
        return
    if uid == ADMIN and mode == "usersearch" and text:
        with state_lock:
            state.pop(uid, None)
        text_out, rows = users_screen(0, text)
        send(chat_id, text_out, rows)
        return
    if uid == ADMIN and mode in ("baladd", "balremove",
                                 "balset") and text:
        target = data["target"]
        parts = text.split(None, 1)
        try:
            cents = int(round(float(parts[0].replace("$", ""))
                              * 100))
        except ValueError:
            send(chat_id, "%s Bad amount — send e.g. "
                          "<code>5 welcome bonus</code>."
                 % e.text("warn"))
            return
        reason = parts[1] if len(parts) > 1 else ""
        with state_lock:
            state.pop(uid, None)
        try:
            if mode == "baladd":
                new = store.adjust_balance(target, abs(cents),
                                           reason, admin_id=uid)
            elif mode == "balremove":
                new = store.adjust_balance(target, -abs(cents),
                                           reason, admin_id=uid)
            else:
                new = store.set_balance(target, cents, reason,
                                        admin_id=uid)
        except ValueError as exc:
            send(chat_id, "%s %s — balance unchanged (%s)."
                 % (e.text("warn"), esc(exc),
                    usd(store.balance_of(target))))
            return
        send(target, "%s Your balance was updated by admin: "
                     "<b>%s</b>%s"
             % (e.text("wallet"), usd(new),
                (" (%s)" % esc(reason)) if reason else ""))
        text_out, rows = user_card(target)
        send(chat_id, "%s Balance of <code>%d</code> is now "
                      "<b>%s</b>.\n\n%s"
             % (e.text("check"), target, usd(new), text_out),
             rows)
        return
    if uid == ADMIN and mode == "banreason" and text:
        target = data["target"]
        with state_lock:
            state.pop(uid, None)
        reason = "" if text == "-" else text
        store.set_banned(target, True, reason, admin_id=uid)
        send(target, banned_notice(e, target))
        text_out, rows = user_card(target)
        send(chat_id, "%s User <code>%d</code> banned.\n\n%s"
             % (e.text("ban"), target, text_out), rows)
        return
    if uid == ADMIN and mode == "broadcast" and text:
        with state_lock:
            state[uid] = ("broadcast_confirm", {"text": text})
        send(chat_id,
             "%s <b>Broadcast preview</b> to %d users:\n"
             "━━━━━━━━━━━━━━━━━━\n%s\n"
             "━━━━━━━━━━━━━━━━━━\nSend it now?"
             % (e.text("broadcast"),
                len(store.broadcast_recipients()), text),
             fit_rows([
                 e.button("broadcast", "Send Broadcast",
                          "adm:broadcast2", "success"),
                 e.button("cancel", "Cancel", "admin",
                          "danger")], 2))
        return
    if text.startswith("/setemoji") and uid == ADMIN:
        parts = text.split()
        if len(parts) == 3:
            try:
                ids = json.loads(
                    store.get_setting("custom_emoji_ids", "{}"))
            except ValueError:
                ids = {}
            ids[parts[1]] = parts[2]
            store.set_setting("custom_emoji_ids", json.dumps(ids))
            send(chat_id, "%s Custom emoji for <b>%s</b> saved."
                 % (e.text("star"), esc(parts[1])))
        return
    if msg.get("document") and uid == ADMIN and mode == "addstock":
        try:
            content = download_file(msg["document"]["file_id"])
        except Exception:
            send(chat_id, "%s Could not download file."
                 % e.text("warn"))
            return
        with state_lock:
            state.pop(uid, None)
        threading.Thread(target=add_stock_flow,
                         args=(chat_id, data.get("product", "crunchy"),
                               content), daemon=True).start()
        return
    if mode == "qty" and text.isdigit():
        with state_lock:
            state.pop(uid, None)
        start_order(uid, chat_id, None,
                    data.get("product", "crunchy"), int(text), name,
                    data.get("country"), plan=data.get("plan"))
        return
    if mode == "txid" and text:
        with state_lock:
            state.pop(uid, None)
        order = store.get_order(data["order_id"])
        if order and order["buyer_id"] == uid:
            send(chat_id, "%s Verifying TXID…" % e.text("loading"))
            if not try_confirm(order, txid=text):
                send(chat_id, "%s TXID not verified yet (wrong tx, "
                              "underpaid, or not indexed). The bot "
                              "keeps watching the address too."
                     % e.text("warn"))
        return
    if uid == ADMIN and mode == "addstock" and text:
        with state_lock:
            state.pop(uid, None)
        threading.Thread(target=add_stock_flow,
                         args=(chat_id, data.get("product", "crunchy"),
                               text), daemon=True).start()
        return
    if uid == ADMIN and mode == "editnotes" and text:
        product = data.get("product", "crunchy")
        if text.lower() == "reset":
            with state_lock:
                state.pop(uid, None)
            notes = store.set_product_notes(product, "")
            store.audit(uid, "notes_reset", product, "")
            send(chat_id, "%s %s notes reset to default:\n%s"
                 % (e.text("check"),
                    products.get(product)["name"], esc(notes)))
            return
        if len(text) > 600:
            send(chat_id, "%s Notes too long (%d/600 characters) "
                          "— send a shorter text, or "
                          "<code>reset</code>."
                 % (e.text("warn"), len(text)))
            return
        with state_lock:
            state.pop(uid, None)
        notes = store.set_product_notes(product, text)
        store.audit(uid, "notes_edit", product, text[:120])
        send(chat_id, "%s %s notes saved:\n%s"
             % (e.text("check"), products.get(product)["name"],
                esc(notes)))
        text_out, rows = admin_screen()
        send(chat_id, text_out, rows)
        return
    if uid == ADMIN and mode == "editwarranty" and text:
        product = data.get("product", "crunchy")
        if len(text) > 120 and text.lower() != "reset":
            send(chat_id, "%s Warranty too long (%d/120) — "
                          "send a shorter line, or "
                          "<code>reset</code>."
                 % (e.text("warn"), len(text)))
            return
        with state_lock:
            state.pop(uid, None)
        value = "" if text.lower() == "reset" else text
        warranty = store.set_product_warranty(product, value)
        store.audit(uid, "warranty_edit", product, value[:120])
        send(chat_id, "%s %s warranty: %s"
             % (e.text("check"),
                products.get(product)["name"], esc(warranty)))
        text_out, rows = admin_screen()
        send(chat_id, text_out, rows)
        return
    if uid == ADMIN and mode == "setaddr" and text:
        with state_lock:
            state.pop(uid, None)
        coin = data["coin"]
        value = "" if text.lower() == "clear" else text
        store.set_setting("addr_" + coin, value)
        store.audit(uid, "set_address", coin,
                    "cleared" if not value else "set")
        send(chat_id, "%s %s address %s." % (
            e.text("check"), esc(payments.COINS[coin]["label"]),
            "cleared" if not value else "saved"))
        text_out, rows = admin_screen()
        send(chat_id, text_out, rows)
        return
    if uid == ADMIN and mode == "setprice" and text:
        with state_lock:
            state.pop(uid, None)
        try:
            cents = int(round(float(text) * 100))
            product = data.get("product", "crunchy")
            store.set_setting("price_%s_cents" % product, cents)
            store.audit(uid, "set_price", product, str(cents))
            send(chat_id, "%s %s price: %d = %s"
                 % (e.text("check"), products.get(product)["name"],
                    products.get(product)["bundle_qty"], usd(cents)))
        except ValueError:
            send(chat_id, "%s Bad number." % e.text("warn"))
        return
    if uid == ADMIN and mode == "setsteamprice" and text:
        with state_lock:
            state.pop(uid, None)
        try:
            cents = int(round(float(text) * 100))
            if cents < 0:
                raise ValueError
            plan = data.get("plan", "any")
            key = products.STEAM_PLAN_SETTING_KEYS[plan]
            store.set_setting(key, cents)
            store.audit(uid, "set_price", "steam:%s" % plan,
                        str(cents))
            label = ("🎯 Specific game" if plan == "game"
                     else products.steam_plan_label(plan))
            send(chat_id, "%s Steam %s price: %s/account"
                 % (e.text("check"), esc(label), usd(cents)))
            text_out, rows = admin_screen()
            send(chat_id, text_out, rows)
        except (ValueError, KeyError):
            send(chat_id, "%s Bad number." % e.text("warn"))
        return
    if uid == ADMIN and mode == "setminqty" and text.isdigit():
        with state_lock:
            state.pop(uid, None)
        product = data.get("product", "crunchy")
        store.set_setting("min_qty_%s" % product, int(text))
        store.audit(uid, "set_min_qty", product, text)
        send(chat_id, "%s %s min qty: %s"
             % (e.text("check"), products.get(product)["name"], text))
        return
    send_home(chat_id, uid, name)


def main():
    if not TOKEN:
        print("crunchy seller: no token (bot_token.txt / "
              "CRUNCHY_SELLER_TOKEN)", flush=True)
        return 2
    me = None
    attempt = 0
    while me is None:      # network blip at boot must not kill us
        try:
            me = api("getMe")["result"]
        except RuntimeError as exc:
            if " 401" in str(exc) or " 404" in str(exc):
                print("crunchy seller: bad token (%s)" % exc,
                      flush=True)
                return 2
            attempt += 1
            _backoff(min(attempt, 5))
        except Exception as exc:
            attempt += 1
            print("getMe retry %d: %s" % (attempt,
                                          type(exc).__name__),
                  flush=True)
            _backoff(min(attempt, 5))
    print("crunchy seller bot @%s polling" % me.get("username"),
          flush=True)
    for stale in store.release_stale_prechecks():
        # Interrupted mid-precheck by restart: no invoice was
        # issued, reservation released — buyer just re-orders.
        send(stale["buyer_id"],
             "🔄 Order #%d was interrupted during the pre-payment "
             "check by a restart — no invoice was issued and "
             "nothing was charged. Please place the order again; "
             "accounts are checked rocket-fast before payment."
             % stale["id"])
    threading.Thread(target=watcher, daemon=True).start()
    threading.Thread(target=resume_intakes, daemon=True).start()
    threading.Thread(target=stock_recheck_scheduler,
                     daemon=True).start()
    offset = 0
    poll_errors = 0
    while True:
        try:
            updates = api("getUpdates", offset=offset, timeout=20,
                          allowed_updates=["message",
                                           "callback_query"])
            poll_errors = 0
        except Exception as exc:
            poll_errors += 1
            print("poll error %d: %s" % (poll_errors,
                                         type(exc).__name__),
                  flush=True)
            _backoff(min(poll_errors, 6))   # 1s..30s + jitter
            continue
        for upd in updates.get("result") or []:
            offset = upd["update_id"] + 1
            # NON-BLOCKING dispatch: polling never waits for a
            # handler. Each update runs on the pool; same user
            # stays in order (striped lock), different users —
            # and buttons during admin intake checking — run
            # fully in parallel.
            update_pool.submit(dispatch_update, upd)


def dispatch_update(upd):
    try:
        if "callback_query" in upd:
            cb = upd["callback_query"]
            uid = cb["from"]["id"]
            msg = cb.get("message") or {}
            with user_lock(uid):
                handle_callback(
                    uid, (msg.get("chat") or {}).get("id"),
                    msg.get("message_id"), cb.get("data") or "",
                    cb["from"].get("username") or str(uid),
                    cb_id=cb.get("id"))
        elif "message" in upd:
            uid = ((upd["message"].get("from") or {}).get("id"))
            with user_lock(uid):
                handle_message(upd["message"])
    except Exception as exc:
        log_error("handler", exc)
        # Zero dead ends: friendly retry note, never a traceback,
        # bot keeps polling for everyone.
        try:
            chat_id = None
            if "callback_query" in upd:
                chat_id = ((upd["callback_query"].get("message")
                            or {}).get("chat") or {}).get("id")
            elif "message" in upd:
                chat_id = ((upd["message"].get("chat") or {})
                           .get("id"))
            if chat_id:
                send(chat_id,
                     "⚠️ Something hiccuped — the bot is still "
                     "running. Tap again or send /start.")
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
