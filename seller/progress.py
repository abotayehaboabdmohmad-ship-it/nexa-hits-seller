"""Advanced live progress cards for checking flows.

Used by admin stock intake (all products) and buyer delivery
re-check. Boxed checker design (Mohamad's example, 2026-12-15):
double-line header, scanning line, block bar, Hits/Bad/Free/
On-Hold/Expired/Retrying table, speed/elapsed/hit-rate line and a 🎯 Last Hits list
(masked — never a full email/password in a progress message) and
nothing else. The box/table render inside
<pre> so the columns align in Telegram's monospace font.

Edits go through ThrottledEditor: >=3s between edits, rapid ticks
coalesce to the latest card, and Telegram 429 retry_after is
honoured (no edits until the cooldown expires).
"""
import html
import re
import threading
import time
import unicodedata

from capture_line import country_label, flag_emoji

# Box/table geometry: two 15-wide cells + borders = 33 columns.
CELL_W = 15
BOX_W = CELL_W * 2 + 3


def _display_width(text):
    """Terminal-style width: emoji/flags count 2, combining and
    variation selectors 0, East-Asian wide/fullwidth 2."""
    width = 0
    chars = list(str(text))
    i = 0
    while i < len(chars):
        ch = chars[i]
        cp = ord(ch)
        if 0x1F1E6 <= cp <= 0x1F1FF:  # regional indicator pair = flag
            width += 2
            i += 2 if i + 1 < len(chars) and \
                0x1F1E6 <= ord(chars[i + 1]) <= 0x1F1FF else 1
            continue
        if cp in (0xFE0F, 0x200D) or unicodedata.combining(ch):
            i += 1
            continue
        if cp >= 0x1F000 or cp in (0x23F3, 0x231B, 0x26A1, 0x2699,
                                   0x2B50, 0x2764) or \
                unicodedata.east_asian_width(ch) in ("W", "F"):
            width += 2
        else:
            width += 1
        i += 1
    return width


def _pad(text, width=CELL_W):
    text = str(text)
    return text + " " * max(0, width - _display_width(text))


def _center(text, width):
    text = str(text)
    gap = max(0, width - _display_width(text))
    left = gap // 2
    return " " * left + text + " " * (gap - left)


def _plain_emoji(product_emoji):
    """Glyph only: a <tg-emoji> wrapper would break <pre> alignment
    (and may not nest inside pre), so the header uses the fallback
    glyph, which always renders."""
    glyph = re.sub(r"<[^>]+>", "", str(product_emoji or "")).strip()
    return glyph or "🟢"


def _boxed_header(product_name, product_emoji):
    name = str(product_name or "Checker").strip().upper()
    if name.endswith(" PREMIUM"):
        name = name[:-len(" PREMIUM")]
    title = "%s %s CHECKER" % (_plain_emoji(product_emoji), name)
    inner = BOX_W - 2
    while _display_width(title) > inner and " " in name:
        name = name.rsplit(" ", 1)[0]
        title = "%s %s CHECKER" % (_plain_emoji(product_emoji), name)
    return [
        "╔" + "═" * inner + "╗",
        "║" + _center(title, inner) + "║",
        "╚" + "═" * inner + "╝",
    ]


def _counts_table(hits, bad, free, errors, on_hold=0,
                  expired=0, problem=0):
    """Boxed table: HITS/BAD over FREE/ON-HOLD over
    EXPIRED/RETRYING (on-hold/expired added 2026-12-15)."""
    def cell(label):
        return _pad(" " + label)

    def num(value):
        return _pad("    %d" % int(value or 0))

    return [
        "┌" + "─" * CELL_W + "┬" + "─" * CELL_W + "┐",
        "│" + cell("🟢 HITS") + "│" + cell("🔴 BAD") + "│",
        "│" + num(hits) + "│" + num(bad) + "│",
        "├" + "─" * CELL_W + "┼" + "─" * CELL_W + "┤",
        "│" + cell("🟡 FREE") + "│" + cell("⏸️ ON-HOLD") + "│",
        "│" + num(free) + "│" + num(on_hold) + "│",
        "├" + "─" * CELL_W + "┼" + "─" * CELL_W + "┤",
        "│" + cell("⌛ EXPIRED") + "│" + cell("🔵 RETRYING") + "│",
        "│" + num(expired) + "│" + num(errors) + "│",
        "├" + "─" * CELL_W + "┼" + "─" * CELL_W + "┤",
        "│" + cell("⛔ PROBLEM") + "│" + cell("") + "│",
        "│" + num(problem) + "│" + num(0).replace("0", " ") + "│",
        "└" + "─" * CELL_W + "┴" + "─" * CELL_W + "┘",
    ]


def _bad_errors(counts):
    """(bad, retrying): BAD = proven dead/wrong. RETRYING = live
    infra-error accounts queued for end-of-batch retry — it
    resolves to 0 when they finally get a real verdict, instead
    of a cumulative scary ERRORS total. Legacy counts without a
    live retrying size fall back to the old split."""
    failed = counts.get("failed", 0)
    if "retrying" in counts:
        return failed, int(counts.get("retrying") or 0)
    premium = counts.get("premium", 0)
    free = (counts.get("free", 0) + counts.get("on_hold", 0)
            + counts.get("expired", 0))
    checked = counts.get("checked", 0)
    errors = counts.get("errors", 0) + counts.get("rate_limited", 0)
    if errors and premium + free + failed >= checked:
        return max(0, failed - errors), errors
    return failed, errors


def esc(value):
    return html.escape(str(value), quote=False)


def mask_email(email):
    email = str(email or "").strip()
    if "@" not in email:
        return "***"
    local, domain = email.rsplit("@", 1)
    head = local[:1] if local else "*"
    return "%s***@%s" % (head, domain)


def _masked_payment(cap):
    cap = cap or {}
    brand = cap.get("card_brand") or cap.get("payment_brand")
    last4 = cap.get("card_last4") or cap.get("payment_last4")
    if brand or last4:
        parts = [str(brand)] if brand else ["Card"]
        if last4:
            parts.append("****%s" % str(last4)[-4:])
        return " ".join(parts)
    if cap.get("paypal"):
        return "PayPal %s" % mask_email(cap["paypal"])
    if cap.get("pix"):
        return "Pix"
    if cap.get("upi"):
        return "UPI"
    method = cap.get("payment_method")
    if method:
        return str(method)
    if cap.get("payment_source"):
        return "via %s" % cap["payment_source"]
    return None


def hit_line(hit):
    """One masked recent-hit line from {email, capture}."""
    cap = (hit or {}).get("capture") or {}
    parts = [mask_email((hit or {}).get("email"))]
    country = cap.get("country")
    if country:
        parts.append(country_label(country))
    plan = cap.get("plan") or cap.get("plan_type") or cap.get("license")
    if plan:
        parts.append(str(plan))
    expiry = cap.get("expiry") or cap.get("next_billing")
    if expiry:
        days = cap.get("days_left")
        parts.append("exp %s%s" % (
            str(expiry)[:10],
            " (%sd)" % days if days not in (None, "") else ""))
    payment = _masked_payment(cap)
    if payment:
        parts.append(payment)
    return " · ".join(esc(p) for p in parts)


def bracket_hit_line(hit):
    """🎯 Last Hits line, example style:
    ▸ [s***@gmail.com]-[🇧🇷 BR]-[MEGA FAN]-[exp 2027-01-01]-[Visa ****1234]
    Masked email/payment only, missing fields simply omitted."""
    cap = (hit or {}).get("capture") or {}
    parts = [mask_email((hit or {}).get("email"))]
    country = str(cap.get("country") or "").strip().upper()
    if country:
        parts.append("%s %s" % (flag_emoji(country), country))
    plan = cap.get("plan") or cap.get("plan_type") or cap.get("license")
    if plan:
        parts.append(str(plan))
    expiry = cap.get("expiry") or cap.get("next_billing")
    if expiry:
        days = cap.get("days_left")
        parts.append("exp %s%s" % (
            str(expiry)[:10],
            " (%sd)" % days if days not in (None, "") else ""))
    payment = _masked_payment(cap)
    if payment:
        parts.append(payment)
    return "-".join("[%s]" % esc(p) for p in parts)


def progress_bar(done, total, width=18):
    if total <= 0:
        return "░" * width
    filled = min(width, int(width * done / total))
    return "█" * filled + "░" * (width - filled)


def fmt_duration(seconds):
    seconds = max(0, int(seconds or 0))
    if seconds < 60:
        return "%ds" % seconds
    if seconds < 3600:
        return "%dm%02ds" % (seconds // 60, seconds % 60)
    return "%dh%02dm%02ds" % (seconds // 3600,
                              (seconds % 3600) // 60, seconds % 60)


def _recent_block(recent_hits, limit=10):
    hits = list(recent_hits or [])[-limit:]
    if not hits:
        return ""
    lines = ["", "🎯 <b>Last Hits:</b>"]
    for hit in reversed(hits):
        lines.append("  ▸ %s" % bracket_hit_line(hit))
    return "\n".join(lines)


def _boxed_card(product_name, product_emoji, status_line, done,
                total, counts, speed_min, elapsed_s, recent_hits):
    """Exact boxed checker format (Mohamad's example): header,
    scanning line, block bar, 2x2 table, stats line, Last Hits.
    Nothing else."""
    pct = int(100 * done / total) if total else 100
    premium = counts.get("premium", 0)
    hit_rate = (100.0 * premium / done) if done else 0.0
    bad, errors = _bad_errors(counts)
    lines = _boxed_header(product_name, product_emoji)
    lines += [
        "",
        status_line,
        "[%s] %d%%  %d/%d" % (progress_bar(done, total), pct,
                              done, total),
        "",
    ]
    lines += _counts_table(premium, bad, counts.get("free", 0),
                           errors,
                           on_hold=counts.get("on_hold", 0),
                           expired=counts.get("expired", 0),
                           problem=counts.get("problem", 0))
    lines += [
        "",
        "⚡ %.0f acc/min  ·  ⏱ %s  ·  💎 %.1f%%"
        % (speed_min or 0, fmt_duration(elapsed_s), hit_rate),
    ]
    card = "<pre>%s</pre>" % "\n".join(lines)
    recent = _recent_block(recent_hits, limit=10)
    if recent:
        card += recent
    return card[:4000]


def progress_card(product_name, product_emoji, counts, total,
                  speed_per_s=0.0, elapsed=0.0, recent_hits=None,
                  stage="Checking accounts", title="Checking",
                  all_hits=None):
    # stage/title/all_hits kept for caller compatibility; the card
    # itself is exactly the boxed example format, nothing else —
    # except the scanning line honestly shows a throttle cooldown
    # / resume instead of pretending to scan while paused.
    stage = str(stage or "")
    if stage.startswith(("⏳", "▶️")):
        status = stage
    else:
        status = "⚡ ⚙️ Scanning..."
    return _boxed_card(
        product_name, product_emoji, status,
        counts.get("checked", 0), total, counts,
        (speed_per_s or 0) * 60, elapsed, recent_hits)


def summary_card(product_name, product_emoji, counts, submitted,
                 duration=0.0, available=0, by_country=None,
                 recent_hits=None, all_hits=None):
    checked = counts.get("checked", 0)
    speed_min = (checked / duration * 60) if duration > 0 else 0.0
    card = _boxed_card(
        product_name, product_emoji, "⚡ ⚙️ Done...",
        checked, checked, counts, speed_min, duration,
        recent_hits)
    extra = ["📦 Available now: <b>%d</b>" % available]
    if counts.get("duplicate"):
        extra.append("♻️ Duplicates skipped: <b>%d</b>"
                     % counts["duplicate"])
    return (card + "\n" + " · ".join(extra))[:4000]


class ThrottledEditor:
    """Coalescing progress editor.

    edit_fn(text) -> None on success, or a number = Telegram
    retry_after seconds on 429. Minimum 3s between edits; offers
    inside the window replace the pending card (latest wins);
    nothing is sent during a 429 cooldown.
    """

    def __init__(self, edit_fn, min_interval=3.0, clock=time.monotonic,
                 async_mode=False):
        self.edit_fn = edit_fn
        self.min_interval = float(min_interval)
        self.clock = clock
        self.next_allowed = 0.0
        self.cooldown_until = 0.0
        self.pending = None
        self.last_sent = None
        # Async mode (2026-12-15 CapCut intake crawl): edits run
        # on a background thread so a slow Telegram API (api()
        # retries 5x with timeouts) can NEVER stall the intake
        # loop / window refill. offer() only queues the card.
        self.async_mode = async_mode
        self._cond = threading.Condition()
        self._editing = False
        self._worker = None
        if async_mode:
            self._worker = threading.Thread(
                target=self._run, name="progress-editor",
                daemon=True)
            self._worker.start()

    def offer(self, text):
        if self.async_mode:
            with self._cond:
                if text == self.last_sent and self.pending is None \
                        and not self._editing:
                    return False
                self.pending = text
                self._cond.notify()
            return True
        if text == self.last_sent and self.pending is None:
            return False
        self.pending = text
        return self.flush()

    def _run(self):
        while True:
            with self._cond:
                while self.pending is None:
                    self._cond.wait()
                wait = max(self.next_allowed,
                           self.cooldown_until) - self.clock()
                if wait > 0:
                    self._cond.wait(timeout=min(wait, 5.0))
                    continue
                text = self.pending
                self.pending = None
                self._editing = True
            try:
                retry_after = self.edit_fn(text)
            except Exception:
                retry_after = None
            with self._cond:
                self._editing = False
                now = self.clock()
                if retry_after:
                    self.cooldown_until = now + float(retry_after)
                    if self.pending is None:
                        self.pending = text
                else:
                    self.last_sent = text
                    self.next_allowed = now + self.min_interval
                self._cond.notify_all()

    def flush(self):
        if self.pending is None:
            return False
        now = self.clock()
        if now < max(self.next_allowed, self.cooldown_until):
            return False
        text = self.pending
        self.pending = None
        retry_after = self.edit_fn(text)
        now = self.clock()
        if retry_after:
            self.cooldown_until = now + float(retry_after)
            self.pending = text  # retry the same card after cooldown
            return False
        self.last_sent = text
        self.next_allowed = now + self.min_interval
        return True

    def wait_time(self):
        if self.pending is None:
            return 0.0
        return max(0.0, max(self.next_allowed, self.cooldown_until)
                   - self.clock())

    def flush_blocking(self, sleep=time.sleep, max_attempts=6):
        """Final card: wait out throttle/429, then send. Returns
        True if sent."""
        if self.async_mode:
            deadline = time.monotonic() + 90.0
            with self._cond:
                while (self.pending is not None or self._editing) \
                        and time.monotonic() < deadline:
                    self._cond.wait(timeout=1.0)
                return self.pending is None and not self._editing
        for _ in range(max_attempts):
            if self.pending is None:
                return True
            wait = self.wait_time()
            if wait > 0:
                sleep(min(wait, 65.0))
            if self.flush():
                return True
        return self.pending is None
