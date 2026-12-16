"""Business logic: add stock, orders, payment confirm, delivery.

Generic per product (products.py): Crunchyroll 100=$5 min 100,
Paramount+ 100=$5 min 100, ExitLag 10=$3 min 10.
Pre-payment rocket check: reserved accounts are re-checked (dead
replaced from stock, same country) BEFORE any payment address/
amount is issued; if alive < qty the buyer is told exactly how
many are alive and no invoice is issued. Accounts checked within
precheck_fresh_min minutes (admin-configurable, default 30,
0 = always check) are confirmed from cache.
Country filter (all products): buyer may order one country only;
reservation/replacement respect it; insufficient country stock
reports the exact available count for that country. Injectable checker/chain for mocked tests.
Checking is rocket-fast: high concurrency per product config, with
rate-limit safety — batches shrink and back off when the service
answers rate_limited/bot_blocked/captcha, then recover.
Safe-default delivery: fresh pre-check delivers reserved accounts
instantly with no recheck; stale pre-check rechecks and replaces
proven-dead from stock; infra verdicts never cause owed; a real
shortfall is refunded to balance and owed closed.
"""
import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import payments
import products
from capture_line import capture_line, render_hits_file
from classify import classify, classify_capture

RATE_VERDICTS = ("rate_limited", "bot_blocked", "captcha")
# Infra verdicts prove nothing about the account (password not
# tested): never mark stock dead, never count intake as
# checked/failed, never discard on these. ExitLag's checker
# answers network_timeout / network when its API throttles the
# egress; bot_blocked / rate_limited / captcha are the same
# throttle family. Intake requeues these accounts, cools down
# in-process, and resumes the SAME batch by itself.
INFRA_VERDICTS = RATE_VERDICTS + (
    "network", "network_timeout", "timeout", "network_error",
    "geo_blocked", "checker_unavailable", "plan_unknown")
UNKNOWN_VERDICTS = INFRA_VERDICTS
# Only a missing checker module pauses intake immediately
# (retrying cannot fix it); every throttle verdict cools down
# and retries first, and only pauses — batch saved — after all
# cooldown cycles are exhausted.
INTAKE_BLOCK_VERDICTS = ("checker_unavailable",)


def _safe_progress(progress_cb, *args):
    """Progress reporting must never kill a check/order."""
    if not progress_cb:
        return
    try:
        progress_cb(*args)
    except Exception:
        pass


def _merge_plan_unknown(stored_cap, fresh_cap):
    """Alive login, plan unproven this check (Paramount
    apps-api while GraphQL is Akamai-blocked): the stored
    premium proof stands -- merge fresh alive/country/
    checked fields over it, never downgrade plan/premium.
    Returns merged capture, or None when the stored capture
    was never a proven hit (false stock -> removed)."""
    stored = dict(stored_cap or {})
    if classify_capture(stored) != "hit":
        return None
    merged = dict(stored)
    for key, value in (fresh_cap or {}).items():
        if value in (None, "", [], {}):
            continue
        if key in ("plan", "membership", "subscription_status",
                   "is_premium", "plan_unknown", "plan_active",
                   "expiry", "next_payment_date", "days_left",
                   "auto_renew", "cancelled"):
            continue
        if key == "country" and stored.get("country") and \
                "not exposed" not in str(stored["country"]):
            continue
        merged[key] = value
    merged.pop("plan_unknown", None)
    merged["is_premium"] = True
    merged["live_check"] = (
        (merged.get("live_check") or "")
        + "; recheck alive, plan from stored capture "
          "(plan endpoint blocked)").strip("; ")
    return merged


class ShopError(Exception):
    pass


class Shop:
    def __init__(self, store, check_fn, get_json=payments._get_json):
        """check_fn(product, email, password) -> {alive,verdict,capture}"""
        self.store = store
        self.check_fn = check_fn
        self.get_json = get_json

    # ------------------------------------------------ stock intake
    def add_stock(self, product, accounts, progress_cb=None,
                  job_id=None, resume=None, cooldown_s=None,
                  max_cooldown_cycles=None, sleep_fn=None,
                  stop_event=None):
        """Check accounts, keep Premium/active only.

        Continuous sliding-window pipeline (no batch barrier),
        concurrency + pacing from product config (ExitLag 6 —
        higher throttles its API after ~80 fast checks).
        Infra verdicts (bot_blocked / rate_limited / captcha /
        network_timeout / network / geo_blocked) prove nothing:
        the account is requeued — never counted checked/failed,
        never discarded — submissions pause, the batch cools
        down in-process (progress shows the countdown), then
        auto-resumes by itself, up to max_cooldown_cycles
        escalating cooldowns. Only checker_unavailable, or a
        throttle that survives every cooldown, pauses the batch
        (saved, auto-resume on restart / delayed retry).
        With job_id, progress persists after every account; with
        resume={done, counts, hits} a restarted batch continues
        without rechecking done accounts or losing hits."""
        cfg = products.get(product)
        sleep_fn = sleep_fn or time.sleep
        resume = resume or {}
        done_emails = set(resume.get("done") or [])
        counts = {"checked": 0, "premium": 0, "free": 0,
                  "on_hold": 0, "expired": 0, "problem": 0,
                  "failed": 0,
                  "duplicate": 0, "rate_limited": 0,
                  "cooldown_cycles": 0, "retrying": 0}
        counts.update(resume.get("counts") or {})
        for _k in ("free_accounts", "on_hold_accounts",
                   "expired_accounts", "problem_accounts"):
            counts.pop(_k, None)  # account lists, not counts
        for _k in ("on_hold", "expired", "problem"):
            counts.setdefault(_k, 0)
        counts.pop("blocked", None)  # stale block from a prior run
        # Fresh cooldown budget every run: a resumed batch must
        # get its full cycles again, not inherit an exhausted one.
        counts["cooldown_cycles"] = 0
        counts["retrying"] = 0  # live infra-retry queue size
        counts.pop("stopped", None)
        hits = list(resume.get("hits") or [])
        free = list(resume.get("free") or [])
        on_hold = list(resume.get("on_hold") or [])
        expired = list(resume.get("expired") or [])
        problem = list(resume.get("problem") or [])
        known = self.store.known_emails(product)
        queue = []
        for email, password in accounts:
            lc = email.lower()
            if lc in done_emails:
                continue
            if lc in known:
                counts["duplicate"] += 1
                done_emails.add(lc)
            else:
                queue.append((email, password))
        total = counts["checked"] + len(queue)
        started = time.time()
        checked_this_run = [0]
        concurrency = max(1, int(cfg["concurrency"]))
        if product == "exitlag":
            concurrency = min(concurrency, 6)  # proven safe cap
        # Adaptive rate: ExitLag starts below the cap (100/min
        # throttled it; ~60-70/min is its clean rate) and slows
        # on errors. Crunchyroll/Paramount start at FULL window
        # — starting at 2/3 made small batches crawl (2/10 in
        # 41s) for no rate-limit benefit; errors still shrink it.
        window = (max(1, -(-concurrency * 2 // 3))
                  if product == "exitlag" else concurrency)
        base_pace = float(cfg.get("pace_s") or 0)
        pace = [base_pace]
        base_cooldown = float(
            cooldown_s if cooldown_s is not None
            else cfg.get("cooldown_s") or 30)
        max_cycles = int(
            max_cooldown_cycles
            if max_cooldown_cycles is not None
            else cfg.get("max_cooldown_cycles") or 4)
        attempts = {}       # email_lc -> infra attempts this run
        retrying = set()    # emails awaiting infra retry (live)
        clean_streak = [0]  # normal verdicts since last throttle
        consec_infra = [0]  # infra verdicts with no clean between
        cooldown_budget = [0]  # cycles since last clean verdict

        def work(item):
            email, password = item
            try:
                return email, password, self.check_fn(
                    product, email, password)
            except Exception:
                return email, password, {"alive": False,
                                         "verdict": "network",
                                         "capture": {}}

        def persist():
            if job_id:
                for attempt in range(3):
                    try:
                        self.store.update_intake(
                            job_id, done_emails, counts, hits,
                            free, on_hold, expired, problem)
                        return
                    except Exception:
                        if attempt < 2:
                            time.sleep(0.2 * (attempt + 1))
                # DB hiccup: batch continues in memory; next
                # persist (next account) retries the save.

        def emit(hit=None, stage="Checking accounts",
                 free_acc=None, on_hold_acc=None,
                 expired_acc=None, problem_acc=None):
            if progress_cb:
                elapsed = max(0.001, time.time() - started)
                try:
                    progress_cb(
                    dict(counts), total,
                    checked_this_run[0] / elapsed,
                        {"hit": hit, "free": free_acc,
                         "on_hold": on_hold_acc,
                         "expired": expired_acc,
                         "problem": problem_acc,
                         "elapsed": elapsed,
                         "stage": stage})
                except Exception:
                    pass  # progress never kills intake

        persist()
        blocked_verdict = None
        cooldown_reason = None   # throttle waiting to cool down
        submitted = 0
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            in_flight = {}
            while (queue or in_flight) and not blocked_verdict:
                if stop_event is not None and stop_event.is_set():
                    # 🛑 Stop: submit nothing new; in-flight
                    # checks finish and are recorded/stocked,
                    # then partial counts return.
                    counts["stopped"] = True
                    queue = []
                    cooldown_reason = None
                # Fill the window (never while a cooldown is due:
                # drain in-flight first so the pause is real).
                while queue and not cooldown_reason \
                        and len(in_flight) < window:
                    item = queue.pop(0)
                    fut = pool.submit(work, item)
                    in_flight[fut] = item
                    submitted += 1
                    if pace[0] and queue and \
                            len(in_flight) < window:
                        sleep_fn(pace[0])
                if not in_flight:
                    if cooldown_reason:
                        # ---- in-process cooldown, then resume
                        if cooldown_budget[0] >= max_cycles:
                            blocked_verdict = cooldown_reason
                            counts["blocked"] = blocked_verdict
                            persist()
                            emit(stage="Checker blocked — "
                                       "batch saved")
                            break
                        counts["cooldown_cycles"] += 1
                        cooldown_budget[0] += 1
                        cycle = cooldown_budget[0]
                        if cfg.get("gentle_adaptive"):
                            # Gentle (crunchy/nba/duolingo):
                            # egress rotation in-module already
                            # benches throttled IPs; a long
                            # full-batch freeze only reads as
                            # "cooling, 0/min" (2026-12-15
                            # crunchy 449/2741, NBA 28/129).
                            wait_s = min(
                                30.0, base_cooldown
                                * (2 ** (cycle - 1)))
                            window = max(
                                min(concurrency, 3), window - 1)
                        else:
                            wait_s = min(
                                180.0,
                                base_cooldown
                                * (2 ** (cycle - 1)))
                            window = max(1, min(
                                window, concurrency // 2 or 1))
                        clean_streak[0] = 0
                        persist()
                        remaining = wait_s
                        while remaining > 0:
                            if stop_event is not None \
                                    and stop_event.is_set():
                                break
                            emit(stage="⏳ Cooling down, "
                                       "auto-resume in %ds"
                                       % max(1, round(remaining)))
                            step = min(1.0, remaining)
                            sleep_fn(step)
                            remaining -= step
                        cooldown_reason = None
                        emit(stage="▶️ Resuming check…")
                        continue
                    break
                from concurrent.futures import wait, \
                    FIRST_COMPLETED
                done_futs = list(wait(
                    in_flight, timeout=0.5,
                    return_when=FIRST_COMPLETED).done)
                if not done_futs:
                    continue
                for fut in done_futs:
                    in_flight.pop(fut, None)
                    email, password, result = fut.result()
                    cap = result.get("capture") or {}
                    verdict = result.get("verdict")
                    if verdict in INFRA_VERDICTS:
                        # Not checked, not done, not discarded:
                        # requeue and cool down (a lone network
                        # blip retries once immediately first).
                        counts["rate_limited"] += 1
                        lc = email.lower()
                        attempts[lc] = attempts.get(lc, 0) + 1
                        retrying.add(lc)
                        counts["retrying"] = len(retrying)
                        # Error accounts retry at the END of the
                        # batch (after cooldown), so the final
                        # retrying count resolves to 0 if possible.
                        queue.append((email, password))
                        # Slow down immediately on errors, but
                        # keep flowing: the account retries at
                        # the end and other accounts continue.
                        # Full cooldown ONLY when infra verdicts
                        # stack with no clean verdict between
                        # (every egress exhausted) — a lone 429
                        # must not stall the whole batch
                        # (Watchit 1314, 2026-12-15).
                        gentle = bool(cfg.get("gentle_adaptive"))
                        if gentle:
                            # Duolingo/crunchy/NBA: a lone
                            # egress timeout halving the window
                            # + pace 2s collapsed batches to
                            # 19/0 per min and recovery (+1/10
                            # clean) never caught up. Step down
                            # by one, floor 3 (or concurrency),
                            # pace capped 0.25s; the account
                            # requeues at the end, others keep
                            # flowing on other egresses.
                            window = max(
                                min(concurrency, 3), window - 1)
                            pace[0] = min(
                                0.25, max(pace[0] * 1.5, 0.05))
                        else:
                            window = max(1, window // 2)
                            pace[0] = min(2.0,
                                          max(pace[0] * 2, 0.5))
                        clean_streak[0] = 0
                        consec_infra[0] += 1
                        if verdict in INTAKE_BLOCK_VERDICTS:
                            blocked_verdict = verdict
                            counts["blocked"] = verdict
                        elif gentle and consec_infra[0] < max(
                                12, concurrency * 3):
                            # Gentle: no full-batch cooling
                            # until infra stacks far beyond one
                            # window-full (every egress dead).
                            pass
                        elif consec_infra[0] >= 3 and (
                                verdict in RATE_VERDICTS or
                                verdict == "geo_blocked"):
                            cooldown_reason = verdict
                        elif consec_infra[0] >= 8:
                            # Every egress timing out (Duolingo
                            # 2026-12-15: checked froze, retrying
                            # 151, no cooldown because verdict was
                            # plain network) — cool down too.
                            cooldown_reason = verdict
                        persist()
                        emit(stage="⏳ Cooling down, "
                                   "auto-resume soon"
                             if cooldown_reason else
                             "Checking accounts")
                        continue
                    counts["checked"] += 1
                    checked_this_run[0] += 1
                    done_emails.add(email.lower())
                    retrying.discard(email.lower())
                    counts["retrying"] = len(retrying)
                    clean_streak[0] += 1
                    consec_infra[0] = 0
                    # Progress resets the cooldown budget: a
                    # 2741 batch must not be blocked after 4
                    # lifetime cooldowns spread over hours.
                    cooldown_budget[0] = 0
                    if clean_streak[0] >= (5 if cfg.get(
                            "gentle_adaptive") else 10):
                        # Clean run: speed back up gradually.
                        if window < concurrency:
                            window += (2 if cfg.get(
                                "gentle_adaptive") else 1)
                        if pace[0] > base_pace:
                            pace[0] = max(base_pace, pace[0] / 2)
                        clean_streak[0] = 0
                    hit = None
                    free_acc = None
                    on_hold_acc = None
                    expired_acc = None
                    problem_acc = None
                    category = classify(result)
                    if category == "hit":
                        for _attempt in range(3):
                            try:
                                self.store.upsert_premium(
                                    product, email, password, cap)
                                break
                            except Exception:
                                if _attempt == 2:
                                    raise
                                time.sleep(0.2 * (_attempt + 1))
                        counts["premium"] += 1
                        hit = {"email": email, "capture": cap}
                        hits.append(hit)
                    elif category == "on_hold":
                        # Premium but on hold/grace/paused:
                        # counted + filed, never stocked.
                        counts["on_hold"] += 1
                        on_hold_acc = {"email": email,
                                       "capture": cap}
                        on_hold.append(on_hold_acc)
                    elif category == "expired":
                        counts["expired"] += 1
                        expired_acc = {"email": email,
                                       "capture": cap}
                        expired.append(expired_acc)
                    elif category == "problem":
                        # Banned/suspended/disabled/locked/
                        # any problem: filed, NEVER stocked
                        # (Mohamad global stock rule).
                        counts["problem"] += 1
                        problem_acc = {"email": email,
                                       "capture": cap}
                        problem.append(problem_acc)
                    elif category == "free":
                        counts["free"] += 1
                        free_acc = {"email": email,
                                    "capture": cap}
                        free.append(free_acc)
                    else:
                        counts["failed"] += 1
                    persist()
                    emit(hit, free_acc=free_acc,
                         on_hold_acc=on_hold_acc,
                         expired_acc=expired_acc,
                         problem_acc=problem_acc)
                if blocked_verdict:
                    # Drain in-flight results already submitted?
                    # No: leave them — accounts stay not-done in
                    # the saved batch and resume later. Cancel
                    # what has not started.
                    for fut in list(in_flight):
                        fut.cancel()
                    break
        persist()
        counts["free_accounts"] = list(free)
        counts["on_hold_accounts"] = list(on_hold)
        counts["expired_accounts"] = list(expired)
        counts["problem_accounts"] = list(problem)
        return counts

    # ------------------------------------------------ stock recheck
    def recheck_stock(self, product, progress_cb=None):
        """Auto-check ALL available stock for a product. Dead /
        expired / free are removed from sellable stock; infra
        verdicts (rate-limit/captcha/network) keep the account.
        Reserved/sold are never touched."""
        cfg = products.get(product)
        rows = self.store.available_stock(product)
        counts = {"checked": 0, "alive_premium": 0, "removed": 0,
                  "kept_unknown": 0, "on_hold": 0, "expired": 0,
                  "problem": 0, "free": 0, "failed": 0,
                  "bad": 0, "twofa": 0}
        removed_by_country = {}
        # Per-category accounts for the admin auto-check ZIP
        # (Mohamad 2026-12-15: hits ZIP per product, named,
        # with category files — alive hits included).
        accounts_by_category = {
            name: [] for name in (
                "hit", "free", "on_hold", "expired",
                "problem", "bad", "twofa", "retrying")}

        def _record(category, row, cap):
            accounts_by_category.setdefault(category, []).append(
                {"email": row["email"],
                 "password": row["password"],
                 "capture": cap or {}})
        started = time.time()

        def work(row):
            # Infra verdicts retry in-process on a fresh
            # egress before landing in the retrying file
            # (Paramount 2026-12-16: 6 retrying on timeouts).
            result = None
            for _attempt in range(3):
                try:
                    result = self.check_fn(
                        product, row["email"], row["password"])
                except Exception:
                    result = {"alive": False,
                              "verdict": "network",
                              "capture": {}}
                if result.get("verdict") not in UNKNOWN_VERDICTS \
                        or result.get("verdict") == "plan_unknown":
                    break
            return row, result

        concurrency = max(1, int(cfg["concurrency"]))
        if product == "exitlag":
            concurrency = min(concurrency, 6)
        # Adaptive background rate: start gentle (15-min cycle
        # must not throttle), shrink on infra verdicts, grow
        # back on clean streaks.
        window = max(1, -(-concurrency * 2 // 3))
        clean_streak = 0
        idx = 0
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            in_flight = {}
            while idx < len(rows) or in_flight:
                while idx < len(rows) and \
                        len(in_flight) < window:
                    fut = pool.submit(work, rows[idx])
                    in_flight[fut] = rows[idx]
                    idx += 1
                if not in_flight:
                    break
                from concurrent.futures import wait, FIRST_COMPLETED
                done_futs = list(wait(
                    in_flight, return_when=FIRST_COMPLETED).done)
                for fut in done_futs:
                    in_flight.pop(fut, None)
                    row, result = fut.result()
                    counts["checked"] += 1
                    cap = result.get("capture") or {}
                    if result.get("verdict") == "plan_unknown" \
                            and result.get("alive"):
                        merged = _merge_plan_unknown(
                            self._stored_cap(row), cap)
                        if merged is not None:
                            # Login alive + stored premium
                            # proof: hit, not retrying file.
                            self.store.refresh_capture(
                                row["id"], merged)
                            counts["alive_premium"] += 1
                            _record("hit", row, merged)
                        else:
                            # Never proven premium (false
                            # stock): remove from sellable.
                            counts["failed"] += 1
                            counts["removed"] += 1
                            _record("retrying", row, cap)
                            self.store.mark_dead(row["id"])
                            country = (row.get("country")
                                       or cap.get("country")
                                       or "?")
                            removed_by_country[country] = \
                                removed_by_country.get(
                                    country, 0) + 1
                    elif result.get("verdict") in UNKNOWN_VERDICTS:
                        counts["kept_unknown"] += 1
                        _record("retrying", row, cap)
                        window = max(1, window // 2)
                        clean_streak = 0
                    elif classify(result) == "hit":
                        self.store.refresh_capture(row["id"], cap)
                        counts["alive_premium"] += 1
                        _record("hit", row, cap)
                    else:
                        # on-hold/expired/free/bad/problem:
                        # removed from sellable stock, counted
                        # by category for the admin notice.
                        category = classify(result)
                        counts[category if category in counts
                               else "failed"] += 1
                        if category == "bad":
                            counts["failed"] += 1
                        _record(category, row, cap)
                        self.store.mark_dead(row["id"])
                        counts["removed"] += 1
                        country = (row.get("country")
                                   or cap.get("country") or "?")
                        removed_by_country[country] = \
                            removed_by_country.get(country, 0) + 1
                    if result.get("verdict") not in UNKNOWN_VERDICTS:
                        clean_streak += 1
                        if clean_streak >= 10 and window < concurrency:
                            window += 1
                            clean_streak = 0
                    if progress_cb:
                        elapsed = max(0.001,
                                      time.time() - started)
                        _safe_progress(progress_cb, dict(counts), len(rows),
                                    counts["checked"] / elapsed,
                                    {"hit": None,
                                     "elapsed": elapsed,
                                     "stage": "Auto-checking "
                                              "stock"})
        return {"product": product, "counts": counts,
                "removed_by_country": removed_by_country,
                "accounts_by_category": accounts_by_category,
                "remaining": self.store.available_count(product),
                "duration": time.time() - started}

    # ------------------------------------------------ ordering
    def price_cents(self, product, qty, plan=None):
        if product == "steam":
            return qty * self.store.steam_plan_price_cents(plan)
        cfg = products.get(product)
        bundle = self.store.bundle_price_cents(product)
        return -(-qty * bundle // cfg["bundle_qty"])  # ceil to cent

    def create_order(self, product, buyer_id, buyer_name, qty,
                     country=None, plan=None):
        if self.store.is_banned(buyer_id):
            raise ShopError("you are banned from this shop")
        if self.store.is_hidden(product):
            raise ShopError(
                "this product is not available right now")
        country = (str(country).strip().upper() or None) \
            if country else None
        avail = self.store.available_count(product, country,
                                           plan=plan)
        # Smart quantities: when stock itself is below the
        # product minimum (and the admin toggle is on), the
        # minimum is waived to 1 — sell what exists (1/3/5/7/10
        # at stock 10) at the exact per-account bundle rate.
        min_qty = self.store.effective_min_qty(product, avail)
        if qty < min_qty:
            raise ShopError("minimum %d accounts" % min_qty)
        if not self.store.addresses() and \
                self.store.balance_of(buyer_id) < \
                self.price_cents(product, qty, plan):
            raise ShopError("no payment address set yet")
        if qty > avail:
            if country:
                from capture_line import country_label
                raise ShopError(
                    "only %d %s accounts available (you asked %d) — "
                    "lower the quantity, choose another country, "
                    "or any country"
                    % (avail, country_label(country), qty))
            raise ShopError("only %d in stock" % avail)
        oid = self.store.create_order(
            product, buyer_id, buyer_name, qty,
            self.price_cents(product, qty, plan),
            int(self.store.get_setting("order_expiry_min", "30")),
            country=country, plan=plan)
        if oid is None:  # raced with another buyer
            avail = self.store.available_count(product, country,
                                               plan=plan)
            raise ShopError("only %d in stock" % avail)
        return self.store.get_order(oid)

    def precheck_order(self, order_id, progress_cb=None):
        """Rocket-check the reserved set BEFORE payment.

        Dead/free are removed and replaced from stock (same
        country filter), replacements checked too, until qty
        alive-premium are confirmed or stock is exhausted.
        Unknown verdicts (rate-limit/captcha/network) are not
        proven dead: released back to stock, excluded from this
        order, never counted as alive.
        Returns {ok, alive, requested, min_qty, counts, order}.
        ok=True  -> order back to pending_payment, fresh payment
                    window, invoice may now be issued.
        ok=False -> order cancelled, reservation released, NO
                    invoice; alive = exact confirmed-alive count.
        """
        order = self.store.get_order(order_id)
        if not order:
            raise ShopError("order not found")
        if order["status"] not in ("pending_payment",
                                   "prechecking"):
            raise ShopError("order not pending")
        if order.get("coin"):
            raise ShopError("payment already issued")
        if not self.store.set_order_prechecking(order_id):
            raise ShopError("order not pending")
        order = self.store.get_order(order_id)
        product, qty = order["product"], order["qty"]
        country = order.get("country")
        plan = order.get("plan")
        cfg = products.get(product)
        try:
            fresh_min = float(self.store.get_setting(
                "precheck_fresh_min", "30") or 0)
        except ValueError:
            fresh_min = 30.0
        cutoff = time.time() - fresh_min * 60 if fresh_min > 0 \
            else None
        counts = {"checked": 0, "premium": 0, "free": 0,
                  "on_hold": 0, "expired": 0, "problem": 0,
                  "failed": 0, "rate_limited": 0, "cached": 0}
        confirmed = []          # stock ids confirmed alive
        tried = set()           # every candidate id this order
        started = time.time()
        concurrency = cfg["concurrency"]
        window = concurrency
        backoff = 0.0

        def emit(hit=None, stage="Checking your accounts"):
            if progress_cb:
                elapsed = max(0.001, time.time() - started)
                total = qty + counts["free"] + counts["failed"] \
                    + counts["on_hold"] + counts["expired"] \
                    + counts["rate_limited"]
                _safe_progress(progress_cb,
                    dict(counts), max(total, counts["checked"]),
                    counts["checked"] / elapsed,
                    {"hit": hit, "elapsed": elapsed,
                     "stage": stage})

        def cached_cap(row):
            if cutoff is None:
                return None
            ts = row.get("checked_at")
            if isinstance(ts, str):
                # Legacy rows may carry ISO text timestamps;
                # comparing str < float crashed precheck with a
                # generic failure. Parse, never raise.
                try:
                    from datetime import datetime, timezone
                    ts = datetime.strptime(
                        ts, "%Y-%m-%d %H:%M:%S").replace(
                        tzinfo=timezone.utc).timestamp()
                except ValueError:
                    return None
            if not ts or ts < cutoff:
                return None
            try:
                cap = json.loads(row.get("capture_json") or "{}")
            except ValueError:
                return None
            # Cached capture must still classify as an active
            # hit — on-hold/expired never counts as alive.
            if classify_capture(cap) != "hit":
                return None
            if plan and not products.steam_plan_match(cap, plan):
                return None
            return cap

        def work(row):
            try:
                return row, self.check_fn(product, row["email"],
                                          row["password"])
            except Exception:
                return row, {"alive": False, "verdict": "network",
                             "capture": {}}

        queue = list(self.store.reserved_stock(order_id))
        unknown_rows = []       # infra verdicts: retry, not dead
        unknown_rounds = 0
        try:
            with ThreadPoolExecutor(
                    max_workers=concurrency) as pool:
                in_flight = {}
                while len(confirmed) < qty:
                    # fill the rocket window: queued candidates,
                    # then fresh replacements from stock
                    while len(in_flight) < window and \
                            len(confirmed) + len(in_flight) < qty:
                        if queue:
                            row = queue.pop(0)
                        else:
                            row = self.store.claim_replacement(
                                product, order_id,
                                order["expires_at"],
                                country=country,
                                exclude_ids=tried, plan=plan)
                            if row is None:
                                break
                        if row["id"] in tried:
                            continue
                        tried.add(row["id"])
                        cap = cached_cap(row)
                        if cap is not None:
                            counts["checked"] += 1
                            counts["premium"] += 1
                            counts["cached"] += 1
                            confirmed.append(row["id"])
                            emit({"email": row["email"],
                                  "capture": cap},
                                 "Recently checked — confirmed")
                            continue
                        fut = pool.submit(work, row)
                        in_flight[fut] = row
                    if len(confirmed) >= qty:
                        break
                    if not in_flight:
                        if unknown_rows and unknown_rounds < 2:
                            # Infra verdicts prove nothing: cool
                            # down and retry the SAME accounts
                            # in-process instead of failing.
                            unknown_rounds += 1
                            emit(None, "Cooling down, retrying "
                                       "unconfirmed accounts")
                            time.sleep(min(
                                20.0, 5.0 * unknown_rounds))
                            for r in unknown_rows:
                                tried.discard(r["id"])
                            queue = unknown_rows
                            unknown_rows = []
                            continue
                        break  # stock exhausted
                    from concurrent.futures import wait, \
                        FIRST_COMPLETED
                    done_futs = list(wait(
                        in_flight,
                        return_when=FIRST_COMPLETED).done)
                    rate_hit = False
                    for fut in done_futs:
                        in_flight.pop(fut, None)
                        row, result = fut.result()
                        counts["checked"] += 1
                        cap = result.get("capture") or {}
                        verdict = result.get("verdict")
                        hit = None
                        stage = "Checking your accounts"
                        merged_unknown = (
                            _merge_plan_unknown(
                                self._stored_cap(row), cap)
                            if verdict == "plan_unknown"
                            and result.get("alive") else None)
                        if merged_unknown is not None:
                            self.store.refresh_capture(
                                row["id"], merged_unknown)
                            counts["premium"] += 1
                            confirmed.append(row["id"])
                            hit = {"email": row["email"],
                                   "capture": merged_unknown}
                        elif verdict in UNKNOWN_VERDICTS:
                            counts["rate_limited"] += 1
                            rate_hit = verdict in INFRA_VERDICTS
                            # Keep reserved for in-process retry;
                            # released only if order finally fails.
                            unknown_rows.append(row)
                            stage = ("Cooling down (rate-limit)"
                                     if rate_hit else
                                     "Retrying unconfirmed "
                                     "account")
                        elif classify(result) == "hit" and plan \
                                and not products.steam_plan_match(
                                    cap, plan):
                            # Alive but no longer matches the
                            # buyer's plan (games changed):
                            # release back to stock, replace.
                            counts["failed"] += 1
                            self.store.release_stock(row["id"])
                            stage = "Replacing (plan changed)"
                        elif classify(result) == "hit":
                            self.store.refresh_capture(
                                row["id"], cap)
                            counts["premium"] += 1
                            confirmed.append(row["id"])
                            hit = {"email": row["email"],
                                   "capture": cap}
                        else:
                            # on-hold/expired/free/bad: not
                            # alive, removed + replaced.
                            category = classify(result)
                            counts[category if category in counts
                                   else "failed"] += 1
                            self.store.mark_dead(row["id"])
                            stage = "Replacing dead account"
                        emit(hit, stage)
                    if rate_hit and len(confirmed) < qty:
                        window = max(2, window // 2)
                        backoff = min(
                            15.0, backoff * 2 if backoff else 1.0)
                        time.sleep(backoff)
                    elif backoff:
                        backoff = 0.0
                        window = min(concurrency, window + 2)
        except Exception:
            # Never leak a reservation or issue an invoice on error.
            self.store.cancel_order(order_id)
            raise
        alive = len(confirmed)
        if alive >= qty:
            # Release any surplus reservation (defensive; the
            # pipeline claims only what it needs).
            for row in self.store.reserved_stock(order_id):
                if row["id"] not in confirmed:
                    self.store.release_stock(row["id"])
            expiry_min = int(self.store.get_setting(
                "order_expiry_min", "30"))
            if not self.store.finish_precheck(order_id,
                                              expiry_min):
                raise ShopError("order changed during pre-check")
            return {"ok": True, "alive": alive, "requested": qty,
                    "min_qty": self.store.effective_min_qty(product, alive),
                    "counts": counts,
                    "order": self.store.get_order(order_id)}
        # Insufficient alive: exact count, no invoice, release all.
        self.store.cancel_order(order_id)
        return {"ok": False, "alive": alive, "requested": qty,
                "min_qty": self.store.effective_min_qty(product, alive),
                "counts": counts,
                "order": self.store.get_order(order_id)}

    def choose_coin(self, order_id, coin, use_balance=False):
        """Issue crypto invoice AFTER pre-check. With
        use_balance, available wallet balance (< total) is held
        first and the invoice covers only the exact remainder;
        the hold refunds automatically on cancel/expire."""
        order = self.store.get_order(order_id)
        if not order or order["status"] != "pending_payment":
            raise ShopError("order not pending")
        if not order.get("prechecked_at"):
            raise ShopError(
                "accounts not pre-checked yet — no invoice issued")
        if self.store.is_banned(order["buyer_id"]):
            raise ShopError("you are banned from this shop")
        address = self.store.addresses().get(coin)
        if not address:
            raise ShopError("coin not available")
        held = order.get("balance_paid_cents") or 0
        if use_balance and not held:
            if self.store.balance_of(order["buyer_id"]) >= \
                    order["usd_cents"]:
                raise ShopError(
                    "balance covers the full total — pay with "
                    "balance instead")
            held = self.store.hold_partial_balance(order_id)
        due = order["usd_cents"] - held
        amount, rate = payments.quote(
            coin, due, order_id, get_json=self.get_json)
        self.store.set_order_payment(order_id, coin, address,
                                     amount, rate)
        return self.store.get_order(order_id)

    def pay_with_balance(self, order_id, progress_cb=None):
        """Instant wallet checkout: exact total deducted only
        after pre-check passed, exactly once, then delivery.
        Insufficient balance raises and deducts nothing."""
        order = self.store.get_order(order_id)
        if not order or order["status"] != "pending_payment":
            raise ShopError("order not pending")
        if not order.get("prechecked_at"):
            raise ShopError(
                "accounts not pre-checked yet — nothing deducted")
        if self.store.is_banned(order["buyer_id"]):
            raise ShopError("you are banned from this shop")
        try:
            won = self.store.pay_order_with_balance(order_id)
        except ValueError:
            raise ShopError("insufficient balance")
        if not won:
            raise ShopError("order not payable with balance")
        return self.deliver(order_id, progress_cb=progress_cb,
                            txid="BALANCE")

    # ------------------------------------------------ payment
    def poll_order(self, order, progress_cb=None, event_cb=None):
        if order["status"] != "pending_payment" or not order["coin"]:
            return None
        found = payments.find_payment(
            order["coin"], order["address"], order["coin_amount"],
            since_ts=order["created_at"], get_json=self.get_json)
        if not found:
            under = payments.find_underpayment(
                order["coin"], order["address"],
                order["coin_amount"],
                since_ts=order["created_at"],
                get_json=self.get_json)
            if under:
                txid, amount, remaining = under
                return {"underpaid": True, "order_id": order["id"],
                        "txid": txid, "amount": str(amount),
                        "remaining": str(remaining),
                        "coin": order["coin"]}
            return None
        txid, amount = found
        if event_cb:  # admin "payment detected" notice
            try:
                event_cb("detected", txid, amount)
            except Exception:
                pass
        return self._confirm(order, txid, amount, progress_cb)

    def confirm_txid(self, order, txid, progress_cb=None,
                     event_cb=None):
        status, amount, remaining = payments.check_txid(
            order["coin"], order["address"], txid,
            order["coin_amount"], get_json=self.get_json)
        if status == "underpaid":
            # Exact gate: no delivery, order stays pending.
            return {"underpaid": True, "order_id": order["id"],
                    "txid": txid.strip(), "amount": str(amount),
                    "remaining": str(remaining),
                    "coin": order["coin"]}
        if status != "exact":
            return None
        if event_cb:
            try:
                event_cb("detected", txid.strip(), amount)
            except Exception:
                pass
        return self._confirm(order, txid.strip(), amount,
                             progress_cb)

    def _confirm(self, order, txid, amount, progress_cb=None):
        if not self.store.record_payment(order["id"], order["coin"],
                                         txid, amount):
            return None  # txid already used (replay / other order)
        if not self.store.mark_paid(order["id"], txid):
            return None  # already paid/expired — never double-deliver
        return self.deliver(order["id"], progress_cb=progress_cb,
                            txid=txid, amount=amount)

    # ------------------------------------------------ delivery
    def _fresh_precheck(self, order):
        """True when pre-pay check passed inside the freshness
        window: delivery must NOT recheck (Mohamad: quantity
        already checked, Pay with Balance = instant file)."""
        try:
            fresh_min = float(self.store.get_setting(
                "precheck_fresh_min", "30") or 0)
        except ValueError:
            fresh_min = 30.0
        ts = order.get("prechecked_at")
        return bool(fresh_min > 0 and ts
                    and time.time() - float(ts) <= fresh_min * 60)

    @staticmethod
    def _stored_cap(row):
        try:
            return json.loads(row.get("capture_json") or "{}")
        except ValueError:
            return {}

    def deliver(self, order_id, progress_cb=None, txid=None,
                amount=None, sleep_fn=None):
        """Deliver reserved accounts.

        Fresh pre-check (inside precheck_fresh_min): deliver the
        reserved set from stored capture with ZERO rechecks —
        instant, and a throttle minutes later can never turn a
        confirmed order partial (order #3 bug).
        Stale pre-check: recheck; proven dead/free are replaced
        from stock; infra verdicts retry once, then the account
        is delivered anyway (it was premium at pre-check; a
        throttle proves nothing) — never owed for infra.
        Partial only when proven dead/free + no replacement;
        the shortfall is refunded to balance and owed closed
        (see store.finish_delivery)."""
        sleep_fn = sleep_fn or time.sleep
        order = self.store.get_order(order_id)
        product = order["product"]
        qty = order["qty"]
        fresh = self._fresh_precheck(order)
        lines, delivered_ids = [], []
        candidates = self.store.reserved_stock(order_id)
        reserved_ids = {r["id"] for r in candidates}
        infra_fallback = []     # infra verdict: deliver if needed
        tried_ids = set()
        idx = 0
        started = time.time()
        counts = {"checked": 0, "premium": 0, "free": 0,
                  "on_hold": 0, "expired": 0, "problem": 0,
                  "failed": 0, "cached": 0}

        def emit(hit, replacing):
            if progress_cb:
                elapsed = max(0.001, time.time() - started)
                _safe_progress(progress_cb, dict(counts), qty,
                            counts["checked"] / elapsed,
                            {"hit": hit, "elapsed": elapsed,
                             "stage": ("Replacing dead account"
                                       if replacing else
                                       "Re-checking reserved "
                                       "accounts")})

        def accept(row, cap):
            lines.append(capture_line(row["email"],
                                      row["password"], cap))
            delivered_ids.append(row["id"])

        while len(lines) < qty:
            replacing = idx >= len(candidates)
            if idx < len(candidates):
                row = candidates[idx]
                idx += 1
            else:
                row = self.store.claim_replacement(
                    product, order_id, time.time() + 3600,
                    country=order.get("country"),
                    exclude_ids=tried_ids,
                    plan=order.get("plan"))
                if row is None:
                    break  # stock exhausted -> partial/refund
            tried_ids.add(row["id"])
            if fresh and row["id"] in reserved_ids and \
                    classify_capture(
                        self._stored_cap(row)) == "hit" and \
                    (not order.get("plan") or
                     products.steam_plan_match(
                         self._stored_cap(row),
                         order.get("plan"))):
                counts["checked"] += 1
                counts["premium"] += 1
                counts["cached"] += 1
                accept(row, self._stored_cap(row))
                continue
            result = None
            for attempt in range(2):
                try:
                    result = self.check_fn(
                        product, row["email"], row["password"])
                except Exception:
                    result = {"alive": False, "verdict": "network",
                              "capture": {}}
                if result.get("verdict") not in UNKNOWN_VERDICTS:
                    break
                if attempt == 0:
                    sleep_fn(2.0)  # brief cooldown, retry same acct
            cap = result.get("capture") or {}
            counts["checked"] += 1
            hit = None
            category = classify(result)
            if result.get("verdict") == "plan_unknown" \
                    and result.get("alive"):
                merged = _merge_plan_unknown(
                    self._stored_cap(row), cap)
                if merged is not None:
                    cap = merged
                    category = "hit"
            if category == "hit":
                counts["premium"] += 1
                hit = {"email": row["email"], "capture": cap}
            elif result.get("verdict") in UNKNOWN_VERDICTS:
                counts["premium"] += 1  # unproven, not bad
            elif category in counts:
                counts[category] += 1
            else:
                counts["failed"] += 1
            emit(hit, replacing)
            if category == "hit" and order.get("plan") and \
                    not products.steam_plan_match(
                        cap, order.get("plan")):
                # Alive but plan changed since reservation:
                # back to stock, claim a matching replacement.
                self.store.release_stock(row["id"])
            elif category == "hit":
                self.store.refresh_capture(row["id"], cap)
                accept(row, cap)
            elif result.get("verdict") in UNKNOWN_VERDICTS:
                # Never owed for infra: hold as fallback, try
                # replacements first, deliver this if needed.
                infra_fallback.append(row)
            else:
                self.store.mark_dead(row["id"])
        while len(lines) < qty and infra_fallback:
            row = infra_fallback.pop(0)
            accept(row, self._stored_cap(row))
        shortfall = qty - len(lines)
        self.store.release_reserved(order_id,
                                    keep_ids=delivered_ids)
        fin = self.store.finish_delivery(
            order_id, delivered_ids, shortfall) or {}
        owed = fin.get("owed", shortfall)
        return {"order_id": order_id, "product": product, "qty": qty,
                "txid": txid, "amount": (str(amount)
                                         if amount is not None
                                         else None),
                "delivered": len(lines), "owed": owed,
                "refunded_qty": fin.get("refunded_qty", 0),
                "refunded_cents": fin.get("refunded_cents", 0),
                "fresh_precheck": fresh,
                "file_text": render_hits_file(
                    order_id, lines, qty,
                    products.get(product)["name"]),
                "partial": shortfall > 0}
