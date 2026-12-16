"""Shared UI formatting for @NexaLoginn_bot (checker bot).

One place for everything the five services render the same way:
premium-emoji ids, the monospace capture table, progress bars /
spinners, the 2-per-row keyboard builder and the "no session found"
help card. The service modules (checker, tvlogin, maxtv, crunchy,
spotify, primevideo) build their success / progress messages from
here instead of each inventing its own layout.

PREMIUM EMOJI — READ THIS BEFORE CHANGING AN ID
-----------------------------------------------
Every id in EMOJI was verified live on 2026-12-07 with Telegram
getCustomEmojiStickers (109 of 110 candidates returned a sticker;
the one miss, RestrictedEmoji note 5334882760735885832, is NOT in
this map). Sources:
  * "bank"  — the selling bot's verified bank
    (~/workspace/nexa-selling-bot/config.py CUSTOM_EMOJI).
  * "gh"    — abbosahmad/telegram-premium-emojis on GitHub
    (TgAndroidIcons pack, flat icons for buttons).
  * "ghr"   — same repo, RestrictedEmoji pack (animated, for
    in-text entities).
  * "bftg"  — crubly/bftg-skill on GitHub (UnigramIcons /
    tgiosicons packs).
Never invent an id: an unverified id renders as nothing. The id is
always paired with its Unicode fallback — the fallback is what the
user actually sees when Telegram drops the custom icon, which it
MAY do here: icon_custom_emoji_id only renders when the bot owner
has Telegram Premium or the bot owns Fragment usernames, and this
bot (@NexaLoginn_bot) has neither. Nothing in this module, in the
bot's messages, or in the tests claims the premium icon is
guaranteed to render.

BUTTON LAW (one emoji per button, per the owner's brief): a button
carries ONE premium icon (icon_custom_emoji_id) and a PLAIN-text
label — no emoji in the label text. Telegram renders the icon AND
any emoji in the label, so a label emoji would show a second glyph
(that is what the owner complained about). If Telegram drops the
icon (this bot's owner has no Premium and the bot owns no Fragment
usernames), the button shows plain text — readable, never blank.
The Unicode fallback lives in /start rows and capture headers via
pe(), where it renders as a single glyph.
"""

from __future__ import annotations

import html as _html

import classify

from telegram import InlineKeyboardButton

# --------------------------------------------------------------------------
# Premium custom emoji: slot -> (custom_emoji_id, unicode fallback).
# --------------------------------------------------------------------------
EMOJI = {
    # --- selling-bot verified bank ("bank") ---
    "search": ("5874960879434338403", "🔎"),    # TgAndroidIcons
    "key": ("6005570495603282482", "🔑"),       # TgAndroidIcons
    "bolt": ("5427113717378595836", "⚡"),      # PremiumIcons
    "star": ("5438496463044752972", "⭐️"),     # NewsEmoji
    "fire": ("5424972470023104089", "🔥"),      # NewsEmoji
    "sparkles": ("5217818964612108191", "✨"),  # EffectEmoji
    "crown": ("5348306023889254367", "👑"),     # TopicIcons
    "help": ("5348337458754894202", "❓"),      # TopicIcons
    "lock": ("5296369303661067030", "🔒"),      # NewsEmoji
    "check": ("5206607081334906820", "✔️"),     # NewsEmoji
    "cross": ("5210952531676504517", "❌"),     # NewsEmoji
    "rocket": ("5361930420361378687", "🚀"),    # TopicIcons
    "shield": ("5361948635317680832", "🛡"),    # TopicIcons
    "user": ("5879770735999717115", "👤"),      # TgAndroidIcons
    "stats": ("5231200819986047254", "📊"),     # NewsEmoji
    "refresh": ("5375338737028841420", "🔄"),   # NewsEmoji
    "gift": ("5361649430715972984", "🎁"),      # TopicIcons
    "ticket": ("5222164612522200224", "🎟"),    # adaptivcandyEmoji
    "home": ("5877506824378257176", "🏠"),      # EmojiStatus
    "back": ("5877536313623711363", "⬅️"),     # TgAndroidIcons
    "gear": ("5341715473882955310", "⚙️"),     # NewsEmoji
    "warning": ("5447644880824181073", "⚠️"),  # NewsEmoji
    "hourglass": ("5386367538735104399", "⌛"),  # NewsEmoji
    "money": ("5348503265967355284", "💰"),     # TopicIcons
    "box": ("6024106569430472546", "📦"),       # sfsymbols
    # --- per-service icon (Apple TV, added with /appletv wiring) ---
    # User-supplied real Apple TV logo (ApplicationEmoji set,
    # animated), verified live 2026-12-07 (was the sfsymbols
    # wordmark 5944962919304272049).
    "appletv": ("5334955749409834455", "📺"),   # real Apple TV logo,
                                               # ApplicationEmoji
                                               # (user-supplied,
                                               # verified live
                                               # 2026-12-07)
    # --- per-service icons (checker bot redesign, 2026-12-07) ---
    # Brand logos verified live via getCustomEmojiStickers where
    # they exist in the Zulut30/premium-telegram-emoji catalog
    # (Spotify, Crunchyroll, YouTube) and in the
    # logo_by_TgEmojiBot pack (Netflix — the red N, found by
    # viewing that pack's 🎬 thumbnails one by one, 2026-12-07).
    # Netflix, Max, Prime Video, Plex, Surfshark and Apple TV
    # now use REAL brand-logo ids supplied by the owner and
    # verified live 2026-12-07 (ApplicationEmoji /
    # NopehxStreamings / streaming_emojis / Elitevault1 sets).
    # A custom icon only renders if the bot owner has Telegram
    # Premium or the bot owns Fragment usernames — this bot has
    # neither, so Telegram may silently drop the icon and show
    # the plain label (never a blank button).
    "netflix": ("5318911503938634641", "▶"),    # real Netflix logo,
                                               # ApplicationEmoji,
                                               # animated
                                               # (user-supplied,
                                               # verified live
                                               # 2026-12-07; was
                                               # the N logo
                                               # 5203996587327507362)
    "maxtv": ("5346319945112240722", "⭐"),      # real Max logo,
                                               # ApplicationEmoji,
                                               # animated
                                               # (user-supplied,
                                               # verified live
                                               # 2026-12-07; was
                                               # the star
                                               # 5438496463044752972)
    "crunchy": ("6332393416357316516", "🔥"),   # Crunchyroll logo,
                                               # SocialEmojis
    "spotify": ("6319076999105087378", "🎵"),   # Spotify logo,
                                               # SocialEmojis
    "prime": ("4947457194304996489", "👑"),     # real Prime Video
                                               # logo, NopehxStreamings
                                               # (user-supplied,
                                               # verified live
                                               # 2026-12-07; was
                                               # the crown
                                               # 5348306023889254367)
    "plex": ("4985848077307872263", "🎬"),      # real Plex logo,
                                               # streaming_emojis
                                               # (user-supplied,
                                               # verified live
                                               # 2026-12-07; was
                                               # the camera
                                               # 6005986106703613755)
    "surfshark": ("6273601979864327147", "🛡"),  # real Surfshark logo,
                                               # Elitevault1
                                               # (user-supplied,
                                               # verified live
                                               # 2026-12-07; was
                                               # the shield
                                               # 5361948635317680832)
    # No verified JioHotstar brand-logo id yet — reuse the verified
    # rocket icon rather than inventing an id that renders nothing.
    "hotstar": ("5361930420361378687", "📺"),
    "youtube": ("5206230030450975877", "▶"),    # YouTube logo,
                                               # Static App Icons
    "nftoken": ("6005570495603282482", "🔑"),   # key (same id as
                                               # "key")
    # --- GitHub abbosahmad/telegram-premium-emojis, TgAndroidIcons ("gh") ---
    "confirm": ("5920052658743283381", "✅"),
    "cancel": ("5258226313285607065", "❌"),
    "diamond": ("5807465992363710697", "💎"),
    "lightning": ("5843553939672274145", "⚡️"),
    "growth": ("5776219138917668486", "📈"),
    "robot": ("5258093637450866522", "🤖"),
    "info": ("5258503720928288433", "ℹ️"),
    "edit": ("5839380464116175529", "✏️"),
    # --- same repo, RestrictedEmoji pack, animated in-text ("ghr") ---
    "success": ("5427009714745517609", "✅"),
    "error": ("5465665476971471368", "❌"),
    "trophy": ("5409008750893734809", "🏆"),
    "target": ("5350460637182993292", "🎯"),
    "idea": ("5472146462362048818", "💡"),
    "celebration": ("5436040291507247633", "🎉"),
    "timer": ("5451732530048802485", "⏳"),
    "energy": ("5431449001532594346", "⚡️"),
    "idcard": ("5422683699130933153", "🪪"),
    "folder": ("5433653135799228968", "📁"),
    "coin": ("5379600444098093058", "🪙"),
    # --- GitHub crubly/bftg-skill ("bftg") ---
    "settings": ("5870982283724328568", "⚙"),
    "profile": ("5870994129244131212", "👤"),
    "download": ("6039802767931871481", "⬇️"),
    "link": ("5769289093221454192", "🔗"),
    "file": ("5870528606328852614", "📁"),
    "calendar": ("5890937706803894250", "📅"),
    "clock": ("5983150113483134607", "⏰"),
    "loading": ("5345906554510012647", "🔄"),
    "wallet": ("5769126056262898415", "👛"),
    # --- per-service slots (design polish 2026-12-15): verified
    # ids reused from the bank above, distinct Unicode fallback
    # per service (fallback is what renders without Premium). ---
    "dazn": ("5409008750893734809", "⚽"),
    "anghami": ("5345906554510012647", "🎧"),
    "paramount": ("5350460637182993292", "🏔"),
    "hulu": ("5206607081334906820", "🟢"),
    "peacock": ("5258226313285607065", "🦚"),
    "shudder": ("5447644880824181073", "🎃"),
    "betarabia": ("5379600444098093058", "🎰"),
    "tiktok": ("5427113717378595836", "🎵"),
    "exitlag": ("5361930420361378687", "🚀"),
    "disney": ("5427009714745517609", "🏰"),
    "capcut": ("5427009714745517609", "✂️"),
    "lovable": ("5427009714745517609", "💜"),
    "f1": ("5427009714745517609", "🏎️"),
    "deezer": ("5427009714745517609", "🎧"),
    "purevpn": ("5427009714745517609", "🛡️"),
    "steam": ("5427009714745517609", "🎮"),
    "watchit": ("6039802767931871481", "📺"),
    "vyprvpn": ("5427009714745517609", "🐸"),
    "tradingview": ("5427009714745517609", "📈"),
    "cyberghost": ("5427009714745517609", "👻"),
    "hotspotshield": ("5427009714745517609", "🔥"),
    "tunnelbear": ("5427009714745517609", "🐻"),
    "fox": ("5427009714745517609", "🦊"),
    "vix": ("5427009714745517609", "📺"),
    "hidive": ("5427009714745517609", "🌸"),
    "amcplus": ("5427009714745517609", "📺"),
    "nba": ("5427009714745517609", "🏀"),
    "viki": ("5427009714745517609", "🎬"),
    "bilibili": ("5427009714745517609", "📺"),
    "pandora": ("5427009714745517609", "🎵"),
    "kocowa": ("5427009714745517609", "🍥"),
    "tabii": ("5427009714745517609", "🇹🇷"),
    "plutotv": ("5427009714745517609", "🪐"),
    "chaupal": ("5427009714745517609", "📺"),
    "fastestvpn": ("5427009714745517609", "⚡"),
    "expressvpn": ("5427009714745517609", "🔐"),
    "piavpn": ("5427009714745517609", "🛡️"),
    "nordvpn": ("5427009714745517609", "🏔️"),
    "chess": ("5427009714745517609", "♟️"),
    "mistral": ("5427009714745517609", "🤖"),
    "elevenlabs": ("5427009714745517609", "🎙️"),
    "ipvanish": ("5427009714745517609", "🛡️"),
    "note": ("5258503720928288433", "📝"),
    "ilovepdf": ("5427009714745517609", "❤️"),
    "shield": ("5427009714745517609", "🛡️"),
    "menu": ("5877506824378257176", "🏠"),
    "tv": ("6039802767931871481", "📺"),
    "crown2": ("5348306023889254367", "👑"),
}

# Spinner frames (Braille). The frame is picked deterministically
# from the progress count, so identical counts render identically
# and the bot's "don't re-edit the same text" dedup still works.
SPINNER_FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")


def safe(value, default="—"):
    """Surrogate-safe, HTML-escaped string for chat messages.

    Page text can carry lone surrogates that crash UTF-8 encoding —
    drop them here. HTML-escape so a value can never break the
    message's HTML parse (a raw "&" or "<" in a value would make
    Telegram reject the whole edit).
    """
    if value is None or value == "":
        return default
    text = str(value).encode("utf-8", errors="replace").decode("utf-8")
    return _html.escape(text, quote=False)


def pe(slot, fallback=None):
    """Premium-emoji span for an HTML message: the custom emoji id
    with its Unicode fallback inside the tag.

    The fallback is what renders when Telegram drops the custom
    icon (see the module header — this bot's owner has no Premium
    and the bot owns no Fragment usernames, so the premium icon is
    NOT guaranteed to render). Unknown slot -> plain fallback text.
    """
    entry = EMOJI.get(slot)
    if entry is None:
        return _html.escape(fallback or "")
    eid, fb = entry
    if not str(eid).isdigit():
        # An empty/invalid id makes Telegram reject the whole
        # message; plain fallback is always safe.
        return _html.escape(fallback or fb, quote=False)
    return '<tg-emoji emoji-id="%s">%s</tg-emoji>' % (
        eid, _html.escape(fallback or fb, quote=False))


def table_block(rows, max_value_len=60):
    """Monospace label/value table (lines only — wrap in <pre>).

    ``rows`` is a list of (label, value) pairs. The label column is
    padded to the widest label in the block so the values line up
    like the shop's profile table. Values are flattened to one line
    and truncated (the full value lives in the results file / the
    raw capture, never cut from the record itself).
    """
    flat = []
    for label, value in rows:
        text = " ".join(str(value).split())
        if len(text) > max_value_len:
            text = text[:max_value_len - 1] + "…"
        # Escape AFTER truncating (a raw "&" or "<" in a value would
        # break the message's HTML parse and Telegram would reject
        # the whole edit).
        flat.append((_html.escape(str(label), quote=False),
                     _html.escape(text, quote=False)))
    width = min(max((len(label) for label, _ in flat), default=0), 20)
    return "\n".join("%-*s  %s" % (width, label, value)
                     for label, value in flat)


def capture_card(title, sections, footer=None, title_slot="success",
                 title_fallback="✅"):
    """One rich capture/success message (HTML).

    ``title`` is the bold header line. ``sections`` is a list of
    dicts: {"header": str, "rows": [(label, value), ...],
    "bullets": [str, ...], "slot": emoji slot, "fallback": unicode}.
    A section may carry rows (rendered as a <pre> table), bullets
    (• lines, e.g. devices / profiles / login links), or both.
    ``footer`` is an optional trailing note (plain lines).
    """
    parts = ["<b>%s %s</b>" % (pe(title_slot, title_fallback),
                               _html.escape(title, quote=False)), ""]
    for sec in sections:
        sec = dict(sec)
        sec["rows"] = [(label, value) for label, value
                       in (sec.get("rows") or [])
                       if value is not None and str(value).strip()
                       not in ("", "—")
                       and not str(value).strip().startswith("— (")]
        if not sec["rows"] and not (sec.get("bullets") or []):
            continue
        header = sec.get("header")
        if header:
            icon = pe(sec.get("slot"), sec.get("fallback", ""))
            parts.append("<b>%s%s</b>" % (
                ("%s " % icon) if icon else "",
                _html.escape(header, quote=False)))
        rows = sec.get("rows") or []
        if rows:
            parts.append("<pre>%s</pre>" % table_block(rows))
        for bullet in (sec.get("bullets") or []):
            parts.append("• %s" % _html.escape(str(bullet),
                                                quote=False))
        parts.append("")
    if footer:
        for line in str(footer).splitlines():
            parts.append(_html.escape(line, quote=False))
    return "\n".join(parts).rstrip("\n")


def progress_bar(done, total, width=10):
    """Animated bar + percentage: ``▰▰▰▰▱▱▱▱▱▱ 40%``."""
    if total and total > 0:
        pct = max(0, min(100, int(done * 100 / total)))
    else:
        pct = 0
    filled = int(round(pct / 100.0 * width))
    return "%s%s %d%%" % ("▰" * filled, "▱" * (width - filled), pct)


def spinner(n):
    """Spinner frame for progress count ``n`` (deterministic)."""
    return SPINNER_FRAMES[int(n) % len(SPINNER_FRAMES)]


def ibtn(text, callback_data=None, url=None, slot=None):
    """Inline button with ONE premium icon and a plain-text label.

    The icon is icon_custom_emoji_id; ``text`` must NOT contain an
    emoji — Telegram renders the icon AND any emoji in the label,
    so a label emoji would show a second glyph (one emoji per
    button, per the owner's brief). If Telegram drops the icon,
    the button shows plain text — readable, never blank.
    """
    kwargs = {}
    entry = EMOJI.get(slot) if slot else None
    if entry is not None and str(entry[0]).isdigit():
        # Telegram rejects the ENTIRE keyboard when
        # icon_custom_emoji_id is not a valid number (an empty
        # string broke /start on 2026-12-15) — omit it instead.
        kwargs["icon_custom_emoji_id"] = entry[0]
    if url is not None:
        return InlineKeyboardButton(text, url=url, **kwargs)
    return InlineKeyboardButton(text, callback_data=callback_data,
                                **kwargs)


def rows_of_two(buttons):
    """Chunk a flat button list into rows of 2 (last row may be 1)."""
    return [buttons[i:i + 2] for i in range(0, len(buttons), 2)]


def no_session_card(service, cookie, steps_hint=None):
    """Rich "no session found" help card (HTML).

    What went wrong, what the file must contain (the session
    cookie), and short export steps. ``steps_hint`` overrides the
    default export steps (e.g. Max's space-separated export).
    """
    steps = steps_hint or [
        "Open %s in your browser while logged in." % service,
        "Export the cookies (Cookie-Editor / EditThisCookie → "
        "Export as .txt or .json).",
        "Send the exported file here.",
        "Do NOT log out — logging out kills the session.",
    ]
    lines = [
        "<b>%s No %s session found</b>"
        % (pe("error", "❌"), _html.escape(service, quote=False)),
        "",
        "That file has no <code>%s</code> session cookie, so I "
        "can't check an account from it." % _html.escape(cookie),
        "",
        "<b>What the file needs:</b>",
        "• the <code>%s</code> session cookie from a logged-in "
        "browser" % _html.escape(cookie),
        "",
        "<b>How to export it:</b>",
    ]
    lines.extend("• %s" % _html.escape(step, quote=False)
                 for step in steps)
    return "\n".join(lines)


DIVIDER = "─" * 24


def profile_card(username, user_id, membership, extra_rows=None):
    """Shop-style profile table for /start (honest fields only)."""
    rows = [("👤 Username", username or "—"),
            ("🆔 User ID", str(user_id) if user_id else "—"),
            ("👑 Membership", membership)]
    rows.extend(extra_rows or [])
    return "<pre>%s</pre>" % table_block(rows)


def intro_card(emoji, title, body_lines, footer=None):
    """Uniform service intro: title, divider, body, footer."""
    parts = ["<b>%s %s</b>" % (emoji, _html.escape(title, quote=False)),
             DIVIDER]
    parts.extend(body_lines)
    if footer:
        parts.extend(["", footer])
    return "\n".join(parts)


def _flag_emoji(country):
    """Flag emoji from a 2-letter country code, else 🌍."""
    code = str(country or "").strip().upper()
    # Capture country may be "Brazil (BR)" / "BR" / "Brazil 🇧🇷".
    if len(code) != 2 or not code.isalpha():
        import re as _re
        m = _re.search(r"\(([A-Z]{2})\)", code)
        if m:
            code = m.group(1)
        elif len(code) > 2 and code[:2].isalpha() and (
                len(code) == 2 or not code[2].isalpha()):
            code = code[:2]
        else:
            return "🌍"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


def mask_email(email):
    """a***@domain — never the full address in progress."""
    email = str(email or "").strip()
    if "@" not in email:
        return (email[:1] + "***") if email else "—"
    local, _, domain = email.partition("@")
    return "%s***@%s" % (local[:1] or "?", domain)


_ERROR_VERDICTS = ("network", "network_timeout", "timeout",
                   "rate_limited", "bot_blocked", "captcha",
                   "geo_blocked", "error", "failed")


def bad_error_counts(results):
    """(bad, errors): Bad = wrong/dead, Retrying = infra.
    Central classify.categorize decides (all services)."""
    c = classify.counts(results)
    return c["bad"], c["retrying"]


def category_counts(results):
    """Full Hits/Free/On-Hold/Expired/Bad/Retrying counts."""
    return classify.counts(results)


def last_hits_from_results(results, limit=5):
    """Recent premium hits as masked display lines.

    ``🇧🇷 a***@mail.com · MEGA FAN`` — email always masked,
    flag from capture country, plan/status when exposed.
    """
    out = []
    for r in results or []:
        capture = r.get("capture") or r.get("account") or {}
        # Last Hits = premium ACTIVE only; on-hold/expired/
        # free never appear here.
        if classify.categorize(r) != "hit":
            continue
        email = (capture.get("email") or capture.get("mail")
                 or r.get("email") or "")
        if not email and r.get("mailpass"):
            email = str(r["mailpass"]).split(":")[0]
        plan = (capture.get("plan") or capture.get("plan_name")
                or capture.get("subscription")
                or capture.get("status") or "Premium")
        country = (capture.get("country")
                   or capture.get("country_code")
                   or capture.get("countryCode") or "")
        out.append("%s %s · %s" % (
            _flag_emoji(country), mask_email(email),
            str(plan)[:28]))
    return out[-limit:]


def progress_card(service, done, total, hits=0, bad=0, free=0,
                  errors=0, elapsed_s=None, last_hits=None,
                  stage=None, on_hold=0, expired=0):
    """Bulk progress in Mohamad's exact boxed format, nothing more:

    ╔══════════════════╗
    ║ 🟢 CRUNCHYROLL CHECKER
    ╚══════════════════╝
    ⚙️ Scanning...
    [████░░░░░░] 40% · 176/440
    ┌ ✅ Hits: 12    ❌ Bad: 100
    └ 🆓 Free: 30    🔵 Retrying: 2
    ⚡ 85 acc/min · ⏱ 02:15 · 💎 6.8%
    🎯 Last Hits
    • 🇧🇷 a***@mail.com · MEGA FAN
    """
    total = int(total or 0)
    done = int(done or 0)
    pct = max(0, min(100, int(done * 100 / total))) if total else 0
    filled = int(round(pct / 10.0))
    bar = "█" * filled + "░" * (10 - filled)
    elapsed = max(0.0, float(elapsed_s or 0))
    speed = int(round(done / elapsed * 60)) if elapsed >= 1 else 0
    hit_rate = (hits * 100.0 / done) if done else 0.0
    title = "%s CHECKER" % str(service or "Service").upper()
    width = max(18, len(title) + 6)
    lines = [
        "<pre>╔%s╗\n║ 🟢 %s\n╚%s╝</pre>"
        % ("═" * width, _html.escape(title, quote=False),
           "═" * width),
        (stage if str(stage or "").startswith(("⏳", "▶️"))
         else "⚙️ Scanning..."),
        "<code>[%s]</code> <b>%d%%</b> · %d/%d"
        % (bar, pct, done, total),
        "┌ ✅ Hits: <b>%d</b>    ❌ Bad: <b>%d</b>" % (hits, bad),
        "└ 🆓 Free: <b>%d</b>    🔵 Retrying: <b>%d</b>"
        % (free, errors),
        "⏸ On-Hold: <b>%d</b>    ⌛ Expired: <b>%d</b>"
        % (on_hold, expired),
        "⚡ %d acc/min · ⏱ %02d:%02d · 💎 %.1f%%"
        % (speed, int(elapsed) // 60, int(elapsed) % 60,
           hit_rate),
        "🎯 <b>Last Hits</b>",
    ]
    hits_list = list(last_hits or [])[-5:]
    if hits_list:
        lines.extend("• %s" % _html.escape(str(h), quote=False)
                     for h in hits_list)
    else:
        lines.append("• —")
    return "\n".join(lines)
