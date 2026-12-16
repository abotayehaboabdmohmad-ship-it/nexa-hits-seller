"""Emoji layer: perfect Unicode set + optional Telegram custom emoji.

How premium/custom emoji work in the Bot API (researched 2026-12-15,
core.telegram.org/bots/api):
- Buttons: InlineKeyboardButton.icon_custom_emoji_id shows a custom
  emoji before the button text.
- Message text (HTML parse mode): <tg-emoji emoji-id="ID">glyph</tg-emoji>
  wraps a fallback glyph with a custom emoji entity.
- BOTH only render if the bot purchased additional usernames on
  Fragment, OR the bot owner has Telegram Premium and the message is
  sent directly by the bot to a private/group/supergroup chat.
  Otherwise Telegram silently drops them (proven earlier on
  @NexaOtpp_bot: neither condition held, icons never rendered).

So: default mode is "unicode" (always renders, everywhere). Admin can
store real custom-emoji IDs (from a premium emoji pack: forward a
message containing them / use a get-custom-emoji-id bot) and switch
mode to "custom" once the owner account has Premium or the bot has a
Fragment username. In custom mode buttons carry icon_custom_emoji_id
and message glyphs are wrapped in <tg-emoji>; the Unicode glyph stays
as the fallback text so nothing breaks if Telegram drops them.
"""

# One icon per concept, reused everywhere (not confetti).
ICONS = {
    "logo": "🔥",        # Crunchyroll flame
    "buy": "🛒",
    "stock": "📦",
    "price": "💲",
    "pay": "💳",
    "coin": "🪙",
    "orders": "🧾",
    "history": "📜",
    "admin": "🛠️",
    "add": "➕",
    "check": "✅",
    "dead": "💀",
    "free": "⚪",
    "premium": "👑",
    "plan": "🔥",
    "expiry": "⏳",
    "days": "📆",
    "renew": "♻️",
    "card": "💳",
    "paypal": "🅿️",
    "pix": "⚡",
    "upi": "📲",
    "country": "🌍",
    "streams": "📺",
    "profiles": "👥",
    "devices": "📱",
    "verified": "✅",
    "member": "🗓️",
    "loading": "⏳",
    "done": "🎉",
    "warn": "⚠️",
    "back": "⬅️",
    "cancel": "❌",
    "copy": "📋",
    "txid": "🔗",
    "wallet": "👛",
    "stats": "📊",
    "settings": "⚙️",
    "support": "💬",
    "clock": "🕐",
    "file": "📄",
    "replace": "🔄",
    "shield": "🛡️",
    "star": "⭐",
    "fire": "🔥",
    "money": "💵",
    "btc": "₿",
    "ltc": "Ł",
    "eth": "Ξ",
    "usdt": "💵",
    "trx": "🔺",
    "rocket": "🚀",
    "exitlag": "🚀",
    "paramount": "🏔️",
    "disney": "🏰",
    "capcut": "✂️",
    "lovable": "💜",
    "f1": "🏎️",
    "duolingo": "🦉",
    "shudder": "👻",
    "anghami": "🎵",
    "dazn": "🥊",
    "deezer": "🎧",
    "render": "☁️",
    "purevpn": "🛡️",
    "steam": "🎮",
    "watchit": "📺",
    "vyprvpn": "🐸",
    "tradingview": "📈",
    "cyberghost": "👻",
    "hotspotshield": "🔥",
    "tunnelbear": "🐻",
    "fox": "🦊",
    "vix": "📺",
    "nba": "🏀",
    "viki": "🎬",
    "hidive": "🌸",
    "amcplus": "📺",
    "bilibili": "📺",
    "pandora": "🎵",
    "kocowa": "🍥",
    "tabii": "🇹🇷",
    "plutotv": "🪐",
    "chaupal": "📺",
    "fastestvpn": "⚡",
    "expressvpn": "🔐",
    "piavpn": "🛡️",
    "plexpass": "🎬",
    "nordvpn": "🏔️",
    "chess": "♟️",
    "elevenlabs": "🎙️",
    "mistral": "🤖",
    "ipvanish": "🛡️",
    "ilovepdf": "❤️",
    "steam": "🎮",
    "watchit": "📺",
    "vyprvpn": "🐸",
    "tradingview": "📈",
    "cyberghost": "👻",
    "hotspotshield": "🔥",
    "tunnelbear": "🐻",
    "fox": "🦊",
    "vix": "📺",
    "nba": "🏀",
    "viki": "🎬",
    "hidive": "🌸",
    "amcplus": "📺",
    "bilibili": "📺",
    "expressvpn": "🔐",
    "piavpn": "🛡️",
    "plexpass": "🎬",
    "nordvpn": "🏔️",
    "chess": "♟️",
    "elevenlabs": "🎙️",
    "mistral": "🤖",
    "ipvanish": "🛡️",
    "ilovepdf": "❤️",
    "note": "📝",
    "hide": "🚫",
    "show": "👁️",
    "profile": "👤",
    "id": "🆔",
    "membership": "🏅",
    "spent": "💵",
    "sparkles": "✨",
    "shop": "🛍️",
    "home": "🏠",
    "tap": "👆",
    "users": "👥",
    "ban": "⛔",
    "unban": "✅",
    "trash": "🗑️",
    "broadcast": "📣",
    "audit": "🧾",
    "search": "🔎",
    "export": "📤",
    "refund": "↩️",
    "deliver": "🚚",
    "tag": "🏷️",
    "chart": "📈",
    "doc": "📄",
    "custom": "✏️",
    # GGSoma-style menu (Mohamad 2026-12-15)
    "invite": "🎁",
    "topup": "💲",
    "redeem": "🎟️",
    "policy": "🛡️",
    "help": "❓",
    "api": "🔌",
    "annual": "✅",
    "available": "🟢",
    "outofstock": "🔴",
}


class Emoji:
    """mode: 'unicode' (default) or 'custom'. custom_ids maps icon
    name -> custom emoji id (string)."""

    def __init__(self, mode="unicode", custom_ids=None):
        self.mode = mode if mode in ("unicode", "custom") else "unicode"
        self.custom_ids = dict(custom_ids or {})

    def glyph(self, name):
        return ICONS.get(name, "•")

    def text(self, name):
        """Icon for message text (HTML). Wrapped in <tg-emoji> only
        in custom mode with a known id; plain glyph otherwise."""
        g = self.glyph(name)
        cid = self.custom_ids.get(name)
        if self.mode == "custom" and cid:
            return '<tg-emoji emoji-id="%s">%s</tg-emoji>' % (cid, g)
        return g

    def button(self, name, label, callback_data, style=None):
        """Inline button dict. In unicode mode the glyph prefixes the
        label; in custom mode icon_custom_emoji_id is attached (the
        glyph stays in the label as fallback for clients/conditions
        where Telegram drops the custom icon)."""
        btn = {"text": "%s %s" % (self.glyph(name), label),
               "callback_data": callback_data}
        cid = self.custom_ids.get(name)
        if self.mode == "custom" and cid:
            btn["icon_custom_emoji_id"] = str(cid)
        if style in ("primary", "success", "danger"):
            btn["style"] = style
        return btn


def chunk_rows(buttons, per_row=2):
    buttons = list(buttons)
    return [buttons[i:i + per_row]
            for i in range(0, len(buttons), per_row)]


# No truncated buttons (Mohamad 2026-12-15 screenshot: country
# button showed "Any c..."). Phone-width budgets in display
# units (emoji/flag = 2, variation selectors/ZWJ = 0, else 1),
# calibrated from his screenshots: 3-per-row only fits ~9
# (icon + "Crunc..." truncated, IMG_6047 — products went
# 2-per-row), 2-per-row fits "💲 Top up balance"
# (17), 1-per-row fits ~36. fit_rows packs greedily up to
# per_row, dropping to fewer per row whenever a label would
# exceed the budget for that row size — long labels go full
# width instead of being ellipsis-cut by Telegram.
ROW_BUDGET = {1: 36, 2: 17, 3: 9, 4: 7}


def display_width(text):
    width = 0
    for ch in str(text or ""):
        o = ord(ch)
        if o in (0xFE0F, 0x200D) or 0x1F3FB <= o <= 0x1F3FF:
            continue  # variation selector / ZWJ / skin tone
        if o >= 0x1F000 or 0x2300 <= o <= 0x23FF or \
                0x2600 <= o <= 0x27BF or 0x2B00 <= o <= 0x2BFF:
            width += 2  # emoji / flag pair halves counted once
        else:
            width += 1
    # Regional-indicator flag = 2 codepoints but one glyph.
    flags = sum(1 for ch in str(text or "")
                if 0x1F1E6 <= ord(ch) <= 0x1F1FF)
    return width - flags


def fit_rows(buttons, per_row=2):
    rows, row = [], []
    for btn in buttons:
        w = display_width(btn.get("text", ""))
        while row and (len(row) >= per_row or
                       w > ROW_BUDGET.get(len(row) + 1, 11) or
                       any(display_width(b.get("text", "")) >
                           ROW_BUDGET.get(len(row) + 1, 11)
                           for b in row)):
            rows.append(row)
            row = []
        row.append(btn)
    if row:
        rows.append(row)
    return rows


def keyboard(rows):
    return {"inline_keyboard": rows}
