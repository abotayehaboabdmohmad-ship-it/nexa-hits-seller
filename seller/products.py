"""Product registry — generic config so more products plug in.

Each product: display name, emoji icon name, bundle size + bundle
price (cents), minimum quantity, checker concurrency, default
Notes/Hints. Admin can override price/min per product in settings
(price_<key>_cents = price per bundle, min_qty_<key>), hide/show a
product (hidden_<key>), and edit its notes (notes_<key>; empty =
the default below). See store.py.
"""
import difflib
import re
import unicodedata

PRODUCTS = {
    "crunchy": {
        "name": "Crunchyroll Premium",
        "short": "Crunchyroll",
        "icon": "logo",
        "annual": True,  # Annual subscriptions filter
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # 100 = $5
        "min_qty": 100,
        "concurrency": 4,            # conc8+ tarpits egress (2026-12-15)
        "cooldown_s": 15,
        "gentle_adaptive": True,  # rotation in crunchy.py; no full-batch cooling
        "qty_presets": (100, 200, 500, 1000),
        "banner": "assets/banner_crunchy.png",
        "tagline": "FAN / MEGA FAN / ULTIMATE FAN · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: FAN / MEGA FAN / ULTIMATE FAN "
            "mail:pass — free accounts are never stocked.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "paramount": {
        "name": "Paramount+ Premium",
        "short": "Paramount+",
        "icon": "paramount",
        "annual": True,  # Annual subscriptions filter
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # 100 = $5 (Mohamad 2026-12-15)
        "min_qty": 100,
        "concurrency": 4,            # single answering egress; 8 tarpits it
        "cooldown_s": 30,
        "gentle_adaptive": True,  # rotation benches throttled egress
        "qty_presets": (100, 200, 500, 1000),
        "banner": "assets/banner_paramount.png",
        "tagline": "Essential / with SHOWTIME · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Essential / with SHOWTIME mail:pass "
            "— free accounts are never stocked.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "exitlag": {
        "name": "ExitLag",
        "short": "ExitLag",
        "icon": "rocket",
        "bundle_qty": 10,
        "bundle_price_cents": 300,   # 10 = $3
        "min_qty": 10,
        # Checker-proven safe rate: 16 throttles the ExitLag API /
        # egress after ~80 fast checks; 6 runs ~70/min cleanly.
        "concurrency": 6,
        "pace_s": 0.05,              # gentle submission pacing
        "cooldown_s": 90,            # first throttle cooldown
        "max_cooldown_cycles": 6,    # 90s, then 180s, in-process
        "qty_presets": (10, 25, 50, 100),
        "banner": "assets/banner_exitlag.png",
        "tagline": "Active subscription · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Active only: ExitLag mail:pass with a live "
            "subscription — expired/free never stocked.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "disney": {
        "name": "Disney+ Premium",
        "short": "Disney+",
        "icon": "disney",
        "annual": True,  # Annual subscriptions filter
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 100,
        "concurrency": 12,
        "qty_presets": (100, 200, 500, 1000),
        "banner": "assets/banner_disney.png",
        "tagline": "Active subscriber · bundle/ads tier · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Disney+ mail:pass with an active "
            "subscription — free accounts are never stocked.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "capcut": {
        "name": "CapCut Pro",
        "short": "CapCut",
        "icon": "capcut",
        "annual": True,  # Annual subscriptions filter
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 10,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_capcut.png",
        "tagline": "Pro / Team / Ultra · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: CapCut mail:pass with an active "
            "Pro/Team subscription — free accounts are never "
            "stocked.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "lovable": {
        "name": "Lovable",
        "short": "Lovable",
        "icon": "lovable",
        "annual": True,  # Annual subscriptions filter
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 10,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_lovable.png",
        "tagline": "Pro / Business · credits · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Lovable mail:pass with an active "
            "paid plan — free accounts are never "
            "stocked.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "f1": {
        "name": "Formula 1 TV",
        "short": "Formula 1",
        "icon": "f1",
        "annual": True,  # Annual subscriptions filter
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 12,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_f1.png",
        "tagline": "F1 TV Pro / Access · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Formula 1 mail:pass with an "
            "active F1 TV subscription — free accounts are "
            "never stocked.\n"
            "• Delivery: .txt file, one pipe line per "
            "account, full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; "
            "dead replaced, else remainder owed/refunded."),
    },
    "duolingo": {
        "name": "Duolingo Super",
        "short": "Duolingo",
        "icon": "duolingo",
        "annual": True,  # Annual subscriptions filter
        "bundle_qty": 1,
        "bundle_price_cents": 25,   # $0.25/account always (Mohamad rule 2026-12-08)
        "min_qty": 1,
        "concurrency": 12,
        "cooldown_s": 60,
        "gentle_adaptive": True,  # infra blips must not collapse window
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_duolingo.png",
        "tagline": "Super / Family · streak · XP · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Duolingo mail:pass with active "
            "Super/Family — free accounts are never stocked.\n"
            "• Price: $0.25 per account always.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture (expiry, family, streak, XP) + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "shudder": {
        "name": "Shudder Premium",
        "short": "Shudder",
        "icon": "shudder",
        "annual": True,  # Annual subscriptions filter
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 8,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_shudder.png",
        "tagline": "Active licence · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Shudder mail:pass with an active "
            "licence — free accounts are never stocked.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "anghami": {
        "name": "Anghami Plus",
        "short": "Anghami",
        "icon": "anghami",
        "annual": True,  # Annual subscriptions filter
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 8,            # checker-proven bulk rate
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_anghami.png",
        "tagline": "Plus / Gold / Family / Student · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Anghami mail:pass with an active "
            "Plus/Gold/Family/Student plan — free accounts are "
            "never stocked.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture (real plan, expiry, family) + country "
            "flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "dazn": {
        "name": "DAZN Premium",
        "short": "DAZN",
        "icon": "dazn",
        "annual": True,  # Annual subscriptions filter
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 4,            # checker-proven bulk rate
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_dazn.png",
        "tagline": "Active plan · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: DAZN mail:pass with an active "
            "paid plan — free accounts are never stocked.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture (plan, expiry, payment) + country "
            "flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "deezer": {
        "name": "Deezer Premium",
        "short": "Deezer",
        "icon": "deezer",
        "annual": True,  # Annual subscriptions filter
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 1,  # fr-www rate limit: pace+rotate
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_deezer.png",
        "tagline": "Premium / Family / Duo / Student · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Deezer mail:pass with an active "
            "paid offer (Premium/Family/Duo/Student) — free "
            "accounts are never stocked.\n"
            "• Family accounts include members, free slots "
            "and the family invite link when available.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "render": {
        "name": "Render",
        "short": "Render",
        "icon": "render",
        "bundle_qty": 1,
        "bundle_price_cents": 500,   # PLACEHOLDER $5/account
        "min_qty": 1,
        "concurrency": 10,           # egress-rotated signIn; cleanup only hits
        "pace_s": 0,
        "cooldown_s": 30,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50),
        "banner": "assets/banner_render.png",
        "tagline": "Paid plan / linked card · clean · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Qualifying only: paid subscription OR linked "
            "card — free Hobby with no card never stocked.\n"
            "• Clean: projects + API keys deleted on add; "
            "final test (fresh login, plan/card, zero "
            "projects/keys, billing ACTIVE) before listing.\n"
            "• Delivery: original mail:pass, .txt file, one "
            "pipe line per account, full capture. Change "
            "email/password in Render settings after.\n"
            "• Country: billing country reserved & delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; "
            "dead replaced, else remainder owed/refunded."),
    },
    "purevpn": {
        "name": "PureVPN Premium",
        "short": "PureVPN",
        "icon": "purevpn",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 8,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_purevpn.png",
        "tagline": "VPN + proxy creds tested · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: PureVPN mail:pass with an active "
            "paid subscription — free accounts never stocked.\n"
            "• Capture includes plan/expiry/payment/devices, "
            "dedicated IP, port forwarding, add-ons and proxy "
            "username/password/hosts with a live proxy test.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "steam": {
        "name": "Steam Account",
        "short": "Steam",
        "icon": "steam",
        "bundle_qty": 1,
        "bundle_price_cents": 6,   # $0.06/account any-plan (Mohamad 2026-12-15)
        "min_qty": 1,
        "concurrency": 4,            # only ~2 egresses reach Steam
        "pace_s": 0,
        "cooldown_s": 120,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50),
        "banner": "assets/banner_steam.png",
        "tagline": "Plans by games · wallet · clean bans",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · user:pass",
        "notes": (
            "• Plans organized: by games count (1-5 / 6-20 / "
            "21-50 / 50+ / 100+ games), by specific game "
            "(search stock games list), clean bans, or wallet "
            "balance.\n"
            "• Only accounts with games/wallet and NO Steam "
            "Guard are stocked — Guard accounts go to the "
            "twofa file, never sold.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture (117 fields) with games list + "
            "country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "watchit": {
        "name": "Watchit Premium",
        "short": "Watchit",
        "icon": "watchit",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 200,   # 100 = $2 (Mohamad 2026-12-15)
        "min_qty": 1,
        "concurrency": 1,  # flows continuously; 2 cooled (2026-12-15)
        "pace_s": 0.5,
        "cooldown_s": 20,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_watchit.png",
        "tagline": "Premium bundle · screens/profiles · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Watchit mail:pass with an active "
            "paid bundle — free accounts never stocked.\n"
            "• Capture includes plan/status/expiry, payment, "
            "screens, profiles and country.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "vyprvpn": {
        "name": "VyprVPN Premium",
        "short": "VyprVPN",
        "icon": "vyprvpn",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 1,
        "pace_s": 1.0,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_vyprvpn.png",
        "tagline": "Premium VPN · devices · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: VyprVPN mail:pass with an active "
            "paid subscription — free/expired/2FA/problem "
            "accounts never stocked.\n"
            "• Capture includes plan/status/expiry, payment, "
            "devices/connections and country.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "tradingview": {
        "name": "TradingView Premium",
        "short": "TradingView",
        "icon": "tradingview",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 6,
        "pace_s": 0,
        "cooldown_s": 30,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_tradingview.png",
        "tagline": "Essential/Plus/Premium · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: TradingView mail:pass with an active "
            "paid subscription — free/expired/2FA/problem "
            "accounts never stocked.\n"
            "• Capture includes plan/status/expiry, payment, "
            "expiry/days, billing cycle and username.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "cyberghost": {
        "name": "CyberGhost Premium",
        "short": "CyberGhost",
        "icon": "cyberghost",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 1,
        "pace_s": 1.0,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_cyberghost.png",
        "tagline": "Premium VPN · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · user:pass",
        "notes": (
            "• Premium only: CyberGhost user:pass with explicit "
            "active-subscription proof (future expiry) — "
            "free/expired/plan-unknown/2FA/problem never stocked.\n"
            "• Capture includes plan/status/expiry/days, payment, "
            "card brand/last4, devices and dedicated IP.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "hotspotshield": {
        "name": "Hotspot Shield Premium",
        "short": "Hotspot",
        "icon": "hotspotshield",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 4,
        "pace_s": 0.25,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_hotspotshield.png",
        "tagline": "Premium VPN · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Hotspot Shield mail:pass with "
            "active Premium plan — Basic/expired/2FA/problem "
            "never stocked.\n"
            "• Capture includes plan/status/expiry/days, "
            "auto-renew, payment, devices, family and "
            "country+flag.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "tunnelbear": {
        "name": "TunnelBear Premium",
        "short": "TunnelBear",
        "icon": "tunnelbear",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 4,
        "pace_s": 0.25,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_tunnelbear.png",
        "tagline": "Premium VPN · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: TunnelBear mail:pass with "
            "active Giant/Grizzly plan — Free/expired/2FA/problem "
            "never stocked.\n"
            "• Capture includes plan/bear type/payment status, "
            "expiry/days, data left/cap, MFA, payment and "
            "country+flag.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "fox": {
        "name": "FOX One Premium",
        "short": "FOX One",
        "icon": "fox",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 2,
        "pace_s": 0.5,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_fox.png",
        "tagline": "Plan/provider/expiry · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: FOX One mail:pass with an active paid "
            "subscription — free/expired/plan-unknown/2FA/problem "
            "never stocked.\n"
            "• Capture includes plan/provider/status/expiry/days, "
            "auto-renew, price, payment, card brand/last4, "
            "country flag and devices.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "vix": {
        "name": "ViX Premium",
        "short": "ViX",
        "icon": "vix",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 8,
        "pace_s": 0,
        "cooldown_s": 30,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_vix.png",
        "tagline": "Plan/provider/expiry · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: ViX mail:pass with an active paid "
            "subscription — free/expired/paused/plan-unknown/2FA/"
            "problem never stocked.\n"
            "• Capture includes plan/planId/provider/status/"
            "expiry/days, auto-renew, price, payment, card "
            "brand/last4 and country flag.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "nba": {
        "name": "NBA League Pass Premium",
        "short": "NBA",
        "icon": "nba",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 4,
        "pace_s": 0,
        "cooldown_s": 15,
        "gentle_adaptive": True,  # rotation in nba.py; no full-batch cooling
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_nba.png",
        "tagline": "League Pass plan/expiry · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: NBA mail:pass with an Active "
            "League Pass subscription — free/expired/on-hold/"
            "plan-unknown/2FA/problem never stocked.\n"
            "• Capture includes plan/status/expiry/days, next "
            "billing, auto-renew, trial, price/currency, "
            "payment, country flag, member since and favorite "
            "teams/players.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "hidive": {
        "name": "HIDIVE Premium",
        "short": "HIDIVE",
        "icon": "hidive",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 2,
        "pace_s": 0.5,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_hidive.png",
        "tagline": "Plan/expiry/payment · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: HIDIVE mail:pass with an ACTIVE "
            "Dice licence — free/expired/on-hold/plan-unknown/"
            "2FA/problem never stocked.\n"
            "• Capture includes plan/family/status/expiry/days, "
            "auto-renew, trial, price/renewal, payment "
            "brand/last4, concurrency/downloads, country flag "
            "and member since.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "amcplus": {
        "name": "AMC+ Premium",
        "short": "AMC+",
        "icon": "amcplus",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 2,
        "pace_s": 0.5,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_amcplus.png",
        "tagline": "Plan/expiry · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: AMC+ mail:pass with an ACTIVE "
            "Dice licence — free/expired/on-hold/plan-unknown/"
            "2FA/problem never stocked.\n"
            "• Capture includes status/state, plan code/display, "
            "trial, price/paid/renewal, store, billing/"
            "entitlement, auto-renew, promo, payment "
            "brand/last4, concurrency/downloads, country flag "
            "and member since.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "viki": {
        "name": "Viki Premium",
        "short": "Viki",
        "icon": "viki",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 2,
        "pace_s": 0.5,
        "cooldown_s": 60,
        "gentle_adaptive": True,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_viki.png",
        "tagline": "Viki Pass plan/expiry · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Viki mail:pass with explicit "
            "Viki Pass subscriber proof — free/expired/"
            "on-hold/plan-unknown/2FA/problem never stocked.\n"
            "• Capture includes plan/plan code/status/expiry/"
            "days, auto-renew, trial, price, payment, country "
            "flag, username and member since.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "pandora": {
        "name": "Pandora Premium",
        "short": "Pandora",
        "icon": "pandora",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 2,
        "pace_s": 0.5,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_pandora.png",
        "tagline": "Plus / Premium / Family / Student · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Pandora mail:pass with an "
            "explicit active paid plan (Plus/Premium/Family/"
            "Student) — free/expired/plan-unknown/2FA/problem "
            "never stocked.\n"
            "• Capture: plan/status/expiry/days, auto-renew, "
            "price, payment brand/last4, country+flag, "
            "username, member since, devices.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "kocowa": {
        "name": "KOCOWA Premium",
        "short": "KOCOWA",
        "icon": "kocowa",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 12,
        "pace_s": 0,
        "cooldown_s": 30,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_kocowa.png",
        "tagline": "Entitlement · product · expiry · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: KOCOWA mail:pass with "
            "is_entitle + entitlement/product and future "
            "expiry — free/expired/plan-unknown/2FA/problem "
            "never stocked.\n"
            "• Capture: entitlement/product/period, status, "
            "expiry/days, country+flag, username, verified.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "tabii": {
        "name": "Tabii Premium",
        "short": "Tabii",
        "icon": "tabii",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 8,
        "pace_s": 0,
        "cooldown_s": 30,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_tabii.png",
        "tagline": "Premium plan · expiry · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Tabii mail:pass with an "
            "explicit active paid subscription — free/"
            "expired/plan-unknown/2FA/problem never stocked.\n"
            "• Capture: plan/status/expiry/days, auto-renew, "
            "price, payment brand/last4, country+flag, "
            "profiles, devices, member since.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "plutotv": {
        "name": "Pluto TV Premium",
        "short": "Pluto TV",
        "icon": "plutotv",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 8,
        "pace_s": 0,
        "cooldown_s": 30,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_plutotv.png",
        "tagline": "Package · profiles · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Pluto TV accounts are free ad-supported; "
            "premium only if a paid package is proven — "
            "free/expired/plan-unknown/2FA/problem never "
            "stocked as premium.\n"
            "• Capture: package/plan/status, country+flag, "
            "profiles, language, member since.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "chaupal": {
        "name": "Chaupal Premium",
        "short": "Chaupal",
        "icon": "chaupal",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 8,
        "pace_s": 0,
        "cooldown_s": 30,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_chaupal.png",
        "tagline": "Package · expiry · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Chaupal mail:pass with an "
            "explicit package and future expiry — free/"
            "expired/plan-unknown/2FA/problem never "
            "stocked.\n"
            "• Capture: package/plan type, status, "
            "expiry/days, price/currency, streams, payment "
            "gateway, country+flag, username, verified, "
            "devices.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "fastestvpn": {
        "name": "FastestVPN Premium",
        "short": "FastestVPN",
        "icon": "fastestvpn",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 1,
        "pace_s": 3,
        "cooldown_s": 30,
        "gentle_adaptive": True,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_fastestvpn.png",
        "tagline": "Plan · expiry · lifetime · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: FastestVPN mail:pass with an "
            "explicit subscription and future/lifetime expiry — free/"
            "expired/plan-unknown/2FA/problem never "
            "stocked.\n"
            "• Capture: plan/billing type, status, "
            "expiry/days/lifetime, devices, price/currency, "
            "payment gateway, country+flag, username, verified.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "bilibili": {
        "name": "Bilibili Premium",
        "short": "Bilibili",
        "icon": "bilibili",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 4,
        "pace_s": 0,
        "cooldown_s": 30,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_bilibili.png",
        "tagline": "VIP plan/expiry · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Bilibili.tv mail:pass with an "
            "explicit valid-until VIP tag and future expiry — "
            "free/expired/plan-unknown/2FA/problem never "
            "stocked.\n"
            "• Capture includes plan/VIP type/status/expiry/"
            "days, validity, VIP tags, benefits, username and "
            "account ID.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "expressvpn": {
        "name": "ExpressVPN Premium",
        "short": "ExpressVPN",
        "icon": "expressvpn",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 2,
        "pace_s": 1.0,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_expressvpn.png",
        "tagline": "Plan/expires/license · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: ExpressVPN mail:pass with an "
            "explicit active subscription and future expiry — "
            "free/expired/plan-unknown/email-OTP/problem never "
            "stocked.\n"
            "• Capture: plan, expires/days, auto-renew, "
            "payment/last4/brand/card-exp, price, license, "
            "OVPN, PPTP, status, devices, country.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "piavpn": {
        "name": "PIA VPN Premium",
        "short": "PIA VPN",
        "icon": "piavpn",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 12,   # checker conc14; 5 egress rotate
        "pace_s": 0,
        "cooldown_s": 30,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_piavpn.png",
        "tagline": "Plan/expiry/days · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · user:pass",
        "notes": (
            "• Premium only: PIA VPN user:pass with an "
            "explicit active subscription or future expiry — "
            "free/expired/plan-unknown/2FA/problem never "
            "stocked.\n"
            "• Capture: plan, active, expiry/days, "
            "auto-renew, payment/last4, devices, dedicated "
            "IP, username, email, country, member since.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "plexpass": {
        "name": "Plex TV Premium",
        "short": "Plex TV",
        "icon": "plexpass",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 6,
        "pace_s": 0.2,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_plexpass.png",
        "tagline": "Account + plan/expiry · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Plex TV mail:pass with an "
            "explicit active Plex Pass — "
            "free/expired/plan-unknown/2FA/problem never "
            "stocked.\n"
            "• Capture: full account — username, email, "
            "name, country, locale, member since, roles, "
            "entitlements, services, plan/Plex Pass, "
            "expiry/days, auto-renew, payment, price, home "
            "members, devices, servers, profile.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "nordvpn": {
        "name": "NordVPN Premium",
        "short": "NordVPN",
        "icon": "nordvpn",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 2,
        "pace_s": 1.0,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_nordvpn.png",
        "tagline": "Plan/expiry/DaysLeft · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: NordVPN mail:pass with an "
            "explicit VPN service and future expiry — "
            "free/expired/plan-unknown/2FA/problem never "
            "stocked.\n"
            "• Capture: plan, expiry, DaysLeft, auto-renew, "
            "services, dedicated IP, email verified, "
            "country, member since.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "chess": {
        "name": "Chess.com Premium",
        "short": "Chess.com",
        "icon": "chess",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 4,
        "pace_s": 0.5,
        "cooldown_s": 30,
        "gentle_adaptive": True,  # rotation+breaker in chess.py; no 60s full-batch cooling
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_chess.png",
        "tagline": "Gold/Platinum/Diamond · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Chess.com mail:pass with an "
            "explicit Gold/Platinum/Diamond membership — "
            "free/expired/plan-unknown/2FA/problem never "
            "stocked.\n"
            "• Capture: plan, expiry, DaysLeft, auto-renew, "
            "payment/last4, username, ratings, country, "
            "followers, member since.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
    "ipvanish": {
        "name": "IPVanish Premium",
        "short": "IPVanish",
        "icon": "ipvanish",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 8,
        "pace_s": 0,
        "cooldown_s": 30,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_ipvanish.png",
        "tagline": "Active paid plan · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: IPVanish mail:pass with isActive + explicit paid plan/product — free/expired/trial/2FA/problem never stocked.\n"
            "• Capture: plan/planType/products, status, expiry/DaysLeft, auto-renew, price, payment brand/last4, country, username, member since.\n"
            "• Delivery: .txt file, one pipe line per account, full capture.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead replaced, else remainder owed/refunded."),
    },
    "mistral": {
        "name": "Mistral AI Premium",
        "short": "Mistral AI",
        "icon": "mistral",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 8,
        "pace_s": 0,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_mistral.png",
        "tagline": "Paid plan · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: Mistral AI mail:pass with an explicit paid API/chat/code plan — free/plan-unknown/2FA/problem never stocked.\n"
            "• Capture: plan/API/chat/code, expiry/DaysLeft, credits, API keys/chats/sessions count, payment/last4, country, member since.\n"
            "• Delivery: .txt file, one pipe line per account, full capture.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead replaced, else remainder owed/refunded."),
    },
    "elevenlabs": {
        "name": "ElevenLabs Premium",
        "short": "ElevenLabs",
        "icon": "elevenlabs",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 5,
        "pace_s": 0.5,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_elevenlabs.png",
        "tagline": "Creator/Pro/Scale · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: explicit paid tier "
            "(Starter/Go/Creator/Pro/Business/Scale) + "
            "active — free/trial/2FA/unverified/problem "
            "never stocked.\n"
            "• Capture: tier, expiry/DaysLeft, auto-renew, "
            "price, payment/last4, credits, voice slots, "
            "country, username, member since.\n"
            "• Delivery: .txt, one pipe line/account.\n"
            "• Warranty: re-checked pre-pay & delivery; "
            "dead replaced or refunded."),
    },
    "ilovepdf": {
        "name": "iLovePDF Premium",
        "short": "iLovePDF",
        "icon": "ilovepdf",
        "annual": True,
        "bundle_qty": 100,
        "bundle_price_cents": 500,   # PLACEHOLDER 100 = $5
        "min_qty": 1,
        "concurrency": 1,
        "pace_s": 1.0,
        "cooldown_s": 60,
        "qty_presets": (1, 3, 5, 7, 10, 25, 50, 100),
        "banner": "assets/banner_ilovepdf.png",
        "tagline": "Premium/Business · full capture",
        "warranty": "Checked pre-pay · dead replaced",
        "type": "Ready Account · mail:pass",
        "notes": (
            "• Premium only: iLovePDF mail:pass with an active "
            "Premium/Business subscription — free/problem "
            "accounts never stocked.\n"
            "• Capture includes plan/status, billing cycle, "
            "payment brand/last4, team users, signatures left "
            "and country.\n"
            "• Delivery: .txt file, one pipe line per account, "
            "full capture + country flag.\n"
            "• Country: your pick (or Any) is reserved & "
            "delivered.\n"
            "• Warranty: re-checked pre-pay & at delivery; dead "
            "replaced, else remainder owed/refunded."),
    },
}


# Steam plans (Mohamad 2026-12-15: buyer chooses a game or how
# many games, plans organized). Prices per account, scaled from
# his scale 2026-12-15 19:33 IST: any $0.06, 1-5 $0.01,
# 6-20 $0.03, 21-50 $0.05, 50+ $0.08, 100+ $0.10; every plan
# is admin-configurable via its price_steam_<plan>_cents setting
# (Admin -> Set Price -> Steam -> plan).
STEAM_PLANS = {
    "any": {"label": "🎮 Any Steam account",
            "price_cents": 6},
    "g1-5": {"label": "🎲 1–5 games", "price_cents": 1},
    "g6-20": {"label": "🎯 6–20 games", "price_cents": 3},
    "g21-50": {"label": "🔥 21–50 games", "price_cents": 5},
    "g50p": {"label": "👑 50+ games", "price_cents": 8},
    "g100p": {"label": "💎 100+ games", "price_cents": 10},
    "clean": {"label": "🛡️ Clean (no bans)",
              "price_cents": 6},
    "wallet": {"label": "💰 With wallet balance",
               "price_cents": 3},
}
STEAM_GAME_PLAN_PRICE_CENTS = 6  # specific game $0.06

# plan code -> admin setting key holding its price override
STEAM_PLAN_SETTING_KEYS = {
    "any": "price_steam_cents",
    "g1-5": "price_steam_g1_5_cents",
    "g6-20": "price_steam_g6_20_cents",
    "g21-50": "price_steam_g21_50_cents",
    "g50p": "price_steam_g50p_cents",
    "g100p": "price_steam_g100p_cents",
    "clean": "price_steam_clean_cents",
    "wallet": "price_steam_wallet_cents",
    "game": "price_steam_game_cents",
}


def steam_plan_label(plan, game_name=None):
    if not plan:
        return STEAM_PLANS["any"]["label"]
    if plan in STEAM_PLANS:
        return STEAM_PLANS[plan]["label"]
    if str(plan).startswith("game"):
        if game_name:
            return "🎯 %s" % game_name
        return "🎯 Game #%s" % str(plan)[4:]
    return str(plan)


# Buyer game search (Mohamad 2026-12-15: focus on finding a
# game, how the buyer searches). Partial / case / punctuation /
# typo / abbreviation tolerant, ranked, over stocked games only.
STEAM_GAME_ALIASES = {
    730: ("cs2", "cs", "csgo", "cs go", "counter strike",
          "counter strike 2", "counter strike global offensive"),
    570: ("dota", "dota2", "dota 2"),
    440: ("tf2", "team fortress", "team fortress 2"),
    578080: ("pubg", "battlegrounds"),
    271590: ("gta", "gta5", "gta 5", "gta v",
             "grand theft auto 5"),
    1172470: ("apex", "apex legends"),
    359550: ("r6", "rainbow six", "siege"),
    1085660: ("destiny", "destiny2", "destiny 2"),
    381210: ("dbd", "dead by daylight"),
    4000: ("gmod", "garrys mod"),
    550: ("l4d2", "left 4 dead 2"),
    252950: ("rocket league",),
    1174180: ("rdr2", "red dead", "red dead redemption 2"),
    1245620: ("elden ring",),
    1091500: ("cyberpunk", "cyberpunk 2077"),
    292030: ("witcher", "witcher 3"),
    489830: ("skyrim",),
    346110: ("ark", "ark survival evolved"),
    1086940: ("bg3", "baldurs gate", "baldurs gate 3"),
    553850: ("helldivers", "helldivers 2"),
    367520: ("hollow knight",),
    945360: ("among us",),
    1966720: ("lethal company",),
}
_DROP_TOKENS = {"the", "edition", "remastered", "definitive",
                "complete", "collection", "game", "of", "year"}


def _norm_game(text):
    text = unicodedata.normalize("NFKD", str(text or ""))
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = text.lower().replace("&", " and ")
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return " ".join(t for t in text.split()
                    if t not in _DROP_TOKENS)


def _game_score(appid, name, query):
    q = _norm_game(query)
    if not q:
        return 0
    n = _norm_game(name)
    aliases = [_norm_game(a) for a in
               STEAM_GAME_ALIASES.get(int(appid), ())]
    if q == n:
        return 100
    if q in aliases:
        return 98
    if n.startswith(q):
        return 92
    if q in n:
        return 88
    qt, nt = q.split(), n.split()
    if qt and all(any(t.startswith(x) for t in nt) for x in qt):
        return 84
    initials = "".join(t[0] for t in nt if t)
    if len(q.replace(" ", "")) >= 2 and \
            initials.startswith(q.replace(" ", "")):
        return 82
    if any(q in a or a.startswith(q) for a in aliases):
        return 80
    overlap = len(set(qt) & set(nt))
    if overlap:
        return 65 + 10 * overlap // max(1, len(qt))
    ratio = difflib.SequenceMatcher(None, q, n).ratio()
    token_ratio = max(
        [difflib.SequenceMatcher(None, q, t).ratio()
         for t in nt] or [0])
    return int(70 * max(ratio, token_ratio))


def search_steam_games(games, query, min_score=52):
    """[(appid,name,count)] ranked for a buyer query: exact >
    prefix > substring > token-prefix > initials/alias > fuzzy
    typo, then stock count. Empty query = top games as-is."""
    games = list(games or [])
    if not _norm_game(query):
        return games
    scored = [(_game_score(a, name, query), a, name, n)
              for a, name, n in games]
    scored = [x for x in scored if x[0] >= min_score]
    scored.sort(key=lambda x: (-x[0], -x[3], x[2].lower()))
    return [(a, name, n) for _s, a, name, n in scored]


def suggest_steam_games(games, query, limit=5):
    """Closest stocked games for a no-results query."""
    scored = [(_game_score(a, name, query), a, name, n)
              for a, name, n in (games or [])]
    scored.sort(key=lambda x: (-x[0], -x[3], x[2].lower()))
    return [(a, name, n) for s, a, name, n in scored[:limit]
            if s >= 30]


def steam_plan_price_cents(plan, get_setting=None):
    """Per-account price for a Steam plan. With get_setting
    (store.get_setting) the admin override wins; otherwise the
    products.py default above."""
    if plan in STEAM_PLANS:
        code, default = plan, STEAM_PLANS[plan]["price_cents"]
    elif plan and str(plan).startswith("game"):
        code, default = "game", STEAM_GAME_PLAN_PRICE_CENTS
    else:
        code, default = "any", STEAM_PLANS["any"]["price_cents"]
    if get_setting is not None:
        try:
            return int(get_setting(
                STEAM_PLAN_SETTING_KEYS[code], str(default)))
        except (TypeError, ValueError):
            return default
    return default


def steam_plan_match(cap, plan):
    """True when a stocked Steam capture satisfies the plan.
    Unknown games never match a games range; clean needs known
    clean evidence; wallet needs a positive balance; a specific
    game needs its appid in the owned list."""
    cap = cap or {}
    if not plan or plan == "any":
        return True
    games = cap.get("games_count")
    if plan == "g1-5":
        return isinstance(games, int) and 1 <= games <= 5
    if plan == "g6-20":
        return isinstance(games, int) and 6 <= games <= 20
    if plan == "g21-50":
        return isinstance(games, int) and 21 <= games <= 50
    if plan == "g50p":
        return isinstance(games, int) and 51 <= games <= 99
    if plan == "g100p":
        return isinstance(games, int) and games >= 100
    if plan == "clean":
        return cap.get("clean_account") is True
    if plan == "wallet":
        try:
            return float(cap.get("wallet_amount") or 0) > 0
        except (TypeError, ValueError):
            return False
    if str(plan).startswith("game"):
        try:
            appid = int(str(plan)[4:])
        except ValueError:
            return False
        owned = cap.get("games_appids") or []
        return appid in owned or str(appid) in [
            str(a) for a in owned]
    return False


def qty_ladder(stock, min_qty=1, presets=()):
    """Smart quantity presets from available stock (Mohamad
    2026-12-15: "حسب الارقام موجود مثلا 1 3 5 7 10 هيك متطور").

    Returns buyable quantities below stock; the caller appends
    All(stock). Examples: stock 10 -> [1, 3, 5, 7] (+All 10),
    stock 52 -> [5, 10, 25, 50] (+All 52), stock 439 with
    presets (100, 200, 500, 1000) -> [100, 200, 300] (+All 439).
    Nothing above stock is ever offered."""
    stock = int(stock or 0)
    if stock <= 1:
        return []
    # Product presets that fit, plus one nice step above the
    # largest fitting preset when stock runs well past it.
    ladder = [q for q in (presets or ()) if 1 <= q < stock]
    nice = (1, 2, 3, 5, 7, 10, 15, 20, 25, 30, 40, 50, 75, 100,
            150, 200, 250, 300, 400, 500, 750, 1000, 1500, 2000,
            2500, 3000, 4000, 5000, 7500, 10000, 15000, 20000,
            25000, 50000)
    if ladder:
        top = max(ladder)
        for q in nice:
            if q >= top * 1.5 and q < stock:
                ladder.append(q)
                break
        # Very deep stock: keep climbing the nice ladder.
        while len(ladder) < 6 and max(ladder) * 3 < stock:
            nxt = [q for q in nice if q >= max(ladder) * 2]
            if not nxt or nxt[0] >= stock:
                break
            ladder.append(nxt[0])
        return sorted(set(ladder))
    # No preset fits (small stock): scaled small ladder.
    if stock <= 10:
        cand = (1, 3, 5, 7)
    elif stock <= 20:
        cand = (1, 5, 10, 15)
    elif stock <= 60:
        cand = (5, 10, 25, 50)
    elif stock <= 100:
        cand = (10, 25, 50, 75)
    else:
        cand = tuple(q for q in nice if q < stock)
        # keep at most 5, spread across the range
        while len(cand) > 5:
            cand = cand[::2] if len(cand) > 6 else cand[1:]
    return [q for q in cand if 1 <= q < stock]


def get(key):
    return PRODUCTS[key]


def keys():
    return list(PRODUCTS)