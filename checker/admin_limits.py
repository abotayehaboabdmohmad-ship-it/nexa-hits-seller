"""Admin-managed per-user check line limits.

The admin (/admin panel in bot.py) sets how many lines/accounts a
normal user may check per batch, per service — any number, e.g.
10 / 50 / 100 / 500 / 1000 / custom — plus optional per-user
overrides. Persisted in a mode-600 JSON file next to bot.py
(ADMIN_LIMITS_PATH overrides, tests use it) so limits survive
restarts. BetArabia and TikTok are fixed at 1 (single-account
only) and can never be raised here. For mail:pass services the
admin's own batch cap is max(service hard cap, configured limit),
so raising a limit in /admin raises his cap too (HARD_CAP ceiling).
"""

from __future__ import annotations

import json
import os

# service key -> (display name, default limit for normal users)
SERVICES = {
    "netflix": ("Netflix Check", 10000),
    "nftoken": ("NF Token", 10000),
    "dazn": ("DAZN", 500),
    "anghami": ("Anghami", 500),
    "paramount": ("Paramount+", 500),
    "hulu": ("Hulu", 500),
    "peacock": ("Peacock", 500),
    "shudder": ("Shudder", 500),
    "exitlag": ("ExitLag", 500),
    "disney": ("Disney+", 500),
    "capcut": ("CapCut", 500),
    "lovable": ("Lovable", 500),
    "f1": ("Formula 1", 500),
    "deezer": ("Deezer", 500),
    "purevpn": ("PureVPN", 500),
    "watchit": ("Watchit", 500),
    "vyprvpn": ("VyprVPN", 500),
    "tradingview": ("TradingView", 500),
    "cyberghost": ("CyberGhost", 500),
    "hotspotshield": ("Hotspot Shield", 500),
    "tunnelbear": ("TunnelBear", 500),
    "fox": ("FOX", 500),
    "vix": ("ViX", 500),
    "hidive": ("HIDIVE", 500),
    "amcplus": ("AMC+", 500),
    "nba": ("NBA", 500),
    "viki": ("Viki", 500),
    "bilibili": ("Bilibili", 500),
    "pandora": ("Pandora", 500),
    "kocowa": ("KOCOWA", 500),
    "tabii": ("Tabii", 500),
    "plutotv": ("Pluto TV", 500),
    "chaupal": ("Chaupal", 500),
    "fastestvpn": ("FastestVPN", 500),
    "expressvpn": ("ExpressVPN", 500),
    "piavpn": ("PIA VPN", 500),
    "plexpass": ("Plex TV", 500),
    "nordvpn": ("NordVPN", 500),
    "chess": ("Chess.com", 500),
    "mistral": ("Mistral AI", 500),
    "elevenlabs": ("ElevenLabs", 500),
    "ipvanish": ("IPVanish", 500),
    "max": ("Max TV", 10000),
    "crunchy": ("Crunchyroll", 500),
    "spotify": ("Spotify", 10000),
    "primevideo": ("Prime Video", 10000),
    "plex": ("Plex TV", 10000),
    "apple": ("Apple TV", 10000),
    "surfshark": ("Surfshark", 10000),
    "hotstar": ("JioHotstar", 10000),
    "betarabia": ("BetArabia (single only)", 1),
    "tiktok": ("TikTok (single only)", 1),
}

FIXED = {"betarabia": 1, "tiktok": 1}
MIN_LIMIT = 1
MAX_LIMIT = 100000
HARD_CAP = 10000  # sane ceiling for any single batch
PRESETS = (10, 50, 100, 500, 1000)


def _path():
    return os.environ.get("ADMIN_LIMITS_PATH") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "admin_limits.json")


def _clean_limit(value):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None
    if value < MIN_LIMIT or value > MAX_LIMIT:
        return None
    return value


def load():
    """Config dict {"limits": {svc: n}, "users": {uid: {svc: n}}}."""
    try:
        with open(_path(), encoding="utf-8") as fh:
            data = json.load(fh) or {}
    except Exception:
        data = {}
    limits = {}
    for svc, value in (data.get("limits") or {}).items():
        if svc in SERVICES and svc not in FIXED:
            cleaned = _clean_limit(value)
            if cleaned is not None:
                limits[svc] = cleaned
    users = {}
    for uid, per in (data.get("users") or {}).items():
        if not str(uid).isdigit() or not isinstance(per, dict):
            continue
        cleaned_per = {}
        for svc, value in per.items():
            if svc in SERVICES and svc not in FIXED:
                cleaned = _clean_limit(value)
                if cleaned is not None:
                    cleaned_per[svc] = cleaned
        if cleaned_per:
            users[str(uid)] = cleaned_per
    return {"limits": limits, "users": users}


def save(config):
    path = _path()
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(config, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def service_name(service):
    return SERVICES.get(service, (service, 0))[0]


def default_limit(service):
    return SERVICES.get(service, (service, 500))[1]


def get_limit(service, user_id=None):
    """Effective limit for a normal user (per-user override wins)."""
    if service in FIXED:
        return FIXED[service]
    config = load()
    if user_id is not None:
        override = (config["users"].get(str(user_id)) or {}).get(
            service)
        if override is not None:
            return override
    return config["limits"].get(service, default_limit(service))


def set_limit(service, value):
    """Set one service's limit. Returns the stored value."""
    if service not in SERVICES:
        raise ValueError("unknown service: %s" % service)
    if service in FIXED:
        raise ValueError("%s is fixed at %d (single-account only)"
                         % (service_name(service), FIXED[service]))
    cleaned = _clean_limit(value)
    if cleaned is None:
        raise ValueError("limit must be a number %d-%d"
                         % (MIN_LIMIT, MAX_LIMIT))
    config = load()
    config["limits"][service] = cleaned
    save(config)
    return cleaned


def set_all(value):
    """Set every (non-fixed) service to the same limit."""
    cleaned = _clean_limit(value)
    if cleaned is None:
        raise ValueError("limit must be a number %d-%d"
                         % (MIN_LIMIT, MAX_LIMIT))
    config = load()
    for svc in SERVICES:
        if svc not in FIXED:
            config["limits"][svc] = cleaned
    save(config)
    return cleaned


def reset(service=None):
    """Reset one service (or all when service is None) to default."""
    config = load()
    if service is None:
        config["limits"] = {}
    else:
        if service not in SERVICES:
            raise ValueError("unknown service: %s" % service)
        config["limits"].pop(service, None)
    save(config)


def set_user_limit(user_id, service, value):
    """Per-user override; service may be 'all'."""
    uid = str(user_id)
    if not uid.isdigit():
        raise ValueError("user id must be numeric")
    cleaned = _clean_limit(value)
    if cleaned is None:
        raise ValueError("limit must be a number %d-%d"
                         % (MIN_LIMIT, MAX_LIMIT))
    services = [s for s in SERVICES if s not in FIXED] \
        if service == "all" else [service]
    for svc in services:
        if svc not in SERVICES:
            raise ValueError("unknown service: %s" % svc)
        if svc in FIXED:
            raise ValueError(
                "%s is fixed at %d (single-account only)"
                % (service_name(svc), FIXED[svc]))
    config = load()
    per = config["users"].setdefault(uid, {})
    for svc in services:
        per[svc] = cleaned
    save(config)
    return cleaned


def clear_user_limit(user_id, service=None):
    config = load()
    uid = str(user_id)
    if service is None or service == "all":
        config["users"].pop(uid, None)
    else:
        per = config["users"].get(uid) or {}
        per.pop(service, None)
        if per:
            config["users"][uid] = per
        else:
            config["users"].pop(uid, None)
    save(config)


def effective_limit(service, user_id=None, is_admin=False,
                    hard_cap=None):
    """Batch cap that actually applies to this sender.

    Normal user: configured limit (per-user override wins).
    Admin: max(service hard cap, configured limit) — raising the
    limit in /admin raises the admin's own cap too, which is what
    Mohamad expects when he sets e.g. Anghami 6000. Either way the
    HARD_CAP ceiling applies. Fixed services stay 1.
    """
    if service in FIXED:
        return FIXED[service]
    limit = get_limit(service, user_id)
    if is_admin and hard_cap:
        limit = max(int(hard_cap), limit)
    return min(HARD_CAP, limit)


def apply_limit(items, service, user_id=None, is_admin=False,
                hard_cap=None):
    """Cap items to the sender's effective limit.

    Returns (kept, excess_count, limit). Admin with a hard_cap
    (mail:pass services) is capped at effective_limit; admin
    without one (cookie services) stays unlimited. Fixed
    services stay 1 for everyone.
    """
    items = list(items or [])
    if service in FIXED:
        limit = FIXED[service]
        return items[:limit], max(0, len(items) - limit), limit
    if is_admin and not hard_cap:
        return items, 0, None
    limit = effective_limit(service, user_id, is_admin, hard_cap)
    return items[:limit], max(0, len(items) - limit), limit
