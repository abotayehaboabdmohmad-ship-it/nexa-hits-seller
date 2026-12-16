"""Per-product checker adapters — clean interface per product.

check(product, email, password) -> {alive, verdict, capture} where
capture["is_premium"] means premium/active (the only stock kept).
- crunchy: proven checker capture (netflix-checker-bot/crunchy.py),
  password-grant login, 54-row capture, direct egress only.
- paramount: proven checker capture
  (netflix-checker-bot/paramount.py check_paramount_account,
  INTL/US apps-api routing, 105-field capture, premium =
  is_premium/isSubscriber). Adapter maps its capture keys onto
  the shared pipe-line keys (card_brand/last4/next_billing...).
- exitlag: imports netflix-checker-bot/exitlag.py when present
  (built separately); tolerant adapter over its likely interfaces.
  Until it lands, checker_available("exitlag") is False and the bot
  says so instead of discarding stock as failed.
"""
import os
import re
import sys
import threading

_LOAD_LOCK = threading.Lock()

_CHECKER_DIR = os.environ.get("CHECKER_DIR") or os.path.expanduser("~/workspace/netflix-checker-bot")
# Duolingo checker lives in the original shop (Android API).
_NEXA_DIR = os.environ.get("NEXA_DIR") or os.path.expanduser("~/workspace/nexa-selling-bot")
for _d in (_CHECKER_DIR, _NEXA_DIR):
    if _d not in sys.path:
        # append, not insert: those dirs also have bot.py etc.
        # that must not shadow this bot's own modules
        sys.path.append(_d)

MAILPASS_RE = re.compile(
    r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})"
    r"\s*[:|]\s*([^\s|]+)")

_crunchy = None
_exitlag = None
_exitlag_tried = False
_paramount = None
_paramount_tried = False
_disney = None
_disney_tried = False
_capcut = None
_capcut_tried = False
_lovable = None
_lovable_tried = False
_f1 = None
_f1_tried = False
_duolingo = None
_duolingo_tried = False
_shudder = None
_shudder_tried = False
_anghami = None
_anghami_tried = False
_dazn = None
_dazn_tried = False
_deezer = None
_deezer_tried = False
_render = None
_render_tried = False
_purevpn = None
_purevpn_tried = False
_steam = None
_steam_tried = False
_watchit = None
_watchit_tried = False
_vyprvpn = None
_vyprvpn_tried = False
_tradingview = None
_tradingview_tried = False
_cyberghost = None
_cyberghost_tried = False
_hotspotshield = None
_hotspotshield_tried = False
_tunnelbear = None
_tunnelbear_tried = False
_fox = None
_fox_tried = False
_vix = None
_vix_tried = False
_hidive = None
_hidive_tried = False
_amcplus = None
_amcplus_tried = False
_nba = None
_nba_tried = False
_viki = None
_viki_tried = False
_bilibili = None
_bilibili_tried = False
_pandora = None
_pandora_tried = False
_kocowa = None
_kocowa_tried = False
_tabii = None
_tabii_tried = False
_plutotv = None
_plutotv_tried = False
_chaupal = None
_chaupal_tried = False
_fastestvpn = None
_fastestvpn_tried = False
_expressvpn = None
_expressvpn_tried = False
_piavpn = None
_piavpn_tried = False
_plexpass = None
_plexpass_tried = False
_nordvpn = None
_nordvpn_tried = False
_chess = None
_chess_tried = False
_elevenlabs = None
_elevenlabs_tried = False
_mistral = None
_mistral_tried = False
_ipvanish = None
_ipvanish_tried = False
_ilovepdf = None
_ilovepdf_tried = False


def parse_accounts(text, product=None):
    """mail:pass lines (pipe capture lines also accepted: first
    segment wins). Returns [(email, password)] deduped."""
    if product == "steam":
        # Plain Steam usernames (no @) — generic mail:pass
        # regex would miss most of them.
        mod = _load_steam()
        if mod is not None:
            parsed = mod.parse_steam_accounts_detailed(
                text, cap=100000)
            return [(a["email"], a["password"])
                    for a in parsed["accounts"]]
    if product == "cyberghost":
        # CyberGhost logins are often a bare username.
        mod = _load_cyberghost()
        if mod is not None:
            parsed = mod.parse_cyberghost_accounts_detailed(
                text, cap=100000)
            return [(a["email"], a["password"])
                    for a in parsed["accounts"]]
    if product == "piavpn":
        # PIA logins are mostly p1234567 usernames, not emails;
        # generic mail:pass regex would skip ~92% of the file.
        mod = _load_piavpn()
        if mod is not None:
            parsed = mod.parse_piavpn_accounts_detailed(
                text, cap=100000)
            return [(a["email"], a["password"])
                    for a in parsed["accounts"]]
    seen, out = set(), []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = MAILPASS_RE.search(line)
        if m:
            email, password = m.group(1), m.group(2)
        else:
            # Anghami phone:pass intake lines.
            pm = re.match(
                r"(\+?\d[\d\s\-]{6,}\d)\s*[:|]\s*(\S+)",
                line)
            if not pm:
                continue
            email = re.sub(r"[\s\-]", "", pm.group(1))
            password = pm.group(2)
        if email.lower() in seen:
            continue
        seen.add(email.lower())
        out.append((email, password))
    return out


def _load_crunchy():
    global _crunchy
    if _crunchy is None:
        import crunchy
        _crunchy = crunchy
    return _crunchy


def _load_exitlag():
    global _exitlag, _exitlag_tried
    if not _exitlag_tried:
        with _LOAD_LOCK:
            if not _exitlag_tried:
                try:
                    import exitlag
                    _exitlag = exitlag
                except Exception:
                    _exitlag = None
                _exitlag_tried = True
    return _exitlag


def _load_paramount():
    global _paramount, _paramount_tried
    if not _paramount_tried:
        with _LOAD_LOCK:
            if not _paramount_tried:
                try:
                    import paramount
                    _paramount = paramount
                except Exception:
                    _paramount = None
                _paramount_tried = True
    return _paramount




def _load_disney():
    global _disney, _disney_tried
    if not _disney_tried:
        with _LOAD_LOCK:
            if not _disney_tried:
                try:
                    import disney
                    _disney = disney
                except Exception:
                    _disney = None
                _disney_tried = True
    return _disney


def _load_capcut():
    global _capcut, _capcut_tried
    if not _capcut_tried:
        with _LOAD_LOCK:
            if not _capcut_tried:
                try:
                    import capcut
                    _capcut = capcut
                except Exception:
                    _capcut = None
                _capcut_tried = True
    return _capcut


def _load_lovable():
    global _lovable, _lovable_tried
    if not _lovable_tried:
        with _LOAD_LOCK:
            if not _lovable_tried:
                try:
                    import lovable
                    _lovable = lovable
                except Exception:
                    _lovable = None
                _lovable_tried = True
    return _lovable


def _load_f1():
    global _f1, _f1_tried
    if not _f1_tried:
        with _LOAD_LOCK:
            if not _f1_tried:
                try:
                    import f1
                    _f1 = f1
                except Exception:
                    _f1 = None
                _f1_tried = True
    return _f1


def _load_duolingo():
    global _duolingo, _duolingo_tried
    if not _duolingo_tried:
        with _LOAD_LOCK:
            if not _duolingo_tried:
                try:
                    import duolingo
                    _duolingo = duolingo
                except Exception:
                    _duolingo = None
                _duolingo_tried = True
    return _duolingo


def _load_shudder():
    global _shudder, _shudder_tried
    if not _shudder_tried:
        with _LOAD_LOCK:
            if not _shudder_tried:
                try:
                    import shudder
                    _shudder = shudder
                except Exception:
                    _shudder = None
                _shudder_tried = True
    return _shudder


def _load_anghami():
    global _anghami, _anghami_tried
    if not _anghami_tried:
        with _LOAD_LOCK:
            if not _anghami_tried:
                try:
                    import anghami
                    _anghami = anghami
                except Exception:
                    _anghami = None
                _anghami_tried = True
    return _anghami


def _load_dazn():
    global _dazn, _dazn_tried
    if not _dazn_tried:
        with _LOAD_LOCK:
            if not _dazn_tried:
                try:
                    import dazn
                    _dazn = dazn
                except Exception:
                    _dazn = None
                _dazn_tried = True
    return _dazn


def _load_deezer():
    global _deezer, _deezer_tried
    if not _deezer_tried:
        with _LOAD_LOCK:
            if not _deezer_tried:
                try:
                    import deezer
                    _deezer = deezer
                except Exception:
                    _deezer = None
                _deezer_tried = True
    return _deezer


def _load_pandora():
    global _pandora, _pandora_tried
    if not _pandora_tried:
        with _LOAD_LOCK:
            if not _pandora_tried:
                try:
                    import pandora
                    _pandora = pandora
                except Exception:
                    _pandora = None
                _pandora_tried = True
    return _pandora


def _load_kocowa():
    global _kocowa, _kocowa_tried
    if not _kocowa_tried:
        with _LOAD_LOCK:
            if not _kocowa_tried:
                try:
                    import kocowa
                    _kocowa = kocowa
                except Exception:
                    _kocowa = None
                _kocowa_tried = True
    return _kocowa

def _load_tabii():
    global _tabii, _tabii_tried
    if not _tabii_tried:
        with _LOAD_LOCK:
            if not _tabii_tried:
                try:
                    import tabii
                    _tabii = tabii
                except Exception:
                    _tabii = None
                _tabii_tried = True
    return _tabii


def _load_plutotv():
    global _plutotv, _plutotv_tried
    if not _plutotv_tried:
        with _LOAD_LOCK:
            if not _plutotv_tried:
                try:
                    import plutotv
                    _plutotv = plutotv
                except Exception:
                    _plutotv = None
                _plutotv_tried = True
    return _plutotv


def _load_chaupal():
    global _chaupal, _chaupal_tried
    if not _chaupal_tried:
        with _LOAD_LOCK:
            if not _chaupal_tried:
                try:
                    import chaupal
                    _chaupal = chaupal
                except Exception:
                    _chaupal = None
                _chaupal_tried = True
    return _chaupal


def _load_fastestvpn():
    global _fastestvpn, _fastestvpn_tried
    if not _fastestvpn_tried:
        with _LOAD_LOCK:
            if not _fastestvpn_tried:
                try:
                    import fastestvpn
                    _fastestvpn = fastestvpn
                except Exception:
                    _fastestvpn = None
                _fastestvpn_tried = True
    return _fastestvpn


def _load_render():
    """Original-shop Render module (nexa-selling-bot/render.py):
    GraphQL verify + delete-on-add cleanup + pre-listing gate."""
    global _render, _render_tried
    if not _render_tried:
        with _LOAD_LOCK:
            if not _render_tried:
                try:
                    import render
                    _render = render
                except Exception:
                    _render = None
                _render_tried = True
    return _render


def _load_purevpn():
    global _purevpn, _purevpn_tried
    if not _purevpn_tried:
        with _LOAD_LOCK:
            if not _purevpn_tried:
                try:
                    import purevpn
                    _purevpn = purevpn
                except Exception:
                    _purevpn = None
                _purevpn_tried = True
    return _purevpn


def _load_watchit():
    global _watchit, _watchit_tried
    if not _watchit_tried:
        with _LOAD_LOCK:
            if not _watchit_tried:
                try:
                    import watchit
                    _watchit = watchit
                except Exception:
                    _watchit = None
                _watchit_tried = True
    return _watchit


def _load_vyprvpn():
    global _vyprvpn, _vyprvpn_tried
    if not _vyprvpn_tried:
        with _LOAD_LOCK:
            if not _vyprvpn_tried:
                try:
                    import vyprvpn
                    _vyprvpn = vyprvpn
                except Exception:
                    _vyprvpn = None
                _vyprvpn_tried = True
    return _vyprvpn

def _load_tradingview():
    global _tradingview, _tradingview_tried
    if not _tradingview_tried:
        with _LOAD_LOCK:
            if not _tradingview_tried:
                try:
                    import tradingview
                    _tradingview = tradingview
                except Exception:
                    _tradingview = None
                _tradingview_tried = True
    return _tradingview

def _load_cyberghost():
    global _cyberghost, _cyberghost_tried
    if not _cyberghost_tried:
        with _LOAD_LOCK:
            if not _cyberghost_tried:
                try:
                    import cyberghost
                    _cyberghost = cyberghost
                except Exception:
                    _cyberghost = None
                _cyberghost_tried = True
    return _cyberghost

def _load_hotspotshield():
    global _hotspotshield, _hotspotshield_tried
    if not _hotspotshield_tried:
        with _LOAD_LOCK:
            if not _hotspotshield_tried:
                try:
                    import hotspotshield
                    _hotspotshield = hotspotshield
                except Exception:
                    _hotspotshield = None
                _hotspotshield_tried = True
    return _hotspotshield

def _load_tunnelbear():
    global _tunnelbear, _tunnelbear_tried
    if not _tunnelbear_tried:
        with _LOAD_LOCK:
            if not _tunnelbear_tried:
                try:
                    import tunnelbear
                    _tunnelbear = tunnelbear
                except Exception:
                    _tunnelbear = None
                _tunnelbear_tried = True
    return _tunnelbear







def _load_fox():
    global _fox, _fox_tried
    if not _fox_tried:
        with _LOAD_LOCK:
            if not _fox_tried:
                try:
                    import fox
                    _fox = fox
                except Exception:
                    _fox = None
                _fox_tried = True
    return _fox


def _load_vix():
    global _vix, _vix_tried
    if not _vix_tried:
        with _LOAD_LOCK:
            if not _vix_tried:
                try:
                    import vix
                    _vix = vix
                except Exception:
                    _vix = None
                _vix_tried = True
    return _vix

def _load_nba():
    global _nba, _nba_tried
    if not _nba_tried:
        with _LOAD_LOCK:
            if not _nba_tried:
                try:
                    import nba
                    _nba = nba
                except Exception:
                    _nba = None
                _nba_tried = True
    return _nba

def _load_viki():
    global _viki, _viki_tried
    if not _viki_tried:
        with _LOAD_LOCK:
            if not _viki_tried:
                try:
                    import viki
                    _viki = viki
                except Exception:
                    _viki = None
                _viki_tried = True
    return _viki


def _load_hidive():
    global _hidive, _hidive_tried
    if not _hidive_tried:
        with _LOAD_LOCK:
            if not _hidive_tried:
                try:
                    import hidive
                    _hidive = hidive
                except Exception:
                    _hidive = None
                _hidive_tried = True
    return _hidive

def _load_amcplus():
    global _amcplus, _amcplus_tried
    if not _amcplus_tried:
        with _LOAD_LOCK:
            if not _amcplus_tried:
                try:
                    import amcplus
                    _amcplus = amcplus
                except Exception:
                    _amcplus = None
                _amcplus_tried = True
    return _amcplus


def _load_bilibili():
    global _bilibili, _bilibili_tried
    if not _bilibili_tried:
        with _LOAD_LOCK:
            if not _bilibili_tried:
                try:
                    import bilibili
                    _bilibili = bilibili
                except Exception:
                    _bilibili = None
                _bilibili_tried = True
    return _bilibili



def _load_expressvpn():
    global _expressvpn, _expressvpn_tried
    if not _expressvpn_tried:
        with _LOAD_LOCK:
            if not _expressvpn_tried:
                try:
                    import expressvpn
                    _expressvpn = expressvpn
                except Exception:
                    _expressvpn = None
                _expressvpn_tried = True
    return _expressvpn

def _load_piavpn():
    global _piavpn, _piavpn_tried
    if not _piavpn_tried:
        with _LOAD_LOCK:
            if not _piavpn_tried:
                try:
                    import piavpn
                    _piavpn = piavpn
                except Exception:
                    _piavpn = None
                _piavpn_tried = True
    return _piavpn

def _load_plexpass():
    global _plexpass, _plexpass_tried
    if not _plexpass_tried:
        with _LOAD_LOCK:
            if not _plexpass_tried:
                try:
                    import plexpass
                    _plexpass = plexpass
                except Exception:
                    _plexpass = None
                _plexpass_tried = True
    return _plexpass

def _load_nordvpn():
    global _nordvpn, _nordvpn_tried
    if not _nordvpn_tried:
        with _LOAD_LOCK:
            if not _nordvpn_tried:
                try:
                    import nordvpn
                    _nordvpn = nordvpn
                except Exception:
                    _nordvpn = None
                _nordvpn_tried = True
    return _nordvpn


def _load_chess():
    global _chess, _chess_tried
    if not _chess_tried:
        with _LOAD_LOCK:
            if not _chess_tried:
                try:
                    import chess
                    _chess = chess
                except Exception:
                    _chess = None
                _chess_tried = True
    return _chess

def _load_ipvanish():
    global _ipvanish, _ipvanish_tried
    if not _ipvanish_tried:
        with _LOAD_LOCK:
            if not _ipvanish_tried:
                try:
                    import ipvanish
                    _ipvanish = ipvanish
                except Exception:
                    _ipvanish = None
                _ipvanish_tried = True
    return _ipvanish

def _load_mistral():
    global _mistral, _mistral_tried
    if not _mistral_tried:
        with _LOAD_LOCK:
            if not _mistral_tried:
                try:
                    import mistral
                    _mistral = mistral
                except Exception:
                    _mistral = None
                _mistral_tried = True
    return _mistral

def _load_elevenlabs():
    global _elevenlabs, _elevenlabs_tried
    if not _elevenlabs_tried:
        with _LOAD_LOCK:
            if not _elevenlabs_tried:
                try:
                    import elevenlabs
                    _elevenlabs = elevenlabs
                except Exception:
                    _elevenlabs = None
                _elevenlabs_tried = True
    return _elevenlabs

def _load_ilovepdf():
    global _ilovepdf, _ilovepdf_tried
    if not _ilovepdf_tried:
        with _LOAD_LOCK:
            if not _ilovepdf_tried:
                try:
                    import ilovepdf
                    _ilovepdf = ilovepdf
                except Exception:
                    _ilovepdf = None
                _ilovepdf_tried = True
    return _ilovepdf

def _load_steam():
    global _steam, _steam_tried
    if not _steam_tried:
        with _LOAD_LOCK:
            if not _steam_tried:
                try:
                    import steam
                    _steam = steam
                except Exception:
                    _steam = None
                _steam_tried = True
    return _steam


def checker_available(product):
    if product == "crunchy":
        try:
            _load_crunchy()
            return True
        except Exception:
            return False
    if product == "exitlag":
        return _load_exitlag() is not None
    if product == "paramount":
        mod = _load_paramount()
        return mod is not None and callable(
            getattr(mod, "check_paramount_account", None))
    if product == "disney":
        mod = _load_disney()
        return mod is not None and callable(
            getattr(mod, "check_disney_account", None))
    if product == "capcut":
        mod = _load_capcut()
        return mod is not None and callable(
            getattr(mod, "check_capcut_account", None))
    if product == "lovable":
        mod = _load_lovable()
        return mod is not None and callable(
            getattr(mod, "check_lovable_account", None))
    if product == "f1":
        mod = _load_f1()
        return mod is not None and callable(
            getattr(mod, "check_f1_account", None))
    if product == "duolingo":
        mod = _load_duolingo()
        return mod is not None and callable(
            getattr(mod, "verify_duolingo", None))
    if product == "shudder":
        mod = _load_shudder()
        return mod is not None and callable(
            getattr(mod, "check_shudder_account", None))
    if product == "anghami":
        mod = _load_anghami()
        return mod is not None and callable(
            getattr(mod, "check_anghami_account", None))
    if product == "dazn":
        mod = _load_dazn()
        return mod is not None and callable(
            getattr(mod, "check_dazn_account", None))
    if product == "deezer":
        mod = _load_deezer()
        return mod is not None and callable(
            getattr(mod, "check_deezer_account", None))
    if product == "pandora":
        mod = _load_pandora()
        return mod is not None and callable(
            getattr(mod, "check_pandora_account", None))
    if product == "kocowa":
        mod = _load_kocowa()
        return mod is not None and callable(
            getattr(mod, "check_kocowa_account", None))
    if product == "tabii":
        mod = _load_tabii()
        return mod is not None and callable(
            getattr(mod, "check_tabii_account", None))
    if product == "plutotv":
        mod = _load_plutotv()
        return mod is not None and callable(
            getattr(mod, "check_plutotv_account", None))
    if product == "chaupal":
        mod = _load_chaupal()
        return mod is not None and callable(
            getattr(mod, "check_chaupal_account", None))
    if product == "fastestvpn":
        mod = _load_fastestvpn()
        return mod is not None and callable(
            getattr(mod, "check_fastestvpn_account", None))
    if product == "render":
        mod = _load_render()
        return mod is not None and callable(
            getattr(mod, "verify_render_account_requests", None))
    if product == "purevpn":
        mod = _load_purevpn()
        return mod is not None and callable(
            getattr(mod, "check_purevpn_account", None))
    if product == "steam":
        mod = _load_steam()
        return mod is not None and callable(
            getattr(mod, "check_steam_account", None))
    if product == "watchit":
        mod = _load_watchit()
        return mod is not None and callable(
            getattr(mod, "check_watchit_account", None))
    if product == "vyprvpn":
        mod = _load_vyprvpn()
        return mod is not None and callable(
            getattr(mod, "check_vyprvpn_account", None))
    if product == "tradingview":
        mod = _load_tradingview()
        return mod is not None and callable(
            getattr(mod, "check_tradingview_account", None))
    if product == "cyberghost":
        mod = _load_cyberghost()
        return mod is not None and callable(
            getattr(mod, "check_cyberghost_account", None))
    if product == "hotspotshield":
        mod = _load_hotspotshield()
        return mod is not None and callable(
            getattr(mod, "check_hotspotshield_account", None))
    if product == "tunnelbear":
        mod = _load_tunnelbear()
        return mod is not None and callable(
            getattr(mod, "check_tunnelbear_account", None))
    if product == "hotspotshield":
        mod = _load_hotspotshield()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_hotspotshield_account(email, password))
    if product == "tunnelbear":
        mod = _load_tunnelbear()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_tunnelbear_account(email, password))
    if product == "fox":
        mod = _load_fox()
        return mod is not None and callable(
            getattr(mod, "check_fox_account", None))
    if product == "vix":
        mod = _load_vix()
        return mod is not None and callable(
            getattr(mod, "check_vix_account", None))
    if product == "nba":
        mod = _load_nba()
        return mod is not None and callable(
            getattr(mod, "check_nba_account", None))
    if product == "viki":
        mod = _load_viki()
        return mod is not None and callable(
            getattr(mod, "check_viki_account", None))
    if product == "hidive":
        mod = _load_hidive()
        return mod is not None and callable(
            getattr(mod, "check_hidive_account", None))
    if product == "amcplus":
        mod = _load_amcplus()
        return mod is not None and callable(
            getattr(mod, "check_amcplus_account", None))
    if product == "bilibili":
        mod = _load_bilibili()
        return mod is not None and callable(
            getattr(mod, "check_bilibili_account", None))
    if product == "expressvpn":
        mod = _load_expressvpn()
        return mod is not None and callable(
            getattr(mod, "check_expressvpn_account", None))
    if product == "piavpn":
        mod = _load_piavpn()
        return mod is not None and callable(
            getattr(mod, "check_piavpn_account", None))
    if product == "plexpass":
        mod = _load_plexpass()
        return mod is not None and callable(
            getattr(mod, "check_plexpass_account", None))
    if product == "nordvpn":
        mod = _load_nordvpn()
        return mod is not None and callable(
            getattr(mod, "check_nordvpn_account", None))
    if product == "chess":
        mod = _load_chess()
        return mod is not None and callable(
            getattr(mod, "check_chess_account", None))
    if product == "ipvanish":
        mod = _load_ipvanish()
        return mod is not None and callable(
            getattr(mod, "check_ipvanish_account", None))
    if product == "mistral":
        mod = _load_mistral()
        return mod is not None and callable(
            getattr(mod, "check_mistral_account", None))
    if product == "elevenlabs":
        mod = _load_elevenlabs()
        return mod is not None and callable(
            getattr(mod, "check_elevenlabs_account", None))
    if product == "ilovepdf":
        mod = _load_ilovepdf()
        return mod is not None and callable(
            getattr(mod, "check_ilovepdf_account", None))
    return False


def _normalize(result):
    result = result or {}
    cap = dict(result.get("capture") or {})
    # Checker captures may carry a country label
    # ("🇪🇬 Egypt (EG)"); stock country column wants the code.
    _c = str(cap.get("country") or "")
    _m = re.search(r"\(([A-Za-z]{2})\)\s*$", _c)
    if _m:
        cap["country"] = _m.group(1).upper()
    if cap.get("plan_unknown") or (
            cap.get("is_premium") is None and "plan unknown" in str(
                cap.get("subscription_status") or "").lower()):
        # Alive, plan unproven (Paramount apps-api): keep
        # is_premium None -- is_active is account-active,
        # never premium evidence.
        cap["is_premium"] = None
        cap["plan_unknown"] = True
    elif "is_premium" not in cap:
        # ExitLag-style flags: active subscription = premium stock
        for key in ("is_active", "premium", "active", "subscribed",
                    "has_subscription"):
            if key in cap:
                cap["is_premium"] = bool(cap[key])
                break
        else:
            status = str(cap.get("subscription_status")
                         or cap.get("status") or "").lower()
            cap["is_premium"] = status in (
                "active", "premium", "paid", "trial", "trialing")
    return {"alive": bool(result.get("alive")),
            "verdict": result.get("verdict") or "unknown",
            "capture": cap}


def _normalize_paramount(result):
    """Map paramount.py capture (105 fields) onto shared keys."""
    out = _normalize(result)
    cap = out["capture"]
    aliases = {
        "card_brand": "payment_brand",
        "card_last4": "payment_last4",
        "next_billing": "next_payment_date",
        "cycle": "plan_period",
        "plan_sku": "plan_id",
        "since": "subscription_start",
        "payment_source": "billed_via",
        "profile_name": "name",
    }
    for shared, native in aliases.items():
        if cap.get(shared) in (None, "") and cap.get(native):
            cap[shared] = cap[native]
    if cap.get("payment_method") == "PayPal" and \
            cap.get("paypal_agreement") and not cap.get("paypal"):
        cap["paypal"] = "agreement %s" % cap["paypal_agreement"]
    # auto_renew bool -> ON/OFF like other products
    if isinstance(cap.get("auto_renew"), bool):
        cap["auto_renew"] = "ON" if cap["auto_renew"] else "OFF"
    return out



def _check_crunchy_fast(email, password):
    """Single-pass check (2026-12-15 speed fix): the old
    premium-gate fetched me/benefits/products/subs-v4, then the
    full capture fetched them ALL again — 13-14 calls, 9-12s per
    premium account. check_crunchy_account now does login + two
    parallel capture rounds over a pooled keepalive session, so
    one pass is faster for premium AND free alike."""
    mod = _load_crunchy()
    return mod.check_crunchy_account(email, password)


def _join(value):
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) or None
    return value


def _check_duolingo(email, password):
    """Map nexa duolingo.verify_duolingo record onto seller
    capture. Premium = active Super (hasPlus); Family shown in
    plan. Price rule $0.25/account lives in products.py."""
    mod = _load_duolingo()
    if mod is None:
        return {"alive": False, "verdict": "checker_unavailable",
                "capture": {}}
    res = mod.verify_duolingo(email, password) or {}
    if res.get("status") != "ok":
        reason = res.get("reason") or "unknown"
        verdict = {"wrong_password": "wrong_password",
                   "rate_limited": "rate_limited",
                   "network_error": "network",
                   "login_blocked": "bot_blocked",
                   "captcha": "captcha",
                   "account_suspended": "suspended",
                   }.get(reason, "login_rejected")
        return {"alive": False, "verdict": verdict, "capture": {}}
    rec = dict(res.get("record") or {})
    fmt = getattr(mod, "_duo_format_date", lambda v: v)
    is_super = rec.get("super") in (1, True, "1")
    family = bool(rec.get("family_plan"))
    expiry = fmt(rec.get("super_expiry"))
    cap = {
        "is_premium": bool(is_super),
        "membership": "Premium" if is_super else "Free",
        "plan": ("Duolingo Super Family" if is_super and family
                 else "Duolingo Super" if is_super
                 else "Free / no Super"),
        "subscription_status": ("active" if is_super
                                else "No subscription"),
        "expiry": expiry,
        "next_payment_date": expiry,
        "auto_renew": rec.get("super_renewer"),
        "trial": rec.get("super_free_trial"),
        "period": rec.get("super_period"),
        "purchase_date": fmt(rec.get("super_purchase_date")),
        "member_since": fmt(rec.get("creation_date")),
        "username": rec.get("username"),
        "name": rec.get("name"),
        "email_verified": rec.get("email_verified"),
        "account_id": rec.get("user_id"),
        "checked_at": rec.get("checked_at"),
        "login_route": "Android API mail:pass",
    }
    loc = str(rec.get("location") or "").strip()
    if len(loc) == 2 and loc.isalpha():
        cap["country"] = loc.upper()
    for key in ("super", "family_plan", "family_role",
                "family_free_slots", "family_invite_link",
                "streak", "current_streak", "longest_streak",
                "total_xp", "xp_goal", "gems", "health",
                "courses_summary", "current_course",
                "from_language", "learning_language", "league",
                "league_rank", "league_score", "session_count",
                "timezone", "location", "super_renewer"):
        if rec.get(key) not in (None, ""):
            cap[key] = _join(rec[key])
    for key in ("family_members", "family_pending_invites",
                "achievements", "linked_logins",
                "payment_methods", "friends_following",
                "friends_followers"):
        if rec.get(key) not in (None, "", []):
            cap[key] = _join(rec[key])
    # Remaining record fields -> extra_fields (hide-missing in
    # rendering); skip internals/secrets/paths.
    skip = {"email", "picture_url", "invite_url", "capture_path",
            "details_path", "courses", "gems_config",
            "family_owner_id", "family_member_ids",
            "family_pending_invite_ids",
            "family_members_detailed",
            "family_pending_detailed"}
    extra = {}
    for key, value in rec.items():
        if key in skip or key in cap or value in (None, "", []):
            continue
        extra[key] = _join(value)
    if extra:
        cap["extra_fields"] = extra
    return {"alive": True, "verdict": "alive", "capture": cap}


_COUNTRY_NAME_TO_CODE = {
    "egypt": "EG", "saudi arabia": "SA", "uae": "AE",
    "united arab emirates": "AE", "qatar": "QA",
    "kuwait": "KW", "iraq": "IQ", "jordan": "JO",
    "lebanon": "LB", "palestine": "PS", "morocco": "MA",
    "algeria": "DZ", "tunisia": "TN", "libya": "LY",
    "oman": "OM", "bahrain": "BH", "yemen": "YE",
    "sudan": "SD", "syria": "SY", "turkey": "TR",
    "united states": "US", "united kingdom": "GB",
    "germany": "DE", "france": "FR", "spain": "ES",
    "italy": "IT", "canada": "CA", "australia": "AU",
    "japan": "JP", "brazil": "BR", "india": "IN",
}


def _country_code(value):
    text = str(value or "").strip()
    if len(text) == 2 and text.isalpha():
        return text.upper()
    return _COUNTRY_NAME_TO_CODE.get(text.lower(), text or None)


def _normalize_anghami(result):
    out = _normalize(result)
    cap = out["capture"]
    # Session material / duplicates never enter stock capture.
    for key in ("token", "phone_full", "email"):
        cap.pop(key, None)
    cap["country"] = _country_code(
        cap.get("country") or cap.get("user_country"))
    if cap.get("user_country"):
        cap["user_country"] = _country_code(cap["user_country"])
    if cap.get("expired_flag") is True:
        cap["is_expired"] = True
    grace = cap.get("grace_period")
    if grace not in (None, "", False, "0", "false", "False"):
        cap["in_grace"] = True
    if cap.get("status") and not cap.get("subscription_status"):
        cap["subscription_status"] = cap["status"]
    # "— (not exposed by Anghami)" expiry stays hidden in
    # rendering; drop it so classify never reads a fake date.
    if isinstance(cap.get("expiry"), str) and \
            cap["expiry"].strip().startswith("—"):
        cap["expiry"] = None
    return out


def _normalize_dazn(result):
    out = _normalize(result)
    cap = out["capture"]
    for key in ("token", "mailpass", "email"):
        cap.pop(key, None)
    cap["country"] = _country_code(cap.get("country"))
    if cap.get("created") and not cap.get("member_since"):
        cap["member_since"] = cap["created"]
    if cap.get("payment_expiry") and \
            not cap.get("payment_expires"):
        cap["payment_expires"] = cap["payment_expiry"]
    if cap.get("paused"):
        cap["on_hold"] = True
    grace = cap.get("grace_period")
    if grace not in (None, "", False, "0", "false", "False"):
        cap["in_grace"] = True
    return out


def _run(coro):
    import asyncio
    return asyncio.run(coro)


def _check_render(email, password):
    """Render adapter over original-shop render.py rules
    (Mohamad 2026-12-06, added to seller 2026-12-15):
    accept ONLY paid subscription OR linked card; delete ALL
    projects/services + API keys on add; final pre-listing
    test (fresh login, plan/card, zero projects/API keys,
    billing ACTIVE) must pass or the account is NOT stocked.
    Billing data missing / cleanup or gate could not run =
    retrying (infra), never a false free/bad verdict.
    Delivery is original credentials for now (transfer flow
    is a next step — see product notes)."""
    mod = _load_render()
    if mod is None:
        return {"alive": False, "verdict": "checker_unavailable",
                "capture": {}}
    try:
        res = _run(mod.verify_render_account_requests(
            email, password, max_attempts=3,
            backoff_seconds=(), light=True)) or {}
    except Exception:
        return {"alive": False, "verdict": "network",
                "capture": {}}
    if not res.get("ok"):
        reason = res.get("reason") or "unknown"
        verdict = {
            "wrong_password": "wrong_password",
            "two_factor": "login_rejected",
            "captcha": "captcha",
            "suspended": "suspended",
            "account_mismatch": "login_rejected",
            "unverified_email": "login_rejected",
            "verification_unavailable": "network",
            "rate_limited": "rate_limited",
            "network_error": "network",
        }.get(reason, "network")
        return {"alive": False, "verdict": verdict,
                "capture": {"detail": res.get("detail")}}
    rec = dict(res.get("record") or {})
    if mod._render_billing_data_missing(rec):
        # Billing read failed silently — unverified, retry later.
        return {"alive": False, "verdict": "network",
                "capture": {"detail": "billing data missing"}}
    qualifies = mod._render_has_subscription_or_card(rec)
    if qualifies:
        # Full capture only for qualifying (rare) accounts.
        try:
            full = _run(mod.verify_render_account_requests(
                email, password, max_attempts=3,
                backoff_seconds=())) or {}
        except Exception:
            full = {}
        if full.get("ok") and full.get("record"):
            rec = dict(full["record"])
            qualifies = mod._render_has_subscription_or_card(rec)
    deleted = []
    if qualifies:
        # Delete-on-add cleanup, then final pre-listing gate.
        try:
            clean = _run(mod._cleanup_render_account_requests(
                email, password, rec)) or {}
        except Exception:
            clean = {}
        if not clean.get("ok"):
            # Dirty / cleanup could not run: never stock, retry.
            return {"alive": False, "verdict": "network",
                    "capture": {"detail": clean.get("detail")
                                or "cleanup incomplete"}}
        deleted = clean.get("deleted") or []
        rec["cleanup_done"] = True
        try:
            gate = _run(mod._prelisting_test_requests(
                email, password, rec)) or {}
        except Exception:
            gate = {}
        if not gate.get("ran"):
            return {"alive": False, "verdict": "network",
                    "capture": {"detail": gate.get("detail")
                                or "pre-listing test unavailable"}}
        if not gate.get("ok"):
            # Proven non-qualifying right now (plan/card gone or
            # billing not ACTIVE): alive, not premium stock.
            qualifies = False
            rec["prelisting_failed"] = gate.get("failed_check")
        else:
            # Refresh resource counts to post-cleanup reality.
            try:
                _run(mod.refresh_render_record_after_cleanup(
                    email, password, rec))
            except Exception:
                pass
    billing = str(rec.get("billing_status") or "").strip()
    cap = {
        "is_premium": bool(qualifies),
        "membership": "Premium" if qualifies else "Free",
        "plan": rec.get("plan"),
        "tier": rec.get("tier"),
        "billing_status": billing or None,
        "subscription_status": billing or (
            "active" if qualifies else "No subscription"),
        "payment_method": rec.get("payment_method")
        or rec.get("pay_method"),
        "country": _country_code(rec.get("billing_country")),
        "billing_country": rec.get("billing_country"),
        "name": rec.get("name"),
        "workspace_name": rec.get("workspace_name"),
        "role": rec.get("role"),
        "balance": rec.get("balance"),
        "credits": rec.get("credits"),
        "projects_count": rec.get("svc_total"),
        "services_used": rec.get("services_used"),
        "services_limit": rec.get("services_limit"),
        "databases": rec.get("databases"),
        "redises": rec.get("redises"),
        "workflow_services": rec.get("workflow_services"),
        "api_keys_count": rec.get("api_keys_count"),
        "cleanup_done": rec.get("cleanup_done"),
        "deleted_on_add": len(deleted) if deleted else None,
        "unbilled_charges_amount":
            rec.get("unbilled_charges_amount"),
        "unbilled_charges_count":
            rec.get("unbilled_charges_count"),
        "unbilled_invoice_status":
            rec.get("unbilled_invoice_status"),
        "bandwidth_used_mb": rec.get("bandwidth_used_mb"),
        "bandwidth_total_mb": rec.get("bandwidth_total_mb"),
        "runtime_used": rec.get("runtime_used"),
        "runtime_total": rec.get("runtime_total"),
        "domains_used": rec.get("domains_used"),
        "team_members": rec.get("team_members"),
        "hipaa": rec.get("hipaa"),
        "otp_status": rec.get("otp_status"),
        "two_factor": rec.get("otp_status"),
        "account_created": rec.get("account_created"),
        "member_since": rec.get("account_created"),
        "checked_at": rec.get("checked_at"),
        "login_route": "Render GraphQL mail:pass",
    }
    if billing and billing.upper() not in ("ACTIVE",):
        cap["on_hold"] = True
    # Remaining record fields -> extra_fields; skip ids/secrets.
    skip = {"user_id", "org_id", "owner_id", "workspace_email",
            "capture_path", "details_path", "services",
            "api_tokens", "warnings", "token_expiry"}
    extra = {}
    for key, value in rec.items():
        if key in skip or key in cap or value in (None, "", []):
            continue
        extra[key] = _join(value)
    if extra:
        cap["extra_fields"] = extra
    return {"alive": True, "verdict": "alive", "capture": cap}


def check(product, email, password):
    if product == "crunchy":
        return _normalize(_check_crunchy_fast(email, password))
    if product == "paramount":
        mod = _load_paramount()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize_paramount(
            mod.check_paramount_account(email, password))
    if product == "exitlag":
        mod = _load_exitlag()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        for name in ("check_exitlag_account", "check_account",
                     "check_exitlag", "check"):
            fn = getattr(mod, name, None)
            if callable(fn):
                return _normalize(fn(email, password))
        return {"alive": False, "verdict": "checker_unavailable",
                "capture": {}}
    if product == "disney":
        mod = _load_disney()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(mod.check_disney_account(email, password))
    if product == "capcut":
        mod = _load_capcut()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(mod.check_capcut_account(email, password))
    if product == "lovable":
        mod = _load_lovable()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(mod.check_lovable_account(email, password))
    if product == "f1":
        mod = _load_f1()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(mod.check_f1_account(email, password))
    if product == "duolingo":
        return _check_duolingo(email, password)
    if product == "shudder":
        mod = _load_shudder()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(mod.check_shudder_account(email, password))
    if product == "anghami":
        mod = _load_anghami()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize_anghami(
            mod.check_anghami_account(email, password))
    if product == "dazn":
        mod = _load_dazn()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize_dazn(
            mod.check_dazn_account(email, password))
    if product == "deezer":
        mod = _load_deezer()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_deezer_account(email, password))
    if product == "viki":
        mod = _load_viki()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_viki_account(email, password))
    if product == "pandora":
        mod = _load_pandora()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_pandora_account(email, password))
    if product == "kocowa":
        mod = _load_kocowa()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_kocowa_account(email, password))
    if product == "tabii":
        mod = _load_tabii()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_tabii_account(email, password))
    if product == "plutotv":
        mod = _load_plutotv()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_plutotv_account(email, password))
    if product == "chaupal":
        mod = _load_chaupal()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_chaupal_account(email, password))
    if product == "fastestvpn":
        mod = _load_fastestvpn()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_fastestvpn_account(email, password))
    if product == "render":
        return _check_render(email, password)
    if product == "purevpn":
        mod = _load_purevpn()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_purevpn_account(email, password))
    if product == "steam":
        mod = _load_steam()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        result = mod.check_steam_account(email, password) or {}
        cap = dict(result.get("capture") or {})
        # Never stock session material; Guard accounts are
        # twofa category (buyer cannot log in with user:pass
        # alone), never hits, whatever their games/wallet.
        for key in ("token", "access_token", "refresh_token",
                    "session", "cookies"):
            cap.pop(key, None)
        if cap.get("guard_required"):
            cap["twofa"] = True
        if "is_premium" not in cap:
            cap["is_premium"] = None
        return {"alive": bool(result.get("alive")),
                "verdict": result.get("verdict") or "unknown",
                "capture": cap}
    if product == "watchit":
        mod = _load_watchit()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_watchit_account(email, password))
    if product == "vyprvpn":
        mod = _load_vyprvpn()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_vyprvpn_account(email, password))
    if product == "tradingview":
        mod = _load_tradingview()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_tradingview_account(email, password))
    if product == "cyberghost":
        mod = _load_cyberghost()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_cyberghost_account(email, password))
    if product == "bilibili":
        mod = _load_bilibili()
        return mod is not None and callable(
            getattr(mod, "check_bilibili_account", None))
    if product == "expressvpn":
        mod = _load_expressvpn()
        return mod is not None and callable(
            getattr(mod, "check_expressvpn_account", None))
    if product == "piavpn":
        mod = _load_piavpn()
        return mod is not None and callable(
            getattr(mod, "check_piavpn_account", None))
    if product == "plexpass":
        mod = _load_plexpass()
        return mod is not None and callable(
            getattr(mod, "check_plexpass_account", None))
    if product == "nordvpn":
        mod = _load_nordvpn()
        return mod is not None and callable(
            getattr(mod, "check_nordvpn_account", None))
    if product == "chess":
        mod = _load_chess()
        return mod is not None and callable(
            getattr(mod, "check_chess_account", None))
    if product == "ipvanish":
        mod = _load_ipvanish()
        return mod is not None and callable(
            getattr(mod, "check_ipvanish_account", None))
    if product == "mistral":
        mod = _load_mistral()
        return mod is not None and callable(
            getattr(mod, "check_mistral_account", None))
    if product == "elevenlabs":
        mod = _load_elevenlabs()
        return mod is not None and callable(
            getattr(mod, "check_elevenlabs_account", None))
    if product == "ilovepdf":
        mod = _load_ilovepdf()
        return mod is not None and callable(
            getattr(mod, "check_ilovepdf_account", None))
    return False


def _normalize(result):
    result = result or {}
    cap = dict(result.get("capture") or {})
    # Checker captures may carry a country label
    # ("🇪🇬 Egypt (EG)"); stock country column wants the code.
    _c = str(cap.get("country") or "")
    _m = re.search(r"\(([A-Za-z]{2})\)\s*$", _c)
    if _m:
        cap["country"] = _m.group(1).upper()
    if cap.get("plan_unknown") or (
            cap.get("is_premium") is None and "plan unknown" in str(
                cap.get("subscription_status") or "").lower()):
        # Alive, plan unproven (Paramount apps-api): keep
        # is_premium None -- is_active is account-active,
        # never premium evidence.
        cap["is_premium"] = None
        cap["plan_unknown"] = True
    elif "is_premium" not in cap:
        # ExitLag-style flags: active subscription = premium stock
        for key in ("is_active", "premium", "active", "subscribed",
                    "has_subscription"):
            if key in cap:
                cap["is_premium"] = bool(cap[key])
                break
        else:
            status = str(cap.get("subscription_status")
                         or cap.get("status") or "").lower()
            cap["is_premium"] = status in (
                "active", "premium", "paid", "trial", "trialing")
    return {"alive": bool(result.get("alive")),
            "verdict": result.get("verdict") or "unknown",
            "capture": cap}


def _normalize_paramount(result):
    """Map paramount.py capture (105 fields) onto shared keys."""
    out = _normalize(result)
    cap = out["capture"]
    aliases = {
        "card_brand": "payment_brand",
        "card_last4": "payment_last4",
        "next_billing": "next_payment_date",
        "cycle": "plan_period",
        "plan_sku": "plan_id",
        "since": "subscription_start",
        "payment_source": "billed_via",
        "profile_name": "name",
    }
    for shared, native in aliases.items():
        if cap.get(shared) in (None, "") and cap.get(native):
            cap[shared] = cap[native]
    if cap.get("payment_method") == "PayPal" and \
            cap.get("paypal_agreement") and not cap.get("paypal"):
        cap["paypal"] = "agreement %s" % cap["paypal_agreement"]
    # auto_renew bool -> ON/OFF like other products
    if isinstance(cap.get("auto_renew"), bool):
        cap["auto_renew"] = "ON" if cap["auto_renew"] else "OFF"
    return out



def _check_crunchy_fast(email, password):
    """Single-pass check (2026-12-15 speed fix): the old
    premium-gate fetched me/benefits/products/subs-v4, then the
    full capture fetched them ALL again — 13-14 calls, 9-12s per
    premium account. check_crunchy_account now does login + two
    parallel capture rounds over a pooled keepalive session, so
    one pass is faster for premium AND free alike."""
    mod = _load_crunchy()
    return mod.check_crunchy_account(email, password)


def _join(value):
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) or None
    return value


def _check_duolingo(email, password):
    """Map nexa duolingo.verify_duolingo record onto seller
    capture. Premium = active Super (hasPlus); Family shown in
    plan. Price rule $0.25/account lives in products.py."""
    mod = _load_duolingo()
    if mod is None:
        return {"alive": False, "verdict": "checker_unavailable",
                "capture": {}}
    res = mod.verify_duolingo(email, password) or {}
    if res.get("status") != "ok":
        reason = res.get("reason") or "unknown"
        verdict = {"wrong_password": "wrong_password",
                   "rate_limited": "rate_limited",
                   "network_error": "network",
                   "login_blocked": "bot_blocked",
                   "captcha": "captcha",
                   "account_suspended": "suspended",
                   }.get(reason, "login_rejected")
        return {"alive": False, "verdict": verdict, "capture": {}}
    rec = dict(res.get("record") or {})
    fmt = getattr(mod, "_duo_format_date", lambda v: v)
    is_super = rec.get("super") in (1, True, "1")
    family = bool(rec.get("family_plan"))
    expiry = fmt(rec.get("super_expiry"))
    cap = {
        "is_premium": bool(is_super),
        "membership": "Premium" if is_super else "Free",
        "plan": ("Duolingo Super Family" if is_super and family
                 else "Duolingo Super" if is_super
                 else "Free / no Super"),
        "subscription_status": ("active" if is_super
                                else "No subscription"),
        "expiry": expiry,
        "next_payment_date": expiry,
        "auto_renew": rec.get("super_renewer"),
        "trial": rec.get("super_free_trial"),
        "period": rec.get("super_period"),
        "purchase_date": fmt(rec.get("super_purchase_date")),
        "member_since": fmt(rec.get("creation_date")),
        "username": rec.get("username"),
        "name": rec.get("name"),
        "email_verified": rec.get("email_verified"),
        "account_id": rec.get("user_id"),
        "checked_at": rec.get("checked_at"),
        "login_route": "Android API mail:pass",
    }
    loc = str(rec.get("location") or "").strip()
    if len(loc) == 2 and loc.isalpha():
        cap["country"] = loc.upper()
    for key in ("super", "family_plan", "family_role",
                "family_free_slots", "family_invite_link",
                "streak", "current_streak", "longest_streak",
                "total_xp", "xp_goal", "gems", "health",
                "courses_summary", "current_course",
                "from_language", "learning_language", "league",
                "league_rank", "league_score", "session_count",
                "timezone", "location", "super_renewer"):
        if rec.get(key) not in (None, ""):
            cap[key] = _join(rec[key])
    for key in ("family_members", "family_pending_invites",
                "achievements", "linked_logins",
                "payment_methods", "friends_following",
                "friends_followers"):
        if rec.get(key) not in (None, "", []):
            cap[key] = _join(rec[key])
    # Remaining record fields -> extra_fields (hide-missing in
    # rendering); skip internals/secrets/paths.
    skip = {"email", "picture_url", "invite_url", "capture_path",
            "details_path", "courses", "gems_config",
            "family_owner_id", "family_member_ids",
            "family_pending_invite_ids",
            "family_members_detailed",
            "family_pending_detailed"}
    extra = {}
    for key, value in rec.items():
        if key in skip or key in cap or value in (None, "", []):
            continue
        extra[key] = _join(value)
    if extra:
        cap["extra_fields"] = extra
    return {"alive": True, "verdict": "alive", "capture": cap}


_COUNTRY_NAME_TO_CODE = {
    "egypt": "EG", "saudi arabia": "SA", "uae": "AE",
    "united arab emirates": "AE", "qatar": "QA",
    "kuwait": "KW", "iraq": "IQ", "jordan": "JO",
    "lebanon": "LB", "palestine": "PS", "morocco": "MA",
    "algeria": "DZ", "tunisia": "TN", "libya": "LY",
    "oman": "OM", "bahrain": "BH", "yemen": "YE",
    "sudan": "SD", "syria": "SY", "turkey": "TR",
    "united states": "US", "united kingdom": "GB",
    "germany": "DE", "france": "FR", "spain": "ES",
    "italy": "IT", "canada": "CA", "australia": "AU",
    "japan": "JP", "brazil": "BR", "india": "IN",
}


def _country_code(value):
    text = str(value or "").strip()
    if len(text) == 2 and text.isalpha():
        return text.upper()
    return _COUNTRY_NAME_TO_CODE.get(text.lower(), text or None)


def _normalize_anghami(result):
    out = _normalize(result)
    cap = out["capture"]
    # Session material / duplicates never enter stock capture.
    for key in ("token", "phone_full", "email"):
        cap.pop(key, None)
    cap["country"] = _country_code(
        cap.get("country") or cap.get("user_country"))
    if cap.get("user_country"):
        cap["user_country"] = _country_code(cap["user_country"])
    if cap.get("expired_flag") is True:
        cap["is_expired"] = True
    grace = cap.get("grace_period")
    if grace not in (None, "", False, "0", "false", "False"):
        cap["in_grace"] = True
    if cap.get("status") and not cap.get("subscription_status"):
        cap["subscription_status"] = cap["status"]
    # "— (not exposed by Anghami)" expiry stays hidden in
    # rendering; drop it so classify never reads a fake date.
    if isinstance(cap.get("expiry"), str) and \
            cap["expiry"].strip().startswith("—"):
        cap["expiry"] = None
    return out


def _normalize_dazn(result):
    out = _normalize(result)
    cap = out["capture"]
    for key in ("token", "mailpass", "email"):
        cap.pop(key, None)
    cap["country"] = _country_code(cap.get("country"))
    if cap.get("created") and not cap.get("member_since"):
        cap["member_since"] = cap["created"]
    if cap.get("payment_expiry") and \
            not cap.get("payment_expires"):
        cap["payment_expires"] = cap["payment_expiry"]
    if cap.get("paused"):
        cap["on_hold"] = True
    grace = cap.get("grace_period")
    if grace not in (None, "", False, "0", "false", "False"):
        cap["in_grace"] = True
    return out


def _run(coro):
    import asyncio
    return asyncio.run(coro)


def _check_render(email, password):
    """Render adapter over original-shop render.py rules
    (Mohamad 2026-12-06, added to seller 2026-12-15):
    accept ONLY paid subscription OR linked card; delete ALL
    projects/services + API keys on add; final pre-listing
    test (fresh login, plan/card, zero projects/API keys,
    billing ACTIVE) must pass or the account is NOT stocked.
    Billing data missing / cleanup or gate could not run =
    retrying (infra), never a false free/bad verdict.
    Delivery is original credentials for now (transfer flow
    is a next step — see product notes)."""
    mod = _load_render()
    if mod is None:
        return {"alive": False, "verdict": "checker_unavailable",
                "capture": {}}
    try:
        res = _run(mod.verify_render_account_requests(
            email, password, max_attempts=3,
            backoff_seconds=(), light=True)) or {}
    except Exception:
        return {"alive": False, "verdict": "network",
                "capture": {}}
    if not res.get("ok"):
        reason = res.get("reason") or "unknown"
        verdict = {
            "wrong_password": "wrong_password",
            "two_factor": "login_rejected",
            "captcha": "captcha",
            "suspended": "suspended",
            "account_mismatch": "login_rejected",
            "unverified_email": "login_rejected",
            "verification_unavailable": "network",
            "rate_limited": "rate_limited",
            "network_error": "network",
        }.get(reason, "network")
        return {"alive": False, "verdict": verdict,
                "capture": {"detail": res.get("detail")}}
    rec = dict(res.get("record") or {})
    if mod._render_billing_data_missing(rec):
        # Billing read failed silently — unverified, retry later.
        return {"alive": False, "verdict": "network",
                "capture": {"detail": "billing data missing"}}
    qualifies = mod._render_has_subscription_or_card(rec)
    if qualifies:
        # Full capture only for qualifying (rare) accounts.
        try:
            full = _run(mod.verify_render_account_requests(
                email, password, max_attempts=3,
                backoff_seconds=())) or {}
        except Exception:
            full = {}
        if full.get("ok") and full.get("record"):
            rec = dict(full["record"])
            qualifies = mod._render_has_subscription_or_card(rec)
    deleted = []
    if qualifies:
        # Delete-on-add cleanup, then final pre-listing gate.
        try:
            clean = _run(mod._cleanup_render_account_requests(
                email, password, rec)) or {}
        except Exception:
            clean = {}
        if not clean.get("ok"):
            # Dirty / cleanup could not run: never stock, retry.
            return {"alive": False, "verdict": "network",
                    "capture": {"detail": clean.get("detail")
                                or "cleanup incomplete"}}
        deleted = clean.get("deleted") or []
        rec["cleanup_done"] = True
        try:
            gate = _run(mod._prelisting_test_requests(
                email, password, rec)) or {}
        except Exception:
            gate = {}
        if not gate.get("ran"):
            return {"alive": False, "verdict": "network",
                    "capture": {"detail": gate.get("detail")
                                or "pre-listing test unavailable"}}
        if not gate.get("ok"):
            # Proven non-qualifying right now (plan/card gone or
            # billing not ACTIVE): alive, not premium stock.
            qualifies = False
            rec["prelisting_failed"] = gate.get("failed_check")
        else:
            # Refresh resource counts to post-cleanup reality.
            try:
                _run(mod.refresh_render_record_after_cleanup(
                    email, password, rec))
            except Exception:
                pass
    billing = str(rec.get("billing_status") or "").strip()
    cap = {
        "is_premium": bool(qualifies),
        "membership": "Premium" if qualifies else "Free",
        "plan": rec.get("plan"),
        "tier": rec.get("tier"),
        "billing_status": billing or None,
        "subscription_status": billing or (
            "active" if qualifies else "No subscription"),
        "payment_method": rec.get("payment_method")
        or rec.get("pay_method"),
        "country": _country_code(rec.get("billing_country")),
        "billing_country": rec.get("billing_country"),
        "name": rec.get("name"),
        "workspace_name": rec.get("workspace_name"),
        "role": rec.get("role"),
        "balance": rec.get("balance"),
        "credits": rec.get("credits"),
        "projects_count": rec.get("svc_total"),
        "services_used": rec.get("services_used"),
        "services_limit": rec.get("services_limit"),
        "databases": rec.get("databases"),
        "redises": rec.get("redises"),
        "workflow_services": rec.get("workflow_services"),
        "api_keys_count": rec.get("api_keys_count"),
        "cleanup_done": rec.get("cleanup_done"),
        "deleted_on_add": len(deleted) if deleted else None,
        "unbilled_charges_amount":
            rec.get("unbilled_charges_amount"),
        "unbilled_charges_count":
            rec.get("unbilled_charges_count"),
        "unbilled_invoice_status":
            rec.get("unbilled_invoice_status"),
        "bandwidth_used_mb": rec.get("bandwidth_used_mb"),
        "bandwidth_total_mb": rec.get("bandwidth_total_mb"),
        "runtime_used": rec.get("runtime_used"),
        "runtime_total": rec.get("runtime_total"),
        "domains_used": rec.get("domains_used"),
        "team_members": rec.get("team_members"),
        "hipaa": rec.get("hipaa"),
        "otp_status": rec.get("otp_status"),
        "two_factor": rec.get("otp_status"),
        "account_created": rec.get("account_created"),
        "member_since": rec.get("account_created"),
        "checked_at": rec.get("checked_at"),
        "login_route": "Render GraphQL mail:pass",
    }
    if billing and billing.upper() not in ("ACTIVE",):
        cap["on_hold"] = True
    # Remaining record fields -> extra_fields; skip ids/secrets.
    skip = {"user_id", "org_id", "owner_id", "workspace_email",
            "capture_path", "details_path", "services",
            "api_tokens", "warnings", "token_expiry"}
    extra = {}
    for key, value in rec.items():
        if key in skip or key in cap or value in (None, "", []):
            continue
        extra[key] = _join(value)
    if extra:
        cap["extra_fields"] = extra
    return {"alive": True, "verdict": "alive", "capture": cap}


def check(product, email, password):
    if product == "crunchy":
        return _normalize(_check_crunchy_fast(email, password))
    if product == "paramount":
        mod = _load_paramount()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize_paramount(
            mod.check_paramount_account(email, password))
    if product == "exitlag":
        mod = _load_exitlag()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        for name in ("check_exitlag_account", "check_account",
                     "check_exitlag", "check"):
            fn = getattr(mod, name, None)
            if callable(fn):
                return _normalize(fn(email, password))
        return {"alive": False, "verdict": "checker_unavailable",
                "capture": {}}
    if product == "disney":
        mod = _load_disney()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(mod.check_disney_account(email, password))
    if product == "capcut":
        mod = _load_capcut()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(mod.check_capcut_account(email, password))
    if product == "lovable":
        mod = _load_lovable()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(mod.check_lovable_account(email, password))
    if product == "f1":
        mod = _load_f1()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(mod.check_f1_account(email, password))
    if product == "duolingo":
        return _check_duolingo(email, password)
    if product == "shudder":
        mod = _load_shudder()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(mod.check_shudder_account(email, password))
    if product == "anghami":
        mod = _load_anghami()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize_anghami(
            mod.check_anghami_account(email, password))
    if product == "dazn":
        mod = _load_dazn()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize_dazn(
            mod.check_dazn_account(email, password))
    if product == "deezer":
        mod = _load_deezer()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_deezer_account(email, password))
    if product == "viki":
        mod = _load_viki()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_viki_account(email, password))
    if product == "pandora":
        mod = _load_pandora()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_pandora_account(email, password))
    if product == "kocowa":
        mod = _load_kocowa()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_kocowa_account(email, password))
    if product == "tabii":
        mod = _load_tabii()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_tabii_account(email, password))
    if product == "plutotv":
        mod = _load_plutotv()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_plutotv_account(email, password))
    if product == "chaupal":
        mod = _load_chaupal()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_chaupal_account(email, password))
    if product == "fastestvpn":
        mod = _load_fastestvpn()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_fastestvpn_account(email, password))
    if product == "render":
        return _check_render(email, password)
    if product == "purevpn":
        mod = _load_purevpn()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_purevpn_account(email, password))
    if product == "steam":
        mod = _load_steam()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        result = mod.check_steam_account(email, password) or {}
        cap = dict(result.get("capture") or {})
        # Never stock session material; Guard accounts are
        # twofa category (buyer cannot log in with user:pass
        # alone), never hits, whatever their games/wallet.
        for key in ("token", "access_token", "refresh_token",
                    "session", "cookies"):
            cap.pop(key, None)
        if cap.get("guard_required"):
            cap["twofa"] = True
        if "is_premium" not in cap:
            cap["is_premium"] = None
        return {"alive": bool(result.get("alive")),
                "verdict": result.get("verdict") or "unknown",
                "capture": cap}
    if product == "watchit":
        mod = _load_watchit()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_watchit_account(email, password))
    if product == "vyprvpn":
        mod = _load_vyprvpn()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_vyprvpn_account(email, password))
    if product == "tradingview":
        mod = _load_tradingview()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_tradingview_account(email, password))
    if product == "hotspotshield":
        mod = _load_hotspotshield()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_hotspotshield_account(email, password))
    if product == "tunnelbear":
        mod = _load_tunnelbear()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_tunnelbear_account(email, password))
    if product == "fox":
        mod = _load_fox()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_fox_account(email, password))
    if product == "vix":
        mod = _load_vix()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_vix_account(email, password))
    if product == "nba":
        mod = _load_nba()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_nba_account(email, password))
    if product == "viki":
        mod = _load_viki()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_viki_account(email, password))
    if product == "hidive":
        mod = _load_hidive()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_hidive_account(email, password))
    if product == "amcplus":
        mod = _load_amcplus()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_amcplus_account(email, password))
    if product == "bilibili":
        mod = _load_bilibili()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_bilibili_account(email, password))
    if product == "expressvpn":
        mod = _load_expressvpn()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_expressvpn_account(email, password))
    if product == "piavpn":
        mod = _load_piavpn()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_piavpn_account(email, password))
    if product == "plexpass":
        mod = _load_plexpass()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_plexpass_account(email, password))
    if product == "nordvpn":
        mod = _load_nordvpn()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_nordvpn_account(email, password))
    if product == "chess":
        mod = _load_chess()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_chess_account(email, password))
    if product == "ipvanish":
        mod = _load_ipvanish()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_ipvanish_account(email, password))
    if product == "mistral":
        mod = _load_mistral()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_mistral_account(email, password))
    if product == "elevenlabs":
        mod = _load_elevenlabs()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_elevenlabs_account(email, password))
    if product == "ilovepdf":
        mod = _load_ilovepdf()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_ilovepdf_account(email, password))
    if product == "cyberghost":
        mod = _load_cyberghost()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_cyberghost_account(email, password))
    if product == "hotspotshield":
        mod = _load_hotspotshield()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_hotspotshield_account(email, password))
    if product == "tunnelbear":
        mod = _load_tunnelbear()
        if mod is None:
            return {"alive": False, "verdict": "checker_unavailable",
                    "capture": {}}
        return _normalize(
            mod.check_tunnelbear_account(email, password))
    raise ValueError("unknown product %r" % product)


def check_account(email, password):
    """Back-compat: Crunchyroll."""
    return check("crunchy", email, password)
