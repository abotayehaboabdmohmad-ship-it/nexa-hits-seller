#!/usr/bin/env python3
"""Generate shop-style banner images (1280x640) for the seller bot:
home + one per product. Typographic gradients, no external assets."""
import os
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
W, H = 1280, 640
FONTS = ["/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]

def font(size, bold=True):
    for path in FONTS if bold else FONTS[::-1]:
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()

BANNERS = [
    ("banner_home.png", (18, 16, 48), (88, 28, 135),
     "NEXA PREMIUM SHOP", "Crunchyroll · Paramount+ · ExitLag · Disney+ · CapCut · F1 · Duolingo · Shudder · Anghami · DAZN · Deezer · Render",
     "Auto delivery · Full capture · Crypto payment"),
    ("banner_crunchy.png", (60, 18, 4), (244, 117, 33),
     "CRUNCHYROLL", "Premium Accounts — Bulk",
     "100 = $5 · FAN / MEGA FAN / ULTIMATE FAN"),
    ("banner_paramount.png", (4, 18, 60), (0, 102, 204),
     "PARAMOUNT+", "Premium Accounts — Bulk",
     "Essential / with SHOWTIME · Full capture"),
    ("banner_exitlag.png", (6, 40, 24), (0, 170, 90),
     "EXITLAG", "Active Accounts — Bulk",
     "10 = $3 · Instant auto delivery"),
    ("banner_disney.png", (4, 10, 60), (20, 80, 200),
     "DISNEY+", "Premium Accounts — Bulk",
     "Active subscriber · Full capture"),
    ("banner_capcut.png", (10, 10, 14), (0, 190, 190),
     "CAPCUT", "Pro Accounts — Bulk",
     "Pro / Team / Ultra · Full capture"),
    ("banner_f1.png", (40, 4, 8), (225, 6, 0),
     "FORMULA 1", "F1 TV Accounts — Bulk",
     "F1 TV Pro / Access · Full capture"),
    ("banner_duolingo.png", (8, 60, 20), (88, 204, 2),
     "DUOLINGO", "Super Accounts",
     "$0.25 each · Super / Family · Full capture"),
    ("banner_shudder.png", (10, 10, 30), (90, 20, 120),
     "SHUDDER", "Premium Accounts — Bulk",
     "Active licence · Full capture"),
    ("banner_anghami.png", (40, 6, 60), (170, 40, 220),
     "ANGHAMI", "Plus Accounts — Bulk",
     "Plus / Gold / Family / Student · Full capture"),
    ("banner_dazn.png", (8, 8, 8), (60, 60, 60),
     "DAZN", "Premium Accounts — Bulk",
     "Active plan · Full capture"),
    ("banner_lovable.png", (30, 10, 50), (150, 80, 220),
     "LOVABLE", "Pro Accounts — Bulk",
     "Pro / Business · Credits · Full capture"),
    ("banner_deezer.png", (20, 8, 40), (162, 56, 255),
     "DEEZER", "Premium Accounts — Bulk",
     "Premium / Family / Duo / Student · Full capture"),
    ("banner_render.png", (8, 20, 24), (70, 200, 190),
     "RENDER", "Cloud Accounts",
     "Paid plan / linked card · Clean · Full capture"),
    ("banner_purevpn.png", (6, 30, 40), (0, 180, 160),
     "PUREVPN", "Premium Accounts — Bulk",
     "VPN + proxy tested · Full capture"),
    ("banner_steam.png", (10, 20, 40), (27, 40, 56),
     "STEAM", "Accounts — Plans by Games",
     "1-5 / 6-20 / 21-50 / 50+ games · Wallet · Clean"),
    ("banner_watchit.png", (30, 6, 40), (150, 20, 90),
     "WATCHIT", "Premium Accounts — Bulk",
     "100 = $5 · Premium bundle · Full capture"),
    ("banner_vyprvpn.png", (6, 30, 18), (0, 170, 90),
     "VYPRVPN", "Premium Accounts — Bulk",
     "100 = $5 · Premium VPN · Full capture"),
    ("banner_tradingview.png", (10, 14, 30), (41, 98, 255),
     "TRADINGVIEW", "Premium Accounts — Bulk",
     "100 = $5 · Essential/Plus/Premium · Full capture"),
    ("banner_cyberghost.png", (8, 20, 34), (0, 170, 220),
     "CYBERGHOST", "Premium Accounts — Bulk",
     "100 = $5 · Premium VPN · Full capture"),
    ("banner_hotspotshield.png", (40, 10, 6), (255, 90, 0),
     "HOTSPOT SHIELD", "Premium Accounts — Bulk",
     "100 = $5 · Premium VPN · Full capture"),
    ("banner_tunnelbear.png", (24, 18, 8), (245, 166, 35),
     "TUNNELBEAR", "Premium Accounts — Bulk",
     "100 = $5 · Giant/Grizzly · Full capture"),
    ("banner_fox.png", (8, 16, 40), (0, 140, 255),
     "FOX", "Premium Accounts — Bulk",
     "100 = $5 · Plan/provider/expiry · Full capture"),
    ("banner_vix.png", (20, 4, 34), (255, 0, 110),
     "ViX", "Premium Accounts — Bulk",
     "100 = $5 · Plan/provider/expiry · Full capture"),
    ("banner_nba.png", (6, 12, 38), (200, 16, 46),
     "NBA", "League Pass Premium — Bulk",
     "100 = $5 · Plan/expiry/payment · Full capture"),
    ("banner_hidive.png", (10, 24, 40), (0, 190, 220),
     "HIDIVE", "Premium Accounts — Bulk",
     "100 = $5 · Plan/expiry/payment · Full capture"),
    ("banner_amcplus.png", (8, 8, 24), (0, 230, 200),
     "AMC+", "Premium Accounts — Bulk",
     "100 = $5 · Plan/expiry/payment · Full capture"),
    ("banner_viki.png", (10, 10, 60), (0, 170, 255),
     "VIKI", "Premium Accounts — Bulk",
     "100 = $5 · Viki Pass · Full capture"),
    ("banner_pandora.png", (6, 24, 54), (0, 168, 225),
     "PANDORA", "Premium Accounts — Bulk",
     "100 = $5 · Plus/Premium/Family/Student · Full capture"),
    ("banner_kocowa.png", (40, 8, 60), (255, 90, 160),
     "KOCOWA", "Premium Accounts — Bulk",
     "100 = $5 · Entitlement/expiry · Full capture"),
    ("banner_chaupal.png", (44, 10, 4), (245, 140, 20),
     "CHAUPAL", "Premium Accounts — Bulk",
     "100 = $5 · Package/expiry · Full capture"),
    ("banner_fastestvpn.png", (8, 28, 48), (0, 190, 255),
     "FASTESTVPN", "Premium Accounts — Bulk",
     "100 = $5 · Plan/expiry/lifetime · Full capture"),
    ("banner_bilibili.png", (10, 20, 44), (0, 161, 214),
     "BILIBILI", "Premium Accounts — Bulk",
     "100 = $5 · VIP plan/expiry · Full capture"),
    ("banner_expressvpn.png", (30, 6, 10), (218, 57, 69),
     "EXPRESSVPN", "Premium Accounts — Bulk",
     "100 = $5 · Plan/expires/license · Full capture"),
    ("banner_piavpn.png", (6, 24, 18), (57, 181, 74),
     "PIA VPN", "Premium Accounts — Bulk",
     "100 = $5 · Plan/expiry/days · Full capture"),
    ("banner_plexpass.png", (20, 16, 4), (229, 160, 13),
     "PLEX TV", "Premium Accounts — Bulk",
     "100 = $5 · Account/plan/devices · Full capture"),
    ("banner_nordvpn.png", (6, 20, 44), (70, 135, 255),
     "NORDVPN", "Premium Accounts — Bulk",
     "100 = $5 · Plan/expiry/DaysLeft · Full capture"),
    ("banner_chess.png", (24, 32, 20), (129, 182, 76),
     "CHESS.COM", "Premium Accounts — Bulk",
     "100 = $5 · Gold/Platinum/Diamond · Full capture"),
    ("banner_ipvanish.png", (4, 26, 34), (0, 190, 200),
     "IPVANISH", "Premium Accounts — Bulk",
     "100 = $5 · Plan/expiry/DaysLeft · Full capture"),
    ("banner_mistral.png", (30, 20, 10), (255, 112, 0),
     "MISTRAL AI", "Premium Accounts — Bulk",
     "Plan / credits / payment capture"),
    ("banner_elevenlabs.png", (8, 8, 12), (90, 90, 110),
     "ELEVENLABS", "Premium Accounts — Bulk",
     "100 = $5 · Starter/Creator/Pro/Scale · Full capture"),
    ("banner_ilovepdf.png", (40, 8, 14), (230, 40, 60),
     "ILOVEPDF", "Premium Accounts — Bulk",
     "100 = $5 · Premium/Business · Full capture"),
]

def gradient(top, bottom):
    img = Image.new("RGB", (W, H))
    d = ImageDraw.Draw(img)
    for y in range(H):
        t = y / H
        d.line([(0, y), (W, y)], fill=tuple(
            int(top[i] + (bottom[i] - top[i]) * t) for i in range(3)))
    # decorative circles, top-right
    for r, alpha in ((340, 28), (240, 40), (150, 55)):
        overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
        od = ImageDraw.Draw(overlay)
        od.ellipse([W - r, -r // 2, W + r, r + r // 2],
                   fill=(255, 255, 255, alpha))
        img.paste(Image.alpha_composite(img.convert("RGBA"), overlay)
                  .convert("RGB"), (0, 0))
    return img

def fit_font(draw, text, size, max_w, bold=True, min_size=24):
    """Shrink font until text fits max_w — no clipped banner
    subtitle (Mohamad screenshot: home sub cut at 'CapC...')."""
    while size > min_size:
        f = font(size, bold=bold)
        if draw.textlength(text, font=f) <= max_w:
            return f
        size -= 2
    return font(min_size, bold=bold)


def wrap(draw, text, f, max_w):
    lines, cur = [], ""
    for word in text.split():
        trial = (cur + " " + word).strip()
        if cur and draw.textlength(trial, font=f) > max_w:
            lines.append(cur)
            cur = word
        else:
            cur = trial
    if cur:
        lines.append(cur)
    return lines


def make(name, top, bottom, title, sub, foot):
    img = gradient(top, bottom)
    d = ImageDraw.Draw(img)
    max_w = W - 110 - 64
    d.rectangle([64, 120, 76, 520], fill=(255, 255, 255))
    d.text((110, 150), title,
           font=fit_font(d, title, 92, max_w),
           fill=(255, 255, 255))
    sub_font = fit_font(d, sub, 44, max_w, bold=False,
                        min_size=30)
    y = 275
    for line in wrap(d, sub, sub_font, max_w)[:2]:
        d.text((112, y), line, font=sub_font,
               fill=(235, 235, 245))
        y += 52
    d.line([(112, 370), (700, 370)], fill=(255, 255, 255), width=3)
    d.text((112, 405), foot,
           font=fit_font(d, foot, 36, max_w, bold=False),
           fill=(220, 225, 240))
    d.text((112, 520), "★ ★ ★ ★ ★", font=font(40), fill=(255, 210, 80))
    img.save(os.path.join(HERE, name), optimize=True)
    print(name, os.path.getsize(os.path.join(HERE, name)))

if __name__ == "__main__":
    for args in BANNERS:
        make(*args)
