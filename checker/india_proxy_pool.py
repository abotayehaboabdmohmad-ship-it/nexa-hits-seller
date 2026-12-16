#!/usr/bin/env python3
"""Free INDIAN proxy pool for JioHotstar GEO reachability checks only.

Scrapes public free-proxy lists (IN-filtered where the source supports
it), tests candidates with ANONYMOUS requests only (api.country.is),
keeps the ones whose exit IP geolocates to India, then probes the
JioHotstar geo endpoint WITHOUT any session cookie.

Free scraped proxies are UNTRUSTED: session cookies / QR activation
must NEVER go through them. This pool only proves geo reachability.

Sandbox note: egress only allows CONNECT to port 443, so candidate
proxies are only reachable here when they listen on port 443.
"""
import json, os, re, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

import requests

BASE = os.path.dirname(os.path.abspath(__file__))
POOL = os.path.join(BASE, "india_proxy_pool.json")
PROXY_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})")

SOURCES = [
    ("proxyscrape/IN-https",
     "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=https"
     "&timeout=10000&country=IN&ssl=all&anonymity=all"),
    ("proxyscrape/IN-http",
     "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http"
     "&timeout=10000&country=IN&ssl=all&anonymity=all"),
    ("proxifly/IN",
     "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/"
     "proxies/countries/IN/data.txt"),
    ("proxy-list.download/https-IN",
     "https://www.proxy-list.download/api/v1/get?type=https&country=IN"),
    ("proxy-list.download/http-IN",
     "https://www.proxy-list.download/api/v1/get?type=http&country=IN"),
    # general lists (country verified by test, IN kept only)
    ("TheSpeedX/https",
     "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/https.txt"),
    ("monosans/https",
     "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/https.txt"),
    ("clarketm/raw",
     "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt"),
    ("roosterkid/https",
     "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt"),
    ("vakhov/https",
     "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/https.txt"),
]

GEO_URL = "https://api.country.is/"
HOTSTAR_GEO_URL = "https://www.hotstar.com/api/internal/bff/v2/slugs/in/settings"


def egress():
    for k in ("https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY"):
        if os.environ.get(k):
            return os.environ[k]
    return ""


JSON_SOURCES = [
    ("proxifly/IN-json",
     "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/"
     "proxies/countries/IN/data.json"),
    ("geonode/IN",
     "https://proxylist.geonode.com/api/proxy-list?limit=500&page=1"
     "&sort_by=lastChecked&sort_type=desc&country=IN"),
    ("solproxy/IN-https",
     "https://solproxy.net/free-proxy-list/api.json?country=IN&protocol=https"),
    ("monosans/json-IN",
     "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json"),
]


def fetch():
    seen, out, ok = set(), [], 0

    def add(host, port, name, scheme="http"):
        port = int(port)
        if (host, port) in seen or not (1 <= port <= 65535):
            return 0
        seen.add((host, port))
        out.append((host, port, name, scheme or "http"))
        return 1

    for name, url in JSON_SOURCES:
        try:
            r = requests.get(url, timeout=25, headers={"User-Agent": "Mozilla/5.0"})
            data = r.json()
        except Exception as e:
            print("source %-28s fetch failed %s" % (name, type(e).__name__)); continue
        n = 0
        rows = (data.get("data") or data.get("proxies")) if isinstance(data, dict) else data
        for row in rows or []:
            try:
                if name == "solproxy/IN-https":
                    n += add(row["ip"], row["port"], name, row.get("protocol"))
                elif name == "proxifly/IN-json":
                    n += add(row["ip"], row["port"], name, row.get("protocol"))
                elif name == "geonode/IN":
                    protos = row.get("protocols") or ["http"]
                    n += add(row["ip"], row["port"], name, protos[0])
                else:
                    geo = (row.get("geolocation") or {}).get("country") or {}
                    if geo.get("iso_code") == "IN":
                        n += add(row["host"], row["port"], name,
                                 row.get("protocol"))
            except Exception:
                continue
        ok += 1
        print("source %-28s %d new candidates" % (name, n))
    for name, url in SOURCES:
        try:
            r = requests.get(url, timeout=15, headers={"User-Agent": "Mozilla/5.0"})
        except Exception as e:
            print("source %-28s fetch failed %s" % (name, type(e).__name__)); continue
        if r.status_code != 200:
            print("source %-28s HTTP %s" % (name, r.status_code)); continue
        n = sum(add(h, p, name) for h, p in PROXY_RE.findall(r.text))
        ok += 1
        print("source %-28s %d new candidates" % (name, n))
    # previous pool + main pool candidates first (proven reachable)
    prev = []
    for path, tag in ((POOL, "previous-india-pool"),
                      (os.path.join(BASE, "proxy_pool.json"), "main-pool")):
        try:
            data = json.load(open(path))
            for e in data.get("proxies") or []:
                prev.append((str(e["host"]), int(e["port"]), tag,
                             e.get("scheme") or "http"))
        except Exception:
            pass
    merged, seen2 = [], set()
    for c in prev + out:
        if (c[0], c[1]) not in seen2:
            seen2.add((c[0], c[1])); merged.append(c)
    return merged, ok


def _read_headers(sock):
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


def curl_via(cand, url, timeout=5, extra=None):
    """Anonymous GET via candidate, chained through sandbox egress.

    Manual double-CONNECT: egress -> candidate -> target, then TLS.
    (curl --preproxy silently ignores an HTTP candidate proxy, which
    made every exit look like our own US egress — verified 2026-12-10.)
    extra: list of curl-style ['-H', 'Name: value', ...] headers.
    """
    import base64, socket, ssl
    from urllib.parse import urlparse, unquote
    t = time.monotonic()
    target = urlparse(url)
    host, port = target.hostname, target.port or 443
    path = target.path or "/"
    if target.query:
        path += "?" + target.query
    headers = {}
    if extra:
        it = iter(extra)
        for flag in it:
            if flag == "-H":
                k, _, v = next(it).partition(":")
                headers[k.strip()] = v.strip()
    try:
        eg = urlparse(egress()) if egress() else None
        if eg and eg.hostname:
            s = socket.create_connection((eg.hostname, eg.port or 3128),
                                         timeout=timeout)
            auth = ""
            if eg.username:
                cred = "%s:%s" % (unquote(eg.username),
                                  unquote(eg.password or ""))
                auth = ("Proxy-Authorization: Basic %s\r\n"
                        % base64.b64encode(cred.encode()).decode())
            s.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n%s\r\n"
                       % (cand[0], cand[1], cand[0], cand[1], auth)).encode())
            head, _ = _read_headers(s)
            if b" 200" not in head.split(b"\r\n")[0]:
                s.close()
                return None, "", time.monotonic() - t
        else:
            s = socket.create_connection((cand[0], cand[1]), timeout=timeout)
        s.settimeout(timeout)
        scheme = (cand[3] if len(cand) > 3 else "http") or "http"
        if scheme == "https":
            # TLS to the proxy itself first (untrusted: unverified, anon only)
            s = ssl._create_unverified_context().wrap_socket(
                s, server_hostname=cand[0])
            s.settimeout(timeout)
        if scheme in ("socks5", "socks4"):
            import struct
            ip = socket.gethostbyname(host)
            if scheme == "socks5":
                s.sendall(b"\x05\x01\x00")
                if s.recv(2)[:1] != b"\x05":
                    s.close(); return None, "", time.monotonic() - t
                s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip)
                          + struct.pack(">H", port))
                resp = s.recv(10)
                if len(resp) < 2 or resp[1] != 0:
                    s.close(); return None, "", time.monotonic() - t
            else:
                s.sendall(b"\x04\x01" + struct.pack(">H", port)
                          + socket.inet_aton(ip) + b"\x00")
                resp = s.recv(8)
                if len(resp) < 2 or resp[1] != 90:
                    s.close(); return None, "", time.monotonic() - t
        else:
            s.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                       % (host, port, host, port)).encode())
            head, _ = _read_headers(s)
            if b" 200" not in head.split(b"\r\n")[0]:
                s.close()
                return None, "", time.monotonic() - t
        ctx = ssl.create_default_context()
        ss = ctx.wrap_socket(s, server_hostname=host)
        ss.settimeout(timeout)
        req = ["GET %s HTTP/1.1" % path, "Host: %s" % host,
               "User-Agent: Mozilla/5.0", "Accept: */*",
               "Connection: close"]
        req += ["%s: %s" % kv for kv in headers.items()]
        ss.sendall(("\r\n".join(req) + "\r\n\r\n").encode())
        data = b""
        while len(data) < 2_000_000:
            chunk = ss.recv(16384)
            if not chunk:
                break
            data += chunk
        ss.close()
    except Exception:
        return None, "", time.monotonic() - t
    head, _, body = data.partition(b"\r\n\r\n")
    m = re.search(rb"HTTP/[\d.]+ (\d{3})", head)
    status = int(m.group(1)) if m else 0
    if b"transfer-encoding: chunked" in head.lower():
        body = _dechunk(body)
    return status, body.decode("utf-8", "replace"), time.monotonic() - t


def _dechunk(body):
    out, rest = b"", body
    while rest:
        line, _, rest = rest.partition(b"\r\n")
        try:
            size = int(line.strip() or b"0", 16)
        except ValueError:
            break
        if size == 0:
            break
        out += rest[:size]
        rest = rest[size + 2:]
    return out


def test_one(cand):
    status, body, elapsed = curl_via(cand, GEO_URL)
    if status != 200:
        return None
    try:
        data = json.loads(body)
    except ValueError:
        return None
    if (data.get("country") or "").upper() != "IN":
        return {"country": data.get("country"), "cand": cand}
    return {"host": cand[0], "port": cand[1], "scheme": cand[3] if len(cand)>3 else "http",
            "exit_ip": data.get("ip"), "country": "IN",
            "latency_ms": int(elapsed * 1000), "source": cand[2],
            "last_tested": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def hotstar_geo_probe(cand):
    """Anonymous (NO cookies) JioHotstar geo endpoint via candidate."""
    status, body, elapsed = curl_via(
        cand, HOTSTAR_GEO_URL, timeout=10,
        extra=["-H", "x-country-code: in", "-H", "x-hs-platform: web"])
    return {"status": status, "bytes": len(body or ""),
            "latency_ms": int(elapsed * 1000),
            "geo_reachable": bool(status == 200 and len(body or "") > 50)}


def main():
    max_test = int(sys.argv[1]) if len(sys.argv) > 1 else 600
    cands, ok = fetch()
    p443 = [c for c in cands if c[1] == 443]
    print("sources ok %d/%d | candidates %d | port-443 %d"
          % (ok, len(SOURCES), len(cands), len(p443)))
    # Only port 443 reachable from sandbox; test those (gentle concurrency)
    test_set = p443[:max_test]
    working, other_country = [], 0
    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = {pool.submit(test_one, c): c for c in test_set}
        for f in as_completed(futs):
            try:
                r = f.result()
            except Exception:
                r = None
            if not r:
                continue
            if r.get("country") == "IN" and r.get("host"):
                working.append(r)
            elif r.get("country"):
                other_country += 1
    working.sort(key=lambda e: e["latency_ms"])
    print("tested %d | IN working %d | working other-country %d"
          % (len(test_set), len(working), other_country))
    # direct baseline (no candidate) for comparison
    try:
        r = requests.get(HOTSTAR_GEO_URL, timeout=10,
                         headers={"User-Agent": "Mozilla/5.0",
                                  "x-country-code": "in"})
        direct = {"status": r.status_code, "bytes": len(r.text or "")}
    except Exception as e:
        direct = {"status": None, "error": type(e).__name__}
    print("hotstar geo direct:", direct)
    for e in working[:10]:
        e["hotstar_geo"] = hotstar_geo_probe((e["host"], e["port"], e["source"], e.get("scheme") or "http"))
        print("IN %(host)s:%(port)d exit=%(exit_ip)s %(latency_ms)dms "
              "hotstar=%(hotstar_geo)s" % e)
    payload = {
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "warning": "UNTRUSTED free proxies - geo reachability ONLY, "
                   "never session cookies / QR activation",
        "sources_ok": ok, "candidates": len(cands),
        "port443_candidates": len(p443), "tested": len(test_set),
        "working_in": len(working), "hotstar_direct": direct,
        "proxies": working,
    }
    with open(POOL, "w") as fh:
        json.dump(payload, fh, indent=2)
    print("wrote", POOL)
    return 0


if __name__ == "__main__":
    sys.exit(main())
