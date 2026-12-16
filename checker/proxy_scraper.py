#!/usr/bin/env python3
"""Free proxy scraper + tester (STANDALONE component for the checker bot).

Fetches free proxy lists from public plain-text sources (no paid API,
no credentials, no signup), tests each candidate with an ANONYMOUS
test URL only (https://httpbin.org/ip + /headers), and writes the
working proxies to proxy_pool.json (best = lowest-latency anonymous
first).

How testing works in this sandbox: the sandbox cannot open direct TCP
to arbitrary hosts, so candidate proxies are reached by CHAINING
through the sandbox egress proxy (curl --preproxy). The candidate only
ever sees an anonymous httpbin request — never any session cookie,
token, credential, or account data.

Free scraped proxies are UNTRUSTED. This component only tests them;
it never routes anything sensitive through them.

Usage:
    python3 proxy_scraper.py [--max N] [--workers N] [--timeout S]
    (defaults: max 400 candidates, 20 workers, 5s per test)

Outputs (next to this script):
    proxy_pool.json  — working proxies, best first
    proxy_pool.log   — one short line per run
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
POOL_PATH = os.path.join(BASE_DIR, "proxy_pool.json")
LOG_PATH = os.path.join(BASE_DIR, "proxy_pool.log")

# Public plain-text free proxy lists (no signup, no key).
SOURCES = [
    ("proxy-list.download/http",
     "https://www.proxy-list.download/api/v1/get?type=http"),
    ("proxy-list.download/https",
     "https://www.proxy-list.download/api/v1/get?type=https"),
    ("proxyscrape/http",
     "https://api.proxyscrape.com/v2/?request=displayproxies"
     "&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all"),
    ("proxyscrape/https",
     "https://api.proxyscrape.com/v2/?request=displayproxies"
     "&protocol=https&timeout=10000&country=all&ssl=all&anonymity=all"),
    ("TheSpeedX/http",
     "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
    ("TheSpeedX/https",
     "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/https.txt"),
    ("monosans/http",
     "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt"),
    ("monosans/https",
     "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/https.txt"),
    ("clarketm/raw",
     "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt"),
]

TEST_URL_IP = "https://httpbin.org/ip"
TEST_URL_HEADERS = "https://httpbin.org/headers"
FETCH_TIMEOUT = 15

PROXY_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\s*$")


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log_line(msg):
    line = "%s %s\n" % (now_iso(), msg)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass
    print(line, end="")


def egress_proxy():
    """Sandbox egress proxy URL from the environment (never logged)."""
    for key in ("https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY",
                "all_proxy", "ALL_PROXY"):
        val = os.environ.get(key)
        if val:
            return val
    return ""


def fetch_lists(max_candidates):
    """Fetch all sources, return deduped [(host, port, source)].

    Candidates are merged round-robin across sources so the first
    sources cannot fill the whole cap before later ones are even
    fetched (that starved the pool: sources_ok stuck at 3-4/9 and
    whole runs tested one list's dead entries, ending at 0 working).
    """
    per_source = []
    seen = set()
    sources_ok = 0
    for name, url in SOURCES:
        try:
            resp = requests.get(
                url, timeout=FETCH_TIMEOUT,
                headers={"User-Agent": "Mozilla/5.0"})
        except Exception as exc:  # noqa: BLE001 - one dead source != fail
            print("source %s: fetch failed (%s)" % (name, type(exc).__name__))
            continue
        if resp.status_code != 200:
            print("source %s: HTTP %s" % (name, resp.status_code))
            continue
        sources_ok += 1
        entries = []
        for line in resp.text.splitlines():
            m = PROXY_RE.match(line.strip())
            if not m:
                continue
            host, port = m.group(1), int(m.group(2))
            if not (1 <= port <= 65535):
                continue
            key = (host, port)
            if key in seen:
                continue
            seen.add(key)
            entries.append((host, port, name))
        per_source.append(entries)
    found = []
    idx = 0
    while len(found) < max_candidates:
        progressed = False
        for entries in per_source:
            if idx < len(entries):
                found.append(entries[idx])
                progressed = True
                if len(found) >= max_candidates:
                    break
        if not progressed:
            break
        idx += 1
    return found, sources_ok


def previous_pool_candidates():
    """Last run's working proxies, to retest first.

    Without this, a proven proxy was discarded whenever it fell
    outside the next run's fetched cap, so one unlucky run emptied
    the pool even while yesterday's winners still worked.
    """
    try:
        with open(POOL_PATH, encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return []
    out = []
    for entry in payload.get("proxies") or []:
        try:
            host = str(entry["host"])
            port = int(entry["port"])
        except (KeyError, TypeError, ValueError):
            continue
        if PROXY_RE.match("%s:%d" % (host, port)):
            out.append((host, port, "previous-pool"))
    return out


def baseline_ip():
    """Our own egress IP as httpbin sees it (no candidate proxy)."""
    try:
        resp = requests.get(
            TEST_URL_IP, timeout=10, headers={"User-Agent": "Mozilla/5.0"})
        origin = (resp.json() or {}).get("origin", "")
        return origin.split(",")[0].strip()
    except Exception:
        return ""


def curl_via_candidate(cand, url, timeout):
    """GET url through candidate proxy chained via the egress proxy.

    Returns (http_status, body_text, elapsed_seconds) or (None, "", elapsed).
    """
    egress = egress_proxy()
    cmd = ["curl", "-s", "-S", "--max-time", str(timeout),
           "-A", "Mozilla/5.0"]
    if egress:
        cmd += ["--preproxy", egress]
    cmd += ["-x", "http://%s:%d" % (cand[0], cand[1]),
            "-w", "\n%{http_code}", url]
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout + 5)
    except Exception:
        return None, "", time.monotonic() - start
    elapsed = time.monotonic() - start
    out = proc.stdout or ""
    lines = out.rsplit("\n", 1)
    body = lines[0] if len(lines) == 2 else out
    try:
        status = int(lines[1].strip()) if len(lines) == 2 else 0
    except ValueError:
        status = 0
    return status, body, elapsed


def test_one(args):
    """Test one candidate. Returns a pool entry dict or None."""
    cand, base_ip, timeout = args
    host, port, source = cand
    status, body, elapsed = curl_via_candidate(cand, TEST_URL_IP, timeout)
    if status != 200:
        return None
    try:
        origin = (json.loads(body) or {}).get("origin", "")
    except ValueError:
        return None
    if not origin:
        return None
    origin_first = origin.split(",")[0].strip()
    # Anonymity: does the server see OUR egress IP anywhere?
    # (origin equal to base, or a forwarded-for header carrying it.)
    anonymity = "anonymous"
    if base_ip and (origin_first == base_ip or base_ip in origin):
        anonymity = "transparent"
    else:
        status_h, body_h, _ = curl_via_candidate(
            cand, TEST_URL_HEADERS, timeout)
        if status_h == 200 and base_ip and base_ip in body_h:
            anonymity = "transparent"
    return {
        "host": host,
        "port": port,
        "scheme": "http",
        "latency_ms": int(elapsed * 1000),
        "anonymity": anonymity,
        "last_tested": now_iso(),
        "source": source,
    }


def main(argv):
    max_candidates = 400
    workers = 20
    timeout = 5
    i = 0
    while i < len(argv):
        if argv[i] == "--max" and i + 1 < len(argv):
            max_candidates = int(argv[i + 1])
            i += 2
        elif argv[i] == "--workers" and i + 1 < len(argv):
            workers = int(argv[i + 1])
            i += 2
        elif argv[i] == "--timeout" and i + 1 < len(argv):
            timeout = int(argv[i + 1])
            i += 2
        else:
            i += 1

    if not shutil.which("curl"):
        log_line("ERROR curl not found on PATH; cannot test proxies")
        return 2

    print("run started %s" % now_iso())
    # Fetch wide, then test port-443 candidates first: the sandbox
    # egress proxy only allows CONNECT to port 443 (verified
    # 2026-12-09: 15/15 port-443 candidates passed, non-443 runs
    # kept ending at 0 working), so other ports cannot be reached
    # from here at all and only waste the testing cap.
    fetched, sources_ok = fetch_lists(max_candidates * 6)
    fetched.sort(key=lambda c: 0 if c[1] == 443 else 1)
    fetched = fetched[:max_candidates]
    previous = previous_pool_candidates()
    seen = {(h, p) for h, p, _ in previous}
    candidates = previous + [c for c in fetched
                             if (c[0], c[1]) not in seen]
    candidates = candidates[:max_candidates + len(previous)]
    print("sources ok: %d/%d | candidates: %d"
          % (sources_ok, len(SOURCES), len(candidates)))
    if not candidates:
        log_line("ERROR no candidates fetched from any source")
        return 1

    base_ip = baseline_ip()
    print("baseline egress ip: %s" % (base_ip or "<unknown>"))

    def run_tests(cands, n_workers):
        out = []
        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            futures = {pool.submit(test_one, (c, base_ip, timeout)): c
                       for c in cands}
            for fut in as_completed(futures):
                try:
                    entry = fut.result()
                except Exception:
                    entry = None
                if entry:
                    out.append(entry)
        return out

    # Phase 1: previous winners + port-443 candidates at low
    # concurrency. Testing 400 at 20 workers collapses the egress
    # proxy (verified 2026-12-09: same candidates pass one-by-one,
    # a 400/20-worker run found 0), so keep this phase gentle and
    # skip the bulk phase entirely once the pool is healthy.
    priority = [c for c in candidates
                if c[1] == 443 or c[2] == "previous-pool"]
    rest = [c for c in candidates if c not in priority]
    working = run_tests(priority, 4)
    tested = len(priority)
    print("phase1 priority=%d working=%d" % (len(priority), len(working)))
    if len(working) < 8 and rest:
        working += run_tests(rest, workers)
        tested += len(rest)

    # Best first: anonymous, then lowest latency.
    working.sort(key=lambda e: (0 if e["anonymity"] == "anonymous" else 1,
                                e["latency_ms"]))
    anon = sum(1 for e in working if e["anonymity"] == "anonymous")
    best = working[0] if working else None
    payload = {
        "updated_at": now_iso(),
        "sources_ok": sources_ok,
        "sources_total": len(SOURCES),
        "found": len(candidates),
        "tested": tested,
        "working": len(working),
        "anonymous": anon,
        "proxies": working,
    }
    with open(POOL_PATH, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    log_line(
        "run done sources_ok=%d/%d found=%d tested=%d working=%d "
        "anonymous=%d best_latency_ms=%s pool=%s"
        % (sources_ok, len(SOURCES), len(candidates), tested,
           len(working), anon,
           best["latency_ms"] if best else "-",
           os.path.basename(POOL_PATH)))
    if best:
        print("best: %s:%d %s %dms"
              % (best["host"], best["port"], best["anonymity"],
                 best["latency_ms"]))
    else:
        print("no working proxies this run")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
