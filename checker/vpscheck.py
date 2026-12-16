"""Netflix check execution on the VPS (the permanent ReadTimeout fix).

The sandbox egress flaps (verified down twice in one afternoon while
the VPS stayed up), so a sandbox-only bulk check can hang at 0/192
with no request completing at all. The permanent fix moves the
Netflix check execution to the VPS (direct, stable internet) and
keeps the sandbox only for what must stay there: the bot's Telegram
polling (the bot-token surrogate only works through sandbox egress).

Pattern mirrors the Prime CBL runner (primevideo.run_cbl_on_vps):
the bot pipes the sessions JSON to the VPS over SSH, the runner
(~/nf-checker/run_check.py) runs checker.run_batch / mint_tokens
there and streams progress JSON lines on stdout, then prints the
final results JSON. The bot reads the progress lines live, so the
progress message moves (checked/hits/failed) instead of sitting at
0/192.

Fallback: when the VPS is unreachable (ssh fails / times out / the
runner returns no results), this returns None and the caller runs
the LOCAL check path with a clear "VPS unreachable, checked
locally" note — never a hang. The local path keeps the circuit
breaker / fail-fast behaviour (checker.py).

Sessions (live cookies) travel over SSH only, are never written to
disk on either side (stdin pipe in, results over stdout), and are
never logged. The runner is deployed from this project
(checker.py + netflix.py + uiformat.py + proxyconf.py +
run_check.py) — see vps/run_check.py and NOTES.md.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time

log = logging.getLogger(__name__)

VPS_HOST = os.environ.get("NF_CHECKER_VPS_HOST",
                          "godnews1.cafe24.com")
VPS_PORT = int(os.environ.get("NF_CHECKER_VPS_PORT", "2222"))
VPS_USER = os.environ.get("NF_CHECKER_VPS_USER", "nexa")
VPS_RUNNER = os.environ.get("NF_CHECKER_VPS_RUNNER",
                            "~/nf-checker/run_check.py")
VPS_SSH_KEY = os.path.expanduser("~/.ssh/id_ed25519")
VPS_PROXY = os.path.expanduser("~/workspace/vps_proxy.py")
# Bound on one delegated run. The batch itself is capped by
# checker.BATCH_MAX_S (600s), so 1200s is a generous ceiling for
# the SSH round-trip, never an indefinite hang. Results no longer
# depend on it: the runner saves them to a file on the VPS, and
# run_on_vps recovers that file when the SSH stream dies.
VPS_TIMEOUT_S = 1200
# Grace after the runner's progress reports done == total before
# run_on_vps stops waiting for the final results line / process
# exit and recovers from the saved file instead. Once every
# session has been checked, the runner only has to save the
# results file, print one small line and exit — seconds, not
# minutes. The 2026-12-07 23-cookie hang: progress hit 23/23 at
# 19:30:25, the runner then died without a final line or a saved
# file, and the caller sat silent on the full 1200s timeout
# because nothing told it the batch was already done. With this
# grace the same failure resolves in under a minute and falls
# back to the local check instead.
COMPLETION_GRACE_S = 45
# Fast-fail when SSH never reaches the runner (2026-12-10: sandbox
# egress allows only port 443, SSH on 2222 hangs in the proxy, and
# the bot sat at "waiting for the first VPS update" — then wasted
# up to 2x60s more on results-file recovery over the same dead SSH
# before the local fallback even started). A healthy runner emits
# its first progress line within seconds; no line in this window
# means unreachable: kill ssh, skip recovery, go local. The
# failure is then cached so following batches skip the VPS
# entirely instead of paying the wait again.
FIRST_LINE_TIMEOUT_S = float(
    os.environ.get("NF_CHECKER_VPS_FIRST_LINE_S", "20"))
UNREACHABLE_CACHE_S = float(
    os.environ.get("NF_CHECKER_VPS_DOWN_CACHE_S", "600"))
_vps_down_until = 0.0


class _VpsNoLine(Exception):
    """SSH produced no runner line within FIRST_LINE_TIMEOUT_S."""
# Clock-skew margin (seconds) when comparing a results file's
# epoch (VPS clock) against the run's start (sandbox clock).
RESULTS_FILE_SKEW_S = 120


async def _ssh_stdout(cmd, timeout=20):
    """Run one short command on the VPS over SSH and return its
    stdout bytes, or None on any failure. Never raises."""
    argv = _ssh_base() + [cmd]
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE)
        out, _err = await asyncio.wait_for(proc.communicate(),
                                           timeout=timeout)
    except Exception:  # noqa: BLE001 - recovery is best-effort
        return None
    return out or None


async def _fetch_vps_results_path(path):
    """Fetch one specific results file from the VPS by path.

    The runner's final line names the file it saved; fetching
    that exact path beats guessing the newest one. Returns the
    result dict, or None. Never raises.
    """
    if not path or ".." in str(path) or not str(path).startswith("/"):
        return None
    out = await _ssh_stdout("cat %s" % path)
    if not out:
        return None
    try:
        data = json.loads(out.decode("utf-8", errors="replace"))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


async def _fetch_vps_results_file(mode, since_epoch=None):
    """Fetch the newest results_<mode>_<epoch>.json the runner saved.

    Used when the SSH stream dies or times out before the final
    results line arrives: the batch may have finished and saved
    its results on the VPS even though the caller never saw them.
    ``since_epoch`` (a sandbox epoch) restricts the choice to
    files this run could have written -- without it, a dead stream
    would happily "recover" a stale file from an older batch (the
    2026-12-07 23-cookie hang: the newest file on the VPS was a
    192-check from hours earlier, which must never be served as
    this batch's result). The epoch in the filename is the VPS
    clock at save time; a small skew margin is allowed.
    Returns the result dict, or None when no file exists / the
    VPS is unreachable. Never raises.
    """
    out = await _ssh_stdout(
        "ls -t ~/nf-checker/results_%s_*.json 2>/dev/null" % mode)
    if not out:
        return None
    pattern = re.compile(r"results_%s_(\d+)\.json$" % re.escape(mode))
    for name in out.decode("utf-8", errors="replace").split():
        match = pattern.search(name.strip())
        if not match:
            continue
        if since_epoch is not None and \
                int(match.group(1)) < since_epoch - RESULTS_FILE_SKEW_S:
            continue
        return await _fetch_vps_results_path(name.strip())
    return None


def vps_enabled():
    """False when the user disabled VPS delegation explicitly."""
    return os.environ.get("NF_CHECKER_VPS_DISABLE", "").strip().lower() \
        not in ("1", "true", "yes")


def _ssh_base():
    return ["ssh", "-i", VPS_SSH_KEY,
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=15",
            "-o", "BatchMode=yes",
            "-o", "ProxyCommand=python3 %s %%h %%p" % VPS_PROXY,
            "-p", str(VPS_PORT),
            "%s@%s" % (VPS_USER, VPS_HOST)]


async def _default_run(argv, payload, timeout_s, on_line=None):
    """Run ssh, streaming stdout lines to on_line as they arrive.

    Returns (returncode, stdout_text). Kills the process on timeout.
    Stderr is drained (discarded) so a chatty runner cannot block
    on a full pipe.
    """
    proc = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE)
    lines = []

    async def _drain(stream):
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                break

    drain_task = asyncio.create_task(_drain(proc.stderr))
    try:
        try:
            proc.stdin.write(payload)
            await proc.stdin.drain()
            proc.stdin.close()
        except (BrokenPipeError, ConnectionResetError):
            pass

        async def _read_stdout():
            # Chunk-read, NOT readline(): asyncio's StreamReader has
            # a 64 KiB line limit, and the runner's final results
            # line is ~700 KiB for a 192-session batch. readline()
            # raises ValueError on it, the reader stops, the
            # runner blocks writing to the full pipe, and the
            # caller hangs until the SSH timeout — that is exactly
            # how the 2026-12-07 192-run lost its results at 930s
            # even though the batch itself finished in ~45s.
            # Splitting on newlines by hand has no length limit.
            buf = bytearray()

            def _emit(raw):
                line = bytes(raw).decode(
                    "utf-8", errors="replace").strip()
                if line:
                    lines.append(line)
                    if on_line is not None:
                        on_line(line)

            while True:
                chunk = await proc.stdout.read(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                while True:
                    idx = buf.find(b"\n")
                    if idx < 0:
                        break
                    _emit(buf[:idx])
                    del buf[:idx + 1]
            if buf:
                _emit(buf)

        await asyncio.wait_for(_read_stdout(), timeout=timeout_s)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        raise
    except asyncio.CancelledError:
        # Cancelled (stop button / caller going away) — kill the ssh
        # process so it cannot keep running the batch on the VPS.
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        raise
    finally:
        await proc.wait()
        drain_task.cancel()
    return proc.returncode, "\n".join(lines)


async def run_on_vps(sessions, mode="check", progress_cb=None,
                     timeout_s=VPS_TIMEOUT_S, stop_flag=None,
                     filter_free=False, _run=None):
    """Run a Netflix batch on the VPS.

    ``mode`` is "check" (full check_one per session) or "mint"
    (nftoken per session). ``progress_cb`` is called live as the
    runner streams progress: (done, total, hits, failed, filtered)
    for "check", (done, total, minted, failed) for "mint".
    ``stop_flag`` is the caller's mutable [bool] (the Stop button):
    when set, the ssh run is killed and a stopped result is
    returned (no local fallback — the user asked to stop).
    ``filter_free`` is passed to the runner so the VPS batch
    filters free accounts exactly like the local one.

    Returns the runner's result dict (the same shape as
    checker.run_batch / checker.mint_tokens) plus "via": "vps" —
    or None when the VPS is unreachable / failed, in which case the
    caller must run the local path. Never raises (except on outer
    cancellation), never hangs past timeout_s.
    """
    if not vps_enabled():
        return None
    if _run is None and time.monotonic() < _vps_down_until:
        # Recently proven unreachable — go straight to local.
        return None
    sessions = [s for s in (sessions or []) if isinstance(s, dict)]
    payload = json.dumps({"mode": mode, "sessions": sessions,
                          "filter_free": bool(filter_free)}).encode(
                              "utf-8")
    argv = _ssh_base() + ["python3 %s --mode %s" % (VPS_RUNNER, mode)]
    result = [None]
    result_file = [None]
    # Monotonic time when the runner first reported done == total
    # (None until then); the completion grace is measured from it.
    completed_at = [None]
    # Sandbox epoch when this run started; the newest-file recovery
    # only considers files this run could have written.
    run_started_epoch = int(time.time())
    saw_line = [False]

    def _mark_down():
        global _vps_down_until
        if _run is None:
            _vps_down_until = time.monotonic() + UNREACHABLE_CACHE_S

    async def _recover():
        """Fetch the runner's saved results, by exact path first,
        then newest file of this mode. Returns the dict or None.

        A recovered file is only believed when its "total" matches
        this batch's session count: without that, a dead stream
        would serve an older batch's results as this batch's (the
        newest file on the VPS during the 2026-12-07 23-cookie
        hang was a 192-check from hours earlier). A mismatch means
        the file is not this run's — fall through to the local
        check instead of delivering wrong results.
        """
        if result_file[0]:
            data = await _fetch_vps_results_path(result_file[0])
            if data is not None and data.get("total") == len(sessions):
                return data
        data = await _fetch_vps_results_file(
            mode, since_epoch=run_started_epoch)
        if data is not None and data.get("total") == len(sessions):
            return data
        return None

    def _on_line(line):
        if not line.startswith("{"):
            return
        try:
            msg = json.loads(line)
        except ValueError:
            return
        saw_line[0] = True
        if msg.get("type") == "progress":
            # The batch has finished checking once done == total:
            # from here the runner only has to save the results
            # file, print one small line and exit. Record the
            # moment so the wait below can stop trusting the SSH
            # stream after a short grace instead of the full
            # timeout (the 2026-12-07 23-cookie hang: progress
            # reached 23/23 and then the stream went silent).
            try:
                done = int(msg.get("done") or 0)
                total = int(msg.get("total") or 0)
            except (TypeError, ValueError):
                done, total = 0, 0
            if total and done >= total and completed_at[0] is None:
                completed_at[0] = time.monotonic()
            if progress_cb is not None:
                try:
                    if mode == "mint":
                        progress_cb(msg.get("done", 0),
                                    msg.get("total", 0),
                                    msg.get("minted", 0),
                                    msg.get("failed", 0))
                    else:
                        progress_cb(msg.get("done", 0),
                                    msg.get("total", 0),
                                    msg.get("hits", 0),
                                    msg.get("failed", 0),
                                    msg.get("filtered", 0))
                except Exception:
                    pass
        elif msg.get("type") == "results":
            # New shape: {"result": null, "file": <path>,
            # "summary": {...}} — the results live in the file,
            # the line stays small (a 192-batch result is ~700 KiB
            # and used to deadlock the SSH pipe). Old shape with
            # an inline "result" still works.
            if msg.get("file"):
                result_file[0] = msg.get("file")
            if msg.get("result") is not None:
                result[0] = msg.get("result")

    run = _run or _default_run
    run_task = asyncio.ensure_future(
        run(argv, payload, timeout_s, _on_line))
    stopped_by_user = [False]

    async def _watch_stop():
        while not run_task.done():
            if stop_flag is not None and stop_flag[0]:
                stopped_by_user[0] = True
                run_task.cancel()
                return
            await asyncio.sleep(0.5)

    watch_task = (asyncio.ensure_future(_watch_stop())
                  if stop_flag is not None else None)

    async def _wait_run():
        """Wait for the SSH run, but stop trusting the stream once
        the batch has reported done == total.

        A batch that finished checking must deliver its final
        results line / exit within COMPLETION_GRACE_S; if it does
        not, the runner is dead and the SSH stream is wedged (its
        stdout never EOFs, so a plain wait_for would sit out the
        whole timeout_s + 30 while the user stares at a frozen
        100% progress message). Raising TimeoutError here sends
        the caller to the same file recovery as a real timeout —
        and, when no file exists, to the local fallback.
        Polling in 1s slices keeps the stop-flag watcher and the
        run task's own completion visible immediately.
        """
        started = time.monotonic()
        deadline = started + timeout_s + 30
        while True:
            if run_task.done():
                return await run_task
            now = time.monotonic()
            if not saw_line[0] and \
                    now >= started + FIRST_LINE_TIMEOUT_S:
                log.warning(
                    "VPS produced no runner line within %.0fs — "
                    "unreachable, falling back to local check",
                    FIRST_LINE_TIMEOUT_S)
                run_task.cancel()
                raise _VpsNoLine()
            if now >= deadline:
                raise asyncio.TimeoutError()
            if completed_at[0] is not None and \
                    now >= completed_at[0] + COMPLETION_GRACE_S:
                log.warning(
                    "VPS batch reported done==total but no final "
                    "results line within %ds — recovering from "
                    "the saved file instead", COMPLETION_GRACE_S)
                try:
                    run_task.cancel()
                except Exception:  # noqa: BLE001 - best-effort kill
                    pass
                raise asyncio.TimeoutError()
            await asyncio.sleep(1.0)

    try:
        returncode, _stdout = await _wait_run()
    except _VpsNoLine:
        # SSH never reached the runner: recovery over the same
        # dead SSH would only waste more time. Local fallback now.
        _mark_down()
        return None
    except asyncio.TimeoutError:
        # SSH stream died, but the runner may have finished and
        # saved results on the VPS — recover them from the file
        # before giving up.
        recovered = await _recover()
        if recovered is not None:
            out = dict(recovered)
            out["via"] = "vps"
            out["recovered_from_file"] = True
            return out
        return None
    except asyncio.CancelledError:
        if stopped_by_user[0]:
            return {"stopped": True, "via": "vps", "aborted": False,
                    "reason": None, "hits": [], "failed": 0,
                    "filtered": 0, "total": len(sessions),
                    "elapsed_s": 0.0, "network_errors": 0,
                    "results": [], "minted": 0}
        raise
    except Exception as exc:  # noqa: BLE001 - VPS unreachable
        log.warning("VPS run failed: %s", type(exc).__name__)
        if not saw_line[0]:
            _mark_down()
            return None
        recovered = await _recover()
        if recovered is not None:
            out = dict(recovered)
            out["via"] = "vps"
            out["recovered_from_file"] = True
            return out
        return None
    finally:
        if watch_task is not None:
            watch_task.cancel()
    if returncode != 0 or result[0] is None:
        if returncode != 0:
            log.warning("VPS run returned %s with no results",
                        returncode)
        if not saw_line[0]:
            # ssh itself failed (e.g. 255, proxy closed CONNECT):
            # no runner ever ran, nothing to recover.
            _mark_down()
            return None
        recovered = await _recover()
        if recovered is not None:
            out = dict(recovered)
            out["via"] = "vps"
            out["recovered_from_file"] = True
            return out
        return None
    out = dict(result[0])
    out["via"] = "vps"
    return out
