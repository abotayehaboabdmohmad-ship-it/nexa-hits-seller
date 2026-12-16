"""Admin control for the standalone 5sim OTP bot (~/workspace/otp-bot).

Token flow (no .env editing by Mohamad): admin sends
``/otpbot token <token>`` in the checker bot; the message is deleted,
the token is validated with getMe, stored mode-600 in
``otp-bot/bot_token.txt`` (never echoed/logged), and the OTP bot
supervisor is launched. ``/otpbot status|stop|start`` manage it.
"""
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

OTP_DIR = os.path.expanduser("~/workspace/otp-bot")
TOKEN_FILE = os.path.join(OTP_DIR, "bot_token.txt")
META_FILE = os.path.join(OTP_DIR, "bot_meta.json")
SUPERVISOR_PID = os.path.join(OTP_DIR, "supervisor.pid")
BOT_PID = os.path.join(OTP_DIR, "bot.pid")
LOG_FILE = os.path.join(OTP_DIR, "otp_bot.log")
LAUNCHER = os.path.join(OTP_DIR, "launch_otp.py")
_TOKEN_RE = re.compile(r"^\d{6,}:[A-Za-z0-9_-]{30,}$")


def _write_private(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def validate_token(token, opener=None):
    """getMe check. Returns (ok, info_dict_or_error_str). Token is
    never included in errors/logs."""
    token = (token or "").strip()
    if not _TOKEN_RE.match(token):
        return False, "token format looks wrong (expected 123456:ABC...)"
    req = urllib.request.Request(
        "https://api.telegram.org/bot%s/getMe" % token)
    try:
        open_fn = opener or urllib.request.urlopen
        with open_fn(req, timeout=20) as resp:
            data = json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return False, "Telegram rejected the token (HTTP %s)" % exc.code
    except Exception:
        return False, "could not reach Telegram to validate the token"
    if not data.get("ok"):
        return False, "Telegram rejected the token"
    result = data.get("result") or {}
    return True, {"id": result.get("id"),
                  "username": result.get("username"),
                  "first_name": result.get("first_name")}


def _pid_alive(pid_file, needle):
    try:
        with open(pid_file) as fh:
            pid = int(fh.read().strip())
    except Exception:
        return None
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as fh:
            cmd = fh.read().decode(errors="ignore")
    except Exception:
        return None
    return pid if needle in cmd else None


def status():
    meta = {}
    try:
        with open(META_FILE) as fh:
            meta = json.load(fh)
    except Exception:
        pass
    return {
        "token_saved": os.path.exists(TOKEN_FILE),
        "username": meta.get("username"),
        "bot_id": meta.get("id"),
        "supervisor_pid": _pid_alive(SUPERVISOR_PID, "launch_otp"),
        "bot_pid": _pid_alive(BOT_PID, "bot.py"),
    }


def _python():
    venv = os.path.expanduser(
        "~/workspace/netflix-checker-bot/.venv/bin/python")
    return venv if os.path.exists(venv) else sys.executable


def launch():
    """Start the OTP supervisor if not already running."""
    st = status()
    if st["supervisor_pid"]:
        return st
    if not st["token_saved"]:
        raise RuntimeError("no OTP bot token saved yet")
    env = {k: v for k, v in os.environ.items()
           if k.lower() != "no_proxy"}
    env["PYTHONUNBUFFERED"] = "1"
    log = open(LOG_FILE, "ab")
    subprocess.Popen([_python(), LAUNCHER], cwd=OTP_DIR, env=env,
                     stdout=log, stderr=subprocess.STDOUT,
                     stdin=subprocess.DEVNULL, start_new_session=True)
    for _ in range(30):
        time.sleep(0.2)
        st = status()
        if st["supervisor_pid"] and st["bot_pid"]:
            break
    return status()


def stop():
    """SIGTERM the supervisor (it forwards to the bot child)."""
    pid = _pid_alive(SUPERVISOR_PID, "launch_otp")
    if not pid:
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return False
    for _ in range(50):
        if not _pid_alive(SUPERVISOR_PID, "launch_otp"):
            break
        time.sleep(0.2)
    return True


def set_token(token):
    """Validate, store mode-600, (re)launch. Returns status dict
    plus validated identity. Raises ValueError on a bad token."""
    ok, info = validate_token(token)
    if not ok:
        raise ValueError(info)
    was_running = bool(status()["supervisor_pid"])
    if was_running:
        stop()
    _write_private(TOKEN_FILE, token.strip() + "\n")
    _write_private(META_FILE, json.dumps(info))
    st = launch()
    st.update(info)
    return st
