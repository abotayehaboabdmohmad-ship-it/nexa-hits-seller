"""Batch-job persistence so bulk checks survive bot/VM restarts.

A job file (mode 600, in batch_jobs/) holds the accounts still to
check plus every result finished so far. It is written as the batch
runs and deleted when the batch completes and its results are sent.
If the process dies mid-batch (VM reboot every ~2h), the file stays;
on startup the bot tells the owner and /resume continues from the
first unchecked account -- finished accounts are never rechecked.

Job files contain credentials (mail:pass / cookies) exactly like the
upload they came from, so: directory 700, files 600, never logged,
deleted on completion.
"""
from __future__ import annotations

import json
import os
import time
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))


def jobs_dir():
    return os.environ.get("BATCH_JOBS_DIR") or os.path.join(
        _HERE, "batch_jobs")


def _json_safe(value):
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _path(job_id):
    return os.path.join(jobs_dir(), "%s.json" % job_id)


def save(job, force=False):
    """Atomically persist job (throttled unless force)."""
    now = time.time()
    if not force and now - job.get("_saved_at", 0) < 2.0 \
            and job.get("_since_save", 0) < 5:
        return False
    job["_saved_at"] = now
    job["_since_save"] = 0
    job["updated_at"] = now
    os.makedirs(jobs_dir(), mode=0o700, exist_ok=True)
    try:
        os.chmod(jobs_dir(), 0o700)
    except OSError:
        pass
    tmp = _path(job["id"]) + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(_json_safe(
            {k: v for k, v in job.items()
             if not k.startswith("_")}), fh)
    os.replace(tmp, _path(job["id"]))
    return True


def create(service, chat_id, user_id, source_name, meta, accounts):
    job = {
        "id": uuid.uuid4().hex[:16],
        "service": service,
        "chat_id": chat_id,
        "user_id": user_id,
        "source_name": source_name,
        "meta": meta or {},
        "accounts": accounts,
        "results": {},          # str(idx) -> result dict
        "total": len(accounts),
        "created_at": time.time(),
        "updated_at": time.time(),
        "_saved_at": 0.0,
        "_since_save": 99,
    }
    save(job, force=True)
    return job


def record(job, idx, result):
    if job is None:
        return
    job["results"][str(idx)] = result
    job["_since_save"] = job.get("_since_save", 0) + 1
    try:
        save(job)
    except Exception:
        pass  # disk hiccup must never kill the batch


def finish(job):
    """Batch completed + results sent: delete the job file.

    An INCOMPLETE batch (stopped on rate-limit/bot-blocked with
    accounts unchecked) is KEPT, never deleted — /resume or the
    next startup continues it. Returns True when deleted."""
    if not job:
        return True
    total = job.get("total") or 0
    done = len(job.get("results") or {})
    prog_done = (job.get("progress") or {}).get("done") or 0
    if total and done < total and prog_done < total:
        try:
            save(job, force=True)
        except Exception:
            pass
        return False
    try:
        os.remove(_path(job["id"]))
    except OSError:
        pass
    return True


def load(job_id):
    try:
        with open(_path(job_id), encoding="utf-8") as fh:
            job = json.load(fh)
    except (OSError, ValueError):
        return None
    job["_saved_at"] = 0.0
    job["_since_save"] = 99
    return job


def list_jobs(user_id=None):
    out = []
    try:
        names = os.listdir(jobs_dir())
    except OSError:
        return out
    for name in sorted(names):
        if not name.endswith(".json"):
            continue
        job = load(name[:-5])
        if not job:
            continue
        if user_id is not None and job.get("user_id") != user_id:
            continue
        out.append(job)
    out.sort(key=lambda j: j.get("created_at", 0))
    return out


def remaining_indices(job):
    done = set(job.get("results") or {})
    return [i for i in range(job.get("total", 0))
            if str(i) not in done]


def results_by_idx(job):
    return {int(k): v for k, v in (job.get("results") or {}).items()}
