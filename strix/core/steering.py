"""Steering a live scan from a viewer in another process.

``strix view`` is a separate process, so it cannot call the running scan's coordinator. It drops each
message as a small file in ``<run>/steering/inbox/``; the scan (see :func:`pump`) picks them up,
delivers each to the named agent the way the TUI does, and files the outcome under ``steering/done/``.
A message that cannot be delivered for a while (agent unknown or finished) is filed as ``failed``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import itertools
import time
import uuid
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

POLL_SECONDS = 1.0
# How long an undeliverable message is retried before it is filed as failed (an agent that is
# still starting is not known to the coordinator yet).
GIVE_UP_SECONDS = 90.0


def inbox_dir(run_dir: Path) -> Path:
    return run_dir / "steering" / "inbox"


def done_dir(run_dir: Path) -> Path:
    return run_dir / "steering" / "done"


def resume_request_path(run_dir: Path) -> Path:
    return run_dir / "steering" / "resume_request.json"


def _write_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload), encoding="utf-8")
    os.replace(tmp, path)


def request_resume(run_dir: Path, message: str) -> None:
    """A message sent to a finished run: there is no live scan to queue it in, so it is left for
    whatever launched this run (the CLI's own job runner, in coding-env) to notice and resume the
    scan with this message as its new instruction. Overwrites any request not yet picked up."""
    _write_atomic(resume_request_path(run_dir), {"message": message, "requested_at": time.time()})


_sequence = itertools.count()


def enqueue(run_dir: Path, agent_id: str, message: str) -> str:
    """Queue a message for a live scan; returns its id.

    The id leads with the millisecond timestamp so messages sort in the order they were queued, but
    two calls in the same millisecond would tie on that alone, so a per-process counter breaks the tie
    (the uuid suffix makes the filename unique either way, but not the ordering).
    """
    message_id = f"{int(time.time() * 1000):013d}-{next(_sequence):06d}-{uuid.uuid4().hex[:8]}"
    _write_atomic(
        inbox_dir(run_dir) / f"{message_id}.json",
        {"id": message_id, "agent_id": agent_id, "message": message, "queued_at": time.time()},
    )
    return message_id


def _file_result(run_dir: Path, path: Path, entry: dict[str, Any], status: str) -> None:
    _write_atomic(done_dir(run_dir) / path.name, {**entry, "status": status, "at": time.time()})
    with contextlib.suppress(OSError):
        path.unlink()


async def deliver_pending(run_dir: Path, coordinator: Any, *, now: float | None = None) -> int:
    """Delivers what is in the inbox, oldest first; returns how many were delivered."""
    inbox = inbox_dir(run_dir)
    if not inbox.is_dir():
        return 0
    delivered = 0
    for path in sorted(inbox.glob("*.json")):
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
            agent_id, message = str(entry["agent_id"]), str(entry["message"])
        except (OSError, ValueError, KeyError):
            with contextlib.suppress(OSError):
                path.unlink()
            continue
        try:
            ok = bool(
                await coordinator.send(
                    agent_id, {"from": "user", "content": message, "type": "instruction"}
                )
            )
        except Exception:
            logger.exception("steering delivery failed for %s", agent_id)
            ok = False
        if ok:
            _file_result(run_dir, path, entry, "delivered")
            delivered += 1
        elif (now if now is not None else time.time()) - float(entry.get("queued_at") or 0) > GIVE_UP_SECONDS:
            _file_result(run_dir, path, entry, "failed")
    return delivered


async def pump(run_dir: Path, coordinator: Any) -> None:
    """Runs for the life of a scan, delivering steering messages as they arrive."""
    while True:
        try:
            await deliver_pending(run_dir, coordinator)
        except Exception:
            logger.exception("steering pump error")
        await asyncio.sleep(POLL_SECONDS)
