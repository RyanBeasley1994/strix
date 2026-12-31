"""Handing a finding to the Tendril project manager.

The viewer cannot reach Tendril itself (it is a separate process, usually opened in its own browser
window), so it does what steering does: it leaves a small file in the run folder for whatever launched
the run to pick up. Tendril sees the request, sends the finding to the project's manager chat, and
marks the file ``sent``. The viewer reads the same files back to show where each finding stands.

One file per finding, ``<run>/manager/<finding id>.json``::

    {"finding_id", "title", "message", "requested_at", "status": "requested" | "sent",
     "sent_at"?, "project"?}

Asking again for a finding that was already handed over is a no-op, so a double click cannot send the
same bug to the manager twice. A finding still only ``requested`` can be re-requested (a refreshed
message replaces the old one), which covers an edited finding before Tendril has picked it up.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any


REQUESTED = "requested"
SENT = "sent"

_SAFE_ID = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")


def manager_dir(run_dir: Path) -> Path:
    return run_dir / "manager"


def valid_finding_id(finding_id: object) -> bool:
    return isinstance(finding_id, str) and bool(_SAFE_ID.match(finding_id)) and ".." not in finding_id


def _path(run_dir: Path, finding_id: str) -> Path:
    return manager_dir(run_dir) / f"{finding_id}.json"


def _read(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def request(run_dir: Path, finding_id: str, title: str, message: str) -> dict[str, Any]:
    """Queues a finding for the manager and returns its record. Already ``sent`` is left as it is."""
    if not valid_finding_id(finding_id):
        raise ValueError("invalid finding id")
    path = _path(run_dir, finding_id)
    existing = _read(path)
    if existing and existing.get("status") == SENT:
        return existing
    record = {
        "finding_id": finding_id,
        "title": title,
        "message": message,
        "requested_at": time.time(),
        "status": REQUESTED,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(record), encoding="utf-8")
    os.replace(tmp, path)
    return record


def states(run_dir: Path) -> dict[str, dict[str, Any]]:
    """Where each handed-over finding stands, by finding id. The message body is left out."""
    out: dict[str, dict[str, Any]] = {}
    directory = manager_dir(run_dir)
    if not directory.is_dir():
        return out
    for path in sorted(directory.glob("*.json")):
        data = _read(path)
        if not data or not valid_finding_id(data.get("finding_id")):
            continue
        out[str(data["finding_id"])] = {
            "status": SENT if data.get("status") == SENT else REQUESTED,
            "requested_at": data.get("requested_at"),
            "sent_at": data.get("sent_at"),
            "project": data.get("project"),
        }
    return out
