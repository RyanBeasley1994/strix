"""The pentest audit log: operator actions plus what the AI did in each scan.

Two sources are merged into one newest-first list:

* **Operator events** -- pentest created, scope changed or re-applied,
  agreement uploaded, scan / retest / Ask launched, service reviewed, fix added
  or changed, report exported, agent steered. These are written by this module
  as JSON lines to ``clients/<client_id>/audit/<engagement_id>.jsonl``. The file
  is only ever opened in append mode; no code path rewrites or truncates it.
  Each line carries ``prev``, the SHA-256 of the previous line's exact bytes
  (64 zeros for the first line), so editing, removing or reordering a line
  breaks the chain and ``chainValid`` comes back false. The chain makes such
  edits *detectable*; it does not prevent them -- anyone who can write the file
  can also rewrite every later hash.

* **Run events** -- each tool call, chat message and approval decision from the
  transcripts of the pentest's scans, read through ``transcript.py``. Those are
  the engine's own records; they sit outside the chain and are only as
  trustworthy as the run directory they are read from.

Argument values whose key looks like a credential (password, token, api_key,
authorization, cookie, secret, ...) are redacted before anything is returned.
"""

from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import os
import re
import threading
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.interface.viewer import clients, engagements


try:  # POSIX only; elsewhere the in-process lock alone serialises appends.
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]
from strix.interface.viewer.transcript import build_run_state


if TYPE_CHECKING:
    from pathlib import Path


KINDS = ("tool", "message", "approval", "operator")
GENESIS = "0" * 64
MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 50
MAX_DETAIL = 20_000
MAX_SUMMARY = 300
REDACTED = "[redacted]"

_CREDENTIAL_KEY = re.compile(
    r"pass(word|wd|phrase)?|token|api[_-]?key|authori[sz]ation|cookie|secret|credential|private[_-]?key",
    re.IGNORECASE,
)

# One lock per process serialises read-last-line + append; flock (POSIX) also
# guards against a second process appending at the same moment.
_append_lock = threading.Lock()


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def audit_path(data_root: Path, client_id: str, engagement_id: str) -> Path:
    return clients.client_dir(data_root, client_id) / "audit" / f"{engagement_id}.jsonl"


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def to_iso_utc(value: Any) -> str:
    """Normalise a timestamp (ISO string or unix seconds) to ISO 8601 UTC."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        dt = datetime.fromtimestamp(float(value), tz=UTC)
    elif isinstance(value, str) and value:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return value
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
    else:
        return ""
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sort_key(entry: dict[str, Any]) -> float:
    try:
        return datetime.fromisoformat(str(entry.get("ts")).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def redact(value: Any) -> Any:
    """Copy of ``value`` with credential-looking keys' values replaced."""
    if isinstance(value, dict):
        return {
            k: (REDACTED if _CREDENTIAL_KEY.search(str(k)) else redact(v)) for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def _clip(text: Any, limit: int) -> str:
    s = "" if text is None else str(text)
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _line_hash(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


def _last_line(path: Path) -> bytes | None:
    """The file's last non-empty line (without its newline), read from the end."""
    try:
        with path.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            chunk = 4096
            data = b""
            pos = size
            while pos > 0:
                step = min(chunk, pos)
                pos -= step
                stream.seek(pos)
                data = stream.read(step) + data
                stripped = data.rstrip(b"\n")
                if b"\n" in stripped:
                    return stripped.rsplit(b"\n", 1)[1]
            stripped = data.rstrip(b"\n")
            return stripped or None
    except OSError:
        return None


# --------------------------------------------------------------------------- #
# Operator events (append-only, hash-chained)
# --------------------------------------------------------------------------- #


def record(
    data_root: Path,
    engagement: dict[str, Any],
    summary: str,
    *,
    detail: Any = "",
    actor: str = "operator",
    run_name: str | None = None,
    service_key: str | None = None,
) -> dict[str, Any]:
    """Append one operator event to the pentest's audit file and return it."""
    path = audit_path(data_root, engagement["clientId"], engagement["id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    if not isinstance(detail, str):
        detail = json.dumps(redact(detail), sort_keys=True, default=str)
    with _append_lock, path.open("ab") as stream:
        if fcntl is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        last = _last_line(path)
        entry = {
            "id": uuid.uuid4().hex,
            "ts": now_iso(),
            "kind": "operator",
            "actor": actor,
            "summary": _clip(summary, MAX_SUMMARY),
            "detail": _clip(detail, MAX_DETAIL),
            "runName": run_name,
            "serviceKey": service_key,
            "prev": _line_hash(last) if last else GENESIS,
        }
        stream.write(json.dumps(entry, sort_keys=True).encode("utf-8") + b"\n")
        stream.flush()
    return entry


def record_for_client(data_root: Path, client_id: str, summary: str, *, detail: Any = "") -> int:
    """Append a client-level event (scope, agreement upload) to every open pentest."""
    count = 0
    for engagement in engagements.list_engagements(data_root, client_id):
        if engagement.get("status") == "open":
            record(data_root, engagement, summary, detail=detail)
            count += 1
    return count


def read_operator_events(path: Path) -> tuple[list[dict[str, Any]], bool]:
    """Every parseable operator event, plus whether the hash chain is intact."""
    try:
        raw = path.read_bytes()
    except OSError:
        return [], True
    entries: list[dict[str, Any]] = []
    valid = True
    prev = GENESIS
    for line in raw.split(b"\n"):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            valid = False
            prev = _line_hash(line)
            continue
        if not isinstance(value, dict):
            valid = False
            prev = _line_hash(line)
            continue
        if value.get("prev") != prev:
            valid = False
        prev = _line_hash(line)
        entries.append(
            {
                "id": str(value.get("id") or ""),
                "ts": to_iso_utc(value.get("ts")),
                "kind": "operator",
                "actor": str(value.get("actor") or "operator"),
                "summary": str(value.get("summary") or ""),
                "detail": str(value.get("detail") or ""),
                "runName": value.get("runName"),
                "serviceKey": value.get("serviceKey"),
            }
        )
    return entries, valid


def last_activity(data_root: Path, client_id: str) -> float | None:
    """mtime of the client's newest audit file, or None."""
    base = clients.client_dir(data_root, client_id) / "audit"
    try:
        stamps = [p.stat().st_mtime for p in base.glob("*.jsonl")]
    except OSError:
        return None
    return max(stamps, default=None)


# --------------------------------------------------------------------------- #
# Run events (from the engine's transcripts; outside the chain)
# --------------------------------------------------------------------------- #


def run_events(run_dir: Path, run_name: str, service_key: str | None) -> list[dict[str, Any]]:
    try:
        state = build_run_state(run_dir)
    except Exception:  # noqa: BLE001 - a broken run must not break the whole log
        return []
    names = {
        str(a.get("id")): str(a.get("name") or a.get("id") or "agent")
        for a in state.get("agents", [])
        if isinstance(a, dict)
    }
    out: list[dict[str, Any]] = []
    for event in state.get("events", []):
        if not isinstance(event, dict):
            continue
        data = event.get("data") if isinstance(event.get("data"), dict) else {}
        agent = names.get(str(event.get("agent_id")), str(event.get("agent_id") or "agent"))
        base = {
            "id": f"{run_name}:{event.get('id')}",
            "ts": to_iso_utc(event.get("timestamp")),
            "runName": run_name,
            "serviceKey": service_key,
        }
        if event.get("type") == "tool":
            tool = str(data.get("tool_name") or "tool")
            status = str(data.get("status") or "")
            args = redact(data.get("args") if isinstance(data.get("args"), dict) else {})
            out.append(
                {
                    **base,
                    "kind": "tool",
                    "actor": agent,
                    "summary": f"{tool} ({status})" if status else tool,
                    "detail": _clip(
                        json.dumps({"tool": tool, "args": args, "status": status}, default=str),
                        MAX_DETAIL,
                    ),
                }
            )
        elif event.get("type") == "chat":
            role = str(data.get("role") or "")
            content = str(data.get("content") or "")
            out.append(
                {
                    **base,
                    "kind": "message",
                    "actor": "operator" if role == "user" else agent,
                    "summary": _clip(" ".join(content.split()), MAX_SUMMARY),
                    "detail": _clip(content, MAX_DETAIL),
                }
            )
    for index, approval in enumerate(state.get("approval_history") or []):
        if not isinstance(approval, dict):
            continue
        content = str(approval.get("content") or "")
        summary = approval.get("summary") or (content.splitlines()[0] if content else "Approval")
        out.append(
            {
                "id": f"{run_name}:approval:{index}",
                "ts": to_iso_utc(approval.get("timestamp")),
                "kind": "approval",
                "actor": "operator",
                "summary": _clip(summary, MAX_SUMMARY),
                "detail": _clip(content, MAX_DETAIL),
                "runName": run_name,
                "serviceKey": service_key,
            }
        )
    return out


# --------------------------------------------------------------------------- #
# Query
# --------------------------------------------------------------------------- #


def collect(
    data_root: Path, base_dir: Path, engagement: dict[str, Any]
) -> tuple[list[dict[str, Any]], bool]:
    """Every audit entry for the pentest, newest first, plus the chain status."""
    entries, chain_valid = read_operator_events(
        audit_path(data_root, engagement["clientId"], engagement["id"])
    )
    seen: set[str] = set()
    for scan in engagement.get("scanRuns", []):
        if not isinstance(scan, dict):
            continue
        run_dir = engagements.safe_run_dir(base_dir, scan.get("run_name"))
        if run_dir is None or run_dir.name in seen:
            continue
        seen.add(run_dir.name)
        entries.extend(run_events(run_dir, run_dir.name, scan.get("service_key")))
    entries.sort(key=_sort_key, reverse=True)
    return entries, chain_valid


def parse_query(query: dict[str, list[str]]) -> dict[str, Any]:
    """Validate ``page`` / ``page_size`` / ``kind`` / ``q``; raises ValueError."""

    def _int(name: str, default: int) -> int:
        raw = (query.get(name) or [""])[0]
        if raw == "":
            return default
        try:
            return int(raw)
        except ValueError as exc:
            raise ValueError(f"{name} must be a whole number") from exc

    page = _int("page", 1)
    if page < 1:
        raise ValueError("page must be 1 or more")
    page_size = _int("page_size", DEFAULT_PAGE_SIZE)
    if page_size < 1:
        raise ValueError("page_size must be 1 or more")
    kind = (query.get("kind") or [""])[0].strip()
    if kind and kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    return {
        "page": page,
        "page_size": min(page_size, MAX_PAGE_SIZE),
        "kind": kind,
        "q": (query.get("q") or [""])[0].strip().lower(),
    }


def filter_entries(entries: list[dict[str, Any]], kind: str, q: str) -> list[dict[str, Any]]:
    out = entries
    if kind:
        out = [e for e in out if e.get("kind") == kind]
    if q:
        fields = ("summary", "detail", "actor", "runName", "serviceKey")
        out = [e for e in out if any(q in str(e.get(f) or "").lower() for f in fields)]
    return out


CSV_COLUMNS = ("id", "ts", "kind", "actor", "summary", "detail", "runName", "serviceKey")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value: Any) -> str:
    """A cell a spreadsheet will not evaluate as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def to_csv(entries: list[dict[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(CSV_COLUMNS)
    for entry in entries:
        writer.writerow([_csv_cell(entry.get(col)) for col in CSV_COLUMNS])
    return buffer.getvalue()


__all__ = [
    "CSV_COLUMNS",
    "GENESIS",
    "KINDS",
    "MAX_PAGE_SIZE",
    "audit_path",
    "collect",
    "filter_entries",
    "last_activity",
    "parse_query",
    "read_operator_events",
    "record",
    "record_for_client",
    "redact",
    "run_events",
    "to_csv",
    "to_iso_utc",
]
