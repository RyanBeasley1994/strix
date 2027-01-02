"""Clients and their rules-of-engagement agreements, persisted on disk.

Layout under the shared data root (see ``data_root`` in ``server.py``)::

    clients/<client_id>/client.json        {"id", "name", "createdAt"}
    clients/<client_id>/agreement.json      the one agreement (replace-on-save)
    clients/<client_id>/engagements/<id>.json

The agreement is a faithful Python port of the Rust agreement that used to live
in Tendril (``tendril-server/.../routes/security.rs``): the same validation rules
and the same hard-enforcement philosophy. The agreement is shaped so it can be
dropped straight into a job's ``"roe"`` key, where coding-env's runner
(``check_roe_window`` / ``check_roe_targets``) blocks a scan outside the testing
window or against an excluded host before it ever starts. The enforcement lives
there; this module's job is to validate and store a correctly-shaped agreement
and to hand out an immutable snapshot of it at engagement-creation time.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import io
import json
import re
import time
import uuid
import zipfile
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path


# Ported caps from the Rust agreement validator.
MAX_EXCLUDED_HOSTS = 100
MAX_EXCLUDED_HOST_LEN = 300
MAX_FREE_TEXT = 20_000

_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class AgreementError(ValueError):
    """The agreement body is invalid."""


def _new_id() -> str:
    return uuid.uuid4().hex[:16]


def valid_id(value: object) -> bool:
    return isinstance(value, str) and bool(_SAFE_ID.match(value))


def _safe_segment(value: object) -> str:
    """A single path segment safe to join under the data root.

    Rejects anything with a separator, ``..``, or characters outside the id
    alphabet, so a value that reached here unvalidated can never traverse out of
    its directory. Raises ``AgreementError`` on a bad value.
    """
    text = str(value or "")
    if not _SAFE_ID.match(text):
        raise AgreementError("invalid identifier")
    return text


# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #


def clients_dir(data_root: Path) -> Path:
    return data_root / "clients"


def client_dir(data_root: Path, client_id: str) -> Path:
    return clients_dir(data_root) / client_id


def client_record_path(data_root: Path, client_id: str) -> Path:
    return client_dir(data_root, client_id) / "client.json"


def agreement_path(data_root: Path, client_id: str) -> Path:
    return client_dir(data_root, client_id) / "agreement.json"


def engagements_dir(data_root: Path, client_id: str) -> Path:
    return client_dir(data_root, client_id) / "engagements"


# --------------------------------------------------------------------------- #
# JSON helpers (atomic write, tolerant read)
# --------------------------------------------------------------------------- #


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2), encoding="utf-8")
    tmp.replace(path)


# --------------------------------------------------------------------------- #
# Clients
# --------------------------------------------------------------------------- #


def create_client(data_root: Path, name: str) -> dict[str, Any]:
    cleaned = str(name or "").strip()
    if not cleaned:
        raise AgreementError("a client needs a name")
    cleaned = cleaned[:200]
    client_id = _new_id()
    record = {"id": client_id, "name": cleaned, "createdAt": int(time.time())}
    _write_json(client_record_path(data_root, client_id), record)
    return record


def list_clients(data_root: Path) -> list[dict[str, Any]]:
    base = clients_dir(data_root)
    if not base.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for child in base.iterdir():
        if not child.is_dir():
            continue
        record = _read_json(child / "client.json", default=None)
        if isinstance(record, dict) and record.get("id"):
            out.append(record)
    out.sort(key=lambda r: r.get("createdAt", 0), reverse=True)
    return out


def get_client(data_root: Path, client_id: str) -> dict[str, Any] | None:
    if not valid_id(client_id):
        return None
    record = _read_json(client_record_path(data_root, client_id), default=None)
    return record if isinstance(record, dict) else None


def set_internal(data_root: Path, client_id: str, internal: bool) -> dict[str, Any]:
    """Mark a client as your own infrastructure (or unmark it).

    An internal client's pentests skip the signed-contract requirement -- there
    is no third party to sign -- while scope and the other runner rules still
    apply. The operator is attesting they own, or are authorised to test, every
    target. The choice is recorded on the client and audited by the caller.
    """
    record = get_client(data_root, client_id)
    if record is None:
        raise AgreementError("unknown client")
    record["internal"] = bool(internal)
    record["internalUpdatedAt"] = int(time.time())
    _write_json(client_record_path(data_root, client_id), record)
    return record


# --------------------------------------------------------------------------- #
# Agreement (rules of engagement)
# --------------------------------------------------------------------------- #


def _clean_excluded_hosts(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise AgreementError("excludedHosts must be a list of strings")
    cleaned: list[str] = []
    for entry in value:
        if not isinstance(entry, str):
            raise AgreementError("every excluded host must be a string")
        trimmed = entry.strip()
        if not trimmed:
            continue
        if len(trimmed) > MAX_EXCLUDED_HOST_LEN:
            raise AgreementError(
                f"an excluded host must be at most {MAX_EXCLUDED_HOST_LEN} characters"
            )
        cleaned.append(trimmed)
        if len(cleaned) > MAX_EXCLUDED_HOSTS:
            raise AgreementError(f"at most {MAX_EXCLUDED_HOSTS} excluded hosts")
    return cleaned


def _clean_free_text(value: Any, field: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise AgreementError(f"{field} must be text")
    if len(value) > MAX_FREE_TEXT:
        raise AgreementError(f"{field} must be at most {MAX_FREE_TEXT} characters")
    return value


def _clean_window(value: Any) -> dict[str, int] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise AgreementError("testingWindow must be an object with start and end")
    start, end = value.get("start"), value.get("end")
    if start is None and end is None:
        return None

    def _as_pos_int(raw: Any, field: str) -> int:
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise AgreementError(f"testingWindow {field} must be a unix timestamp")
        seconds = int(raw)
        if seconds <= 0:
            raise AgreementError(f"testingWindow {field} must be greater than zero")
        return seconds

    start_i = _as_pos_int(start, "start")
    end_i = _as_pos_int(end, "end")
    if end_i < start_i:
        raise AgreementError("testingWindow end must be at or after start")
    return {"start": start_i, "end": end_i}


def validate_agreement(body: Any) -> dict[str, Any]:
    """Validate + clean an agreement body. Raises ``AgreementError`` on bad input.

    The returned dict is exactly the shape the runner reads as a job's ``roe``:
    ``excludedHosts`` (list[str]), ``techniqueRestrictions`` / ``dataHandling``
    (str), ``testingWindow`` ({start, end} or absent).
    """
    if not isinstance(body, dict):
        raise AgreementError("the agreement must be an object")
    agreement: dict[str, Any] = {
        "excludedHosts": _clean_excluded_hosts(body.get("excludedHosts")),
        "techniqueRestrictions": _clean_free_text(
            body.get("techniqueRestrictions"), "techniqueRestrictions"
        ),
        "dataHandling": _clean_free_text(body.get("dataHandling"), "dataHandling"),
    }
    window = _clean_window(body.get("testingWindow"))
    if window is not None:
        agreement["testingWindow"] = window
    return agreement


def save_agreement(data_root: Path, client_id: str, body: Any) -> dict[str, Any]:
    if get_client(data_root, client_id) is None:
        raise AgreementError("unknown client")
    agreement = validate_agreement(body)
    agreement["updatedAt"] = int(time.time())
    _write_json(agreement_path(data_root, client_id), agreement)
    return agreement


def read_agreement(data_root: Path, client_id: str) -> dict[str, Any] | None:
    record = _read_json(agreement_path(data_root, client_id), default=None)
    return record if isinstance(record, dict) else None


def clear_agreement(data_root: Path, client_id: str) -> None:
    with contextlib.suppress(OSError):
        agreement_path(data_root, client_id).unlink()


def agreement_snapshot(data_root: Path, client_id: str) -> dict[str, Any] | None:
    """An immutable copy of the client's agreement for an engagement/job, or None.

    Only the RoE-relevant keys are carried, so a later edit to the client's
    agreement never retroactively changes an in-flight or past engagement.
    """
    agreement = read_agreement(data_root, client_id)
    if agreement is None:
        return None
    snapshot: dict[str, Any] = {
        "excludedHosts": list(agreement.get("excludedHosts") or []),
        "techniqueRestrictions": str(agreement.get("techniqueRestrictions") or ""),
        "dataHandling": str(agreement.get("dataHandling") or ""),
    }
    window = agreement.get("testingWindow")
    if isinstance(window, dict) and window.get("start") and window.get("end"):
        snapshot["testingWindow"] = {
            "start": int(window["start"]),
            "end": int(window["end"]),
        }
    return snapshot


# --------------------------------------------------------------------------- #
# Signed agreement file
# --------------------------------------------------------------------------- #

MAX_AGREEMENT_FILE_BYTES = 10 * 1024 * 1024
MAX_DISPLAY_NAME = 200

# Detected type -> (stored extension, content type). The type is decided by the
# file's own bytes, never by the name or a client-sent content type.
_FILE_TYPES: dict[str, tuple[str, str]] = {
    "pdf": ("pdf", "application/pdf"),
    "png": ("png", "image/png"),
    "jpeg": ("jpg", "image/jpeg"),
    "docx": (
        "docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
}


def agreement_files_dir(data_root: Path, client_id: str) -> Path:
    return client_dir(data_root, client_id) / "agreement_files"


def _agreement_files_index(data_root: Path, client_id: str) -> Path:
    return agreement_files_dir(data_root, client_id) / "index.json"


def detect_file_type(raw: bytes) -> str | None:
    """ "pdf" | "png" | "jpeg" | "docx" by magic bytes, else None."""
    if raw.startswith(b"%PDF-"):
        return "pdf"
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if raw.startswith(b"PK\x03\x04"):
        # A DOCX is a zip holding word/document.xml; any other zip is refused.
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                if "word/document.xml" in archive.namelist():
                    return "docx"
        except (zipfile.BadZipFile, OSError, ValueError):
            return None
    return None


def _display_name(filename: Any, ext: str) -> str:
    """The user's filename reduced to a safe display label (never used as a path)."""
    raw = str(filename or "")
    base = re.split(r"[\\/]", raw)[-1]
    base = "".join(ch for ch in base if ch.isprintable() and ch not in '"<>|:*?')
    base = base.strip(" .")[:MAX_DISPLAY_NAME]
    return base or f"agreement.{ext}"


def save_agreement_file(
    data_root: Path, client_id: str, filename: Any, content_base64: Any
) -> dict[str, Any]:
    """Store a signed agreement (PDF, PNG, JPEG or DOCX, at most 10 MB).

    The file is written under a server-chosen name; earlier uploads are kept and
    listed in the index's history. Returns the public metadata.
    """
    if get_client(data_root, client_id) is None:
        raise AgreementError("unknown client")
    if not isinstance(content_base64, str) or not content_base64.strip():
        raise AgreementError("contentBase64 is required")
    payload = content_base64.split(",", 1)[-1].strip()
    # Cheap pre-check before decoding: base64 is 4 chars per 3 bytes.
    if len(payload) > (MAX_AGREEMENT_FILE_BYTES // 3 + 1) * 4 + 4:
        raise AgreementError("the file must be at most 10 MB")
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise AgreementError("contentBase64 is not valid base64") from exc
    if not raw:
        raise AgreementError("the file is empty")
    if len(raw) > MAX_AGREEMENT_FILE_BYTES:
        raise AgreementError("the file must be at most 10 MB")
    kind = detect_file_type(raw)
    if kind is None:
        raise AgreementError("the agreement must be a PDF, PNG, JPEG or DOCX file")
    ext, content_type = _FILE_TYPES[kind]
    uploaded_at = int(time.time())
    stored_as = f"{uploaded_at}-{uuid.uuid4().hex[:12]}.{ext}"
    target = agreement_files_dir(data_root, client_id) / stored_as
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    entry = {
        "filename": _display_name(filename, ext),
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "uploadedAt": uploaded_at,
        "contentType": content_type,
        "storedAs": stored_as,
    }
    index_path = _agreement_files_index(data_root, client_id)
    index = _read_json(index_path, default={})
    if not isinstance(index, dict):
        index = {}
    history = index.get("history") if isinstance(index.get("history"), list) else []
    if isinstance(index.get("current"), dict):
        history.append(index["current"])
    _write_json(index_path, {"current": entry, "history": history})
    return public_agreement_file(entry)


def public_agreement_file(entry: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(entry, dict):
        return None
    return {
        "filename": entry.get("filename"),
        "size": entry.get("size"),
        "sha256": entry.get("sha256"),
        "uploadedAt": entry.get("uploadedAt"),
        "contentType": entry.get("contentType"),
    }


def current_agreement_file(data_root: Path, client_id: str) -> dict[str, Any] | None:
    """The current upload's full index entry (including ``storedAs``), or None."""
    index = _read_json(_agreement_files_index(data_root, client_id), default={})
    entry = index.get("current") if isinstance(index, dict) else None
    return entry if isinstance(entry, dict) else None


def agreement_file_path(data_root: Path, client_id: str) -> tuple[Path, dict[str, Any]] | None:
    """The current upload's path on disk plus its entry, or None.

    ``storedAs`` is re-checked to be a plain server-made name inside the
    client's agreement_files directory before it is used.
    """
    entry = current_agreement_file(data_root, client_id)
    if entry is None:
        return None
    stored = str(entry.get("storedAs") or "")
    if not re.fullmatch(r"\d+-[0-9a-f]{12}\.(pdf|png|jpg|docx)", stored):
        return None
    path = agreement_files_dir(data_root, client_id) / stored
    return (path, entry) if path.is_file() else None


__all__ = [
    "MAX_AGREEMENT_FILE_BYTES",
    "MAX_EXCLUDED_HOSTS",
    "MAX_EXCLUDED_HOST_LEN",
    "MAX_FREE_TEXT",
    "AgreementError",
    "agreement_file_path",
    "agreement_files_dir",
    "agreement_path",
    "agreement_snapshot",
    "clear_agreement",
    "client_dir",
    "clients_dir",
    "create_client",
    "current_agreement_file",
    "detect_file_type",
    "engagements_dir",
    "get_client",
    "list_clients",
    "public_agreement_file",
    "read_agreement",
    "save_agreement",
    "save_agreement_file",
    "valid_id",
    "validate_agreement",
]
