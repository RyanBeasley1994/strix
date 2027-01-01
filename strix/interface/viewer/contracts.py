"""Client contracts: the signed authorisation + scope that gates every scan.

A contract is versioned. Editing the scope creates a new version that must be
signed again; old versions are kept. A client scan only runs under a **signed**
contract, inside its dates and testing hours, and only against targets on its
in-scope allowlist. That allowlist is enforced in code (the runner's pre-flight
and the proxy), never by the prompt.

Stored under::

    clients/<client_id>/contracts/<contract_id>.json        the contract version
    clients/<client_id>/contracts/<contract_id>.signed.pdf  the uploaded signed PDF

The ``enforcement_roe`` output is a superset of the agreement ``roe`` the runner
already reads (``excludedHosts`` / ``testingWindow``), adding ``inScope`` and
``testingHours`` plus the contract id/version that authorised the scan.
"""

from __future__ import annotations

import contextlib
import time
import uuid
from pathlib import Path
from typing import Any

from strix.interface.viewer import clients, settings


STATUSES = ("draft", "sent", "signed", "expired")
_MAX_LIST = 200
_MAX_ITEM_LEN = 400
_MAX_TEXT = 5000
_SCOPE_KINDS = ("domains", "urls", "ipRanges", "apps", "apis")


class ContractError(ValueError):
    """A contract body is invalid."""


def _new_id() -> str:
    return uuid.uuid4().hex[:16]


def contracts_dir(data_root: Path, client_id: str) -> Path:
    return clients.client_dir(data_root, client_id) / "contracts"


def contract_path(data_root: Path, client_id: str, contract_id: str) -> Path:
    return contracts_dir(data_root, client_id) / f"{contract_id}.json"


def signed_pdf_path(data_root: Path, client_id: str, contract_id: str) -> Path:
    return contracts_dir(data_root, client_id) / f"{contract_id}.signed.pdf"


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #


def _str(value: Any, field: str, *, cap: int = _MAX_ITEM_LEN) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ContractError(f"{field} must be text")
    trimmed = value.strip()
    if len(trimmed) > cap:
        raise ContractError(f"{field} must be at most {cap} characters")
    return trimmed


def _str_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ContractError(f"{field} must be a list")
    out: list[str] = []
    for entry in value:
        text = _str(entry, f"each {field}")
        if text:
            out.append(text)
        if len(out) > _MAX_LIST:
            raise ContractError(f"at most {_MAX_LIST} {field}")
    return out


def _bool(value: Any) -> bool:
    return value is True


def _scope(value: Any, field: str) -> dict[str, list[str]]:
    """A scope block: lists of domains/urls/ipRanges/apps/apis."""
    if value is None:
        return {k: [] for k in _SCOPE_KINDS}
    if not isinstance(value, dict):
        raise ContractError(f"{field} must be an object")
    return {k: _str_list(value.get(k), f"{field}.{k}") for k in _SCOPE_KINDS}


def _out_of_scope(value: Any) -> dict[str, list[str]]:
    if value is None:
        return {"systems": [], "actions": []}
    if not isinstance(value, dict):
        raise ContractError("outOfScope must be an object")
    return {
        "systems": _str_list(value.get("systems"), "outOfScope.systems"),
        "actions": _str_list(value.get("actions"), "outOfScope.actions"),
    }


def _pos_int_or_none(raw: Any, field: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ContractError(f"{field} must be a unix timestamp")
    seconds = int(raw)
    if seconds <= 0:
        raise ContractError(f"{field} must be greater than zero")
    return seconds


def _hhmm(raw: Any, field: str) -> str:
    """A 'HH:MM' 24-hour time, or '' when unset."""
    if raw in (None, ""):
        return ""
    if not isinstance(raw, str):
        raise ContractError(f"{field} must be a HH:MM time")
    parts = raw.strip().split(":")
    if len(parts) != 2 or not all(p.isdigit() for p in parts):
        raise ContractError(f"{field} must be a HH:MM time")
    hh, mm = int(parts[0]), int(parts[1])
    if not (0 <= hh <= 23 and 0 <= mm <= 59):
        raise ContractError(f"{field} must be a valid HH:MM time")
    return f"{hh:02d}:{mm:02d}"


def _schedule(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ContractError("schedule must be an object")
    start = _pos_int_or_none(value.get("start"), "schedule.start")
    end = _pos_int_or_none(value.get("end"), "schedule.end")
    if start and end and end < start:
        raise ContractError("schedule end must be at or after start")
    hours_start = _hhmm(value.get("hoursStart"), "schedule.hoursStart")
    hours_end = _hhmm(value.get("hoursEnd"), "schedule.hoursEnd")
    timezone = _str(value.get("timezone"), "schedule.timezone", cap=64)
    out: dict[str, Any] = {}
    if start:
        out["start"] = start
    if end:
        out["end"] = end
    if hours_start:
        out["hoursStart"] = hours_start
    if hours_end:
        out["hoursEnd"] = hours_end
    if timezone:
        out["timezone"] = timezone
    return out


def _party(value: Any, field: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ContractError(f"{field} must be an object")
    return {
        "name": _str(value.get("name"), f"{field}.name"),
        "role": _str(value.get("role"), f"{field}.role"),
        "email": _str(value.get("email"), f"{field}.email"),
        "phone": _str(value.get("phone"), f"{field}.phone"),
    }


def _third_parties(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ContractError("thirdParties must be a list")
    out: list[dict[str, Any]] = []
    for entry in value:
        if not isinstance(entry, dict):
            raise ContractError("each third party must be an object")
        out.append(
            {
                "name": _str(entry.get("name"), "thirdParty.name"),
                "service": _str(entry.get("service"), "thirdParty.service"),
                "permissionNeeded": _bool(entry.get("permissionNeeded")),
                "permissionObtained": _bool(entry.get("permissionObtained")),
            }
        )
        if len(out) > _MAX_LIST:
            raise ContractError(f"at most {_MAX_LIST} third parties")
    return out


def _test_accounts(value: Any) -> list[dict[str, str]]:
    """Only which accounts exist, never secrets. Passwords/tokens are supplied at
    scan time (see engagements.auth_instruction) and never stored here."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ContractError("testAccounts must be a list")
    out: list[dict[str, str]] = []
    for entry in value:
        if not isinstance(entry, dict):
            raise ContractError("each test account must be an object")
        out.append(
            {
                "label": _str(entry.get("label"), "testAccount.label"),
                "role": _str(entry.get("role"), "testAccount.role"),
            }
        )
        if len(out) > _MAX_LIST:
            raise ContractError(f"at most {_MAX_LIST} test accounts")
    return out


def _commercials(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ContractError("commercials must be an object")
    return {
        "price": _str(value.get("price"), "commercials.price"),
        "paymentTerms": _str(value.get("paymentTerms"), "commercials.paymentTerms", cap=_MAX_TEXT),
        "deliverables": _str_list(value.get("deliverables"), "commercials.deliverables"),
        "retestIncluded": _bool(value.get("retestIncluded")),
    }


def validate_contract(body: Any) -> dict[str, Any]:
    """Validate + clean a contract body (one version). Raises ``ContractError``.

    Never stores credentials: ``testAccounts`` holds labels/roles only.
    """
    if not isinstance(body, dict):
        raise ContractError("the contract must be an object")
    client = body.get("client") if isinstance(body.get("client"), dict) else {}
    business = body.get("business") if isinstance(body.get("business"), dict) else {}
    return {
        "client": {
            "legalName": _str(client.get("legalName"), "client.legalName"),
            "companyNumber": _str(client.get("companyNumber"), "client.companyNumber"),
            "address": _str(client.get("address"), "client.address", cap=_MAX_TEXT),
            "signatoryName": _str(client.get("signatoryName"), "client.signatoryName"),
            "signatoryRole": _str(client.get("signatoryRole"), "client.signatoryRole"),
            "signatoryEmail": _str(client.get("signatoryEmail"), "client.signatoryEmail"),
        },
        "business": {
            "name": _str(business.get("name"), "business.name"),
            "address": _str(business.get("address"), "business.address", cap=_MAX_TEXT),
            "contact": _str(business.get("contact"), "business.contact"),
            "contactEmail": _str(business.get("contactEmail"), "business.contactEmail"),
        },
        "inScope": _scope(body.get("inScope"), "inScope"),
        "outOfScope": _out_of_scope(body.get("outOfScope")),
        "thirdParties": _third_parties(body.get("thirdParties")),
        "testTypes": _str_list(body.get("testTypes"), "testTypes"),
        "schedule": _schedule(body.get("schedule")),
        "testAccounts": _test_accounts(body.get("testAccounts")),
        "emergencyContacts": {
            "client": _party((body.get("emergencyContacts") or {}).get("client"), "emergency.client"),
            "us": _party((body.get("emergencyContacts") or {}).get("us"), "emergency.us"),
        },
        "aiProviders": _str_list(body.get("aiProviders"), "aiProviders"),
        "commercials": _commercials(body.get("commercials")),
        "notes": _str(body.get("notes"), "notes", cap=_MAX_TEXT),
    }


# --------------------------------------------------------------------------- #
# Persistence + lifecycle
# --------------------------------------------------------------------------- #


def _read_json(path: Path, default: Any) -> Any:
    return clients._read_json(path, default)  # noqa: SLF001 - shared JSON helpers


def _write_json(path: Path, value: Any) -> None:
    clients._write_json(path, value)  # noqa: SLF001 - shared JSON helpers


def list_contracts(data_root: Path, client_id: str) -> list[dict[str, Any]]:
    base = contracts_dir(data_root, client_id)
    if not base.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for child in sorted(base.glob("*.json")):
        record = _read_json(child, default=None)
        if isinstance(record, dict) and record.get("id"):
            out.append(record)
    out.sort(key=lambda r: (r.get("groupId", ""), r.get("version", 0)))
    return out


def get_contract(data_root: Path, client_id: str, contract_id: str) -> dict[str, Any] | None:
    if not clients.valid_id(client_id):
        return None
    record = _read_json(contract_path(data_root, client_id, contract_id), default=None)
    return record if isinstance(record, dict) else None


def _prefill_business(data: dict[str, Any], data_root: Path) -> None:
    """Fill the Tester's business details from settings where the form left them
    blank, so a contract starts prefilled with who you are."""
    branding = settings.read_branding(data_root)
    business = data.get("business") or {}
    defaults = {
        "name": branding.get("businessLegalName") or branding.get("brandName") or "",
        "address": branding.get("businessAddress") or "",
        "contact": branding.get("preparedBy") or "",
        "contactEmail": branding.get("contactEmail") or "",
    }
    for key, value in defaults.items():
        if not business.get(key) and value:
            business[key] = value
    data["business"] = business


def create_contract(data_root: Path, client_id: str, body: Any) -> dict[str, Any]:
    """Create version 1 of a new contract (status draft)."""
    if clients.get_client(data_root, client_id) is None:
        raise ContractError("unknown client")
    data = validate_contract(body)
    _prefill_business(data, data_root)
    now = int(time.time())
    record = {
        **data,
        "id": _new_id(),
        "groupId": _new_id(),
        "version": 1,
        "clientId": client_id,
        "status": "draft",
        "createdAt": now,
        "updatedAt": now,
        "signedAt": None,
    }
    contract_path(data_root, client_id, record["id"]).parent.mkdir(parents=True, exist_ok=True)
    _write_json(contract_path(data_root, client_id, record["id"]), record)
    return record


def new_version(data_root: Path, client_id: str, contract_id: str, body: Any) -> dict[str, Any]:
    """A new, unsigned (draft) version in the same group. Changing scope means
    re-signing, so the new version starts at draft regardless of the old status."""
    current = get_contract(data_root, client_id, contract_id)
    if current is None:
        raise ContractError("unknown contract")
    data = validate_contract(body)
    now = int(time.time())
    record = {
        **data,
        "id": _new_id(),
        "groupId": current.get("groupId") or current["id"],
        "version": int(current.get("version", 1)) + 1,
        "clientId": client_id,
        "status": "draft",
        "createdAt": now,
        "updatedAt": now,
        "signedAt": None,
    }
    _write_json(contract_path(data_root, client_id, record["id"]), record)
    return record


def set_status(data_root: Path, client_id: str, contract_id: str, status: str) -> dict[str, Any]:
    """Move a contract to draft/sent/expired. 'signed' is set by uploading the
    signed PDF (mark_signed), never directly."""
    record = get_contract(data_root, client_id, contract_id)
    if record is None:
        raise ContractError("unknown contract")
    if status not in STATUSES:
        raise ContractError("invalid status")
    if status == "signed":
        raise ContractError("a contract is signed by uploading the signed PDF")
    record["status"] = status
    record["updatedAt"] = int(time.time())
    _write_json(contract_path(data_root, client_id, contract_id), record)
    return record


def update_draft(
    data_root: Path, client_id: str, contract_id: str, body: Any
) -> dict[str, Any]:
    """Edit a draft in place. A signed/sent/expired contract is not edited here:
    changing its scope must make a new version (``new_version``)."""
    record = get_contract(data_root, client_id, contract_id)
    if record is None:
        raise ContractError("unknown contract")
    if record.get("status") != "draft":
        raise ContractError("create a new version to change a contract that is not a draft")
    data = validate_contract(body)
    record.update(data)
    record["updatedAt"] = int(time.time())
    _write_json(contract_path(data_root, client_id, contract_id), record)
    return record


_MAX_SIGNED_PDF = 20 * 1024 * 1024


def save_signed_pdf(
    data_root: Path, client_id: str, contract_id: str, content_b64: Any
) -> dict[str, Any]:
    """Store the uploaded signed PDF and flip the contract to signed."""
    import base64
    import binascii

    if get_contract(data_root, client_id, contract_id) is None:
        raise ContractError("unknown contract")
    if not isinstance(content_b64, str) or not content_b64.strip():
        raise ContractError("no signed PDF supplied")
    try:
        raw = base64.b64decode(content_b64.split(",", 1)[-1], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ContractError("the signed PDF is not valid base64") from exc
    if len(raw) > _MAX_SIGNED_PDF:
        raise ContractError("the signed PDF must be at most 20 MB")
    if not raw.startswith(b"%PDF"):
        raise ContractError("the signed file must be a PDF")
    path = signed_pdf_path(data_root, client_id, contract_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return mark_signed(data_root, client_id, contract_id)


def mark_signed(data_root: Path, client_id: str, contract_id: str) -> dict[str, Any]:
    """Flip to signed once the signed PDF is present on disk."""
    record = get_contract(data_root, client_id, contract_id)
    if record is None:
        raise ContractError("unknown contract")
    if not signed_pdf_path(data_root, client_id, contract_id).is_file():
        raise ContractError("upload the signed PDF before marking the contract signed")
    record["status"] = "signed"
    record["signedAt"] = int(time.time())
    record["updatedAt"] = int(time.time())
    _write_json(contract_path(data_root, client_id, contract_id), record)
    return record


def clear_signed_pdf(data_root: Path, client_id: str, contract_id: str) -> None:
    with contextlib.suppress(OSError):
        signed_pdf_path(data_root, client_id, contract_id).unlink()


# --------------------------------------------------------------------------- #
# Enforcement
# --------------------------------------------------------------------------- #


def _scope_allowlist(in_scope: dict[str, list[str]]) -> list[str]:
    """Flatten the in-scope block into a single host/CIDR/URL allowlist the
    runner and proxy match against."""
    out: list[str] = []
    for kind in _SCOPE_KINDS:
        out.extend(in_scope.get(kind, []) or [])
    return out


def enforcement_roe(contract: dict[str, Any]) -> dict[str, Any]:
    """The RoE a job carries, derived from a contract. A superset of the agreement
    roe the runner already reads: adds ``inScope`` (positive allowlist) and
    ``testingHours``, and records which contract/version authorised the scan.

    This does not itself decide whether a scan may start now; see
    ``signed_active``. It only shapes the rules the runner/proxy enforce.
    """
    schedule = contract.get("schedule") or {}
    roe: dict[str, Any] = {
        "inScope": _scope_allowlist(contract.get("inScope") or {}),
        "excludedHosts": list((contract.get("outOfScope") or {}).get("systems") or []),
        "contractId": contract.get("id"),
        "contractGroupId": contract.get("groupId"),
        "contractVersion": contract.get("version"),
    }
    actions = (contract.get("outOfScope") or {}).get("actions") or []
    if actions:
        roe["excludedActions"] = list(actions)
    if schedule.get("start") and schedule.get("end"):
        roe["testingWindow"] = {"start": int(schedule["start"]), "end": int(schedule["end"])}
    if schedule.get("hoursStart") and schedule.get("hoursEnd"):
        roe["testingHours"] = {
            "start": schedule["hoursStart"],
            "end": schedule["hoursEnd"],
            "timezone": schedule.get("timezone") or "UTC",
        }
    return roe


def active_signed(data_root: Path, client_id: str) -> dict[str, Any] | None:
    """The client's current signed contract (highest version among signed), or
    None. Whether it is in its dates/hours is a separate check (``signed_active``
    here and the runner), so a signed-but-not-yet-started contract still counts as
    the active one."""
    signed = [c for c in list_contracts(data_root, client_id) if c.get("status") == "signed"]
    if not signed:
        return None
    signed.sort(key=lambda c: (int(c.get("signedAt") or 0), int(c.get("version") or 0)))
    return signed[-1]


def merged_roe(agreement_roe: dict[str, Any] | None, contract: dict[str, Any]) -> dict[str, Any]:
    """The RoE a job runs under: the contract's scope (in-scope allowlist, window,
    hours, excluded systems) overlaid on the agreement's technique and
    data-handling text. Excluded hosts from both are combined, not replaced."""
    base = dict(agreement_roe or {})
    over = enforcement_roe(contract)
    excluded = list(
        dict.fromkeys(
            [*(base.get("excludedHosts") or []), *(over.get("excludedHosts") or [])]
        )
    )
    base.update(over)
    base["excludedHosts"] = excluded
    return base


def signed_active(contract: dict[str, Any] | None, *, now: float | None = None) -> tuple[bool, str]:
    """Whether a scan may start under this contract right now.

    Returns (ok, reason). A scan needs a signed contract, inside its dates and
    testing hours. The runner re-checks dates/hours as the authority; this is the
    viewer-side gate that refuses to even queue an unauthorised scan.
    """
    if contract is None:
        return False, "there is no contract for this client"
    if contract.get("status") != "signed":
        return False, f"the contract is {contract.get('status', 'unsigned')}, not signed"
    moment = time.time() if now is None else now
    schedule = contract.get("schedule") or {}
    start, end = schedule.get("start"), schedule.get("end")
    if isinstance(start, (int, float)) and not isinstance(start, bool) and moment < start:
        return False, "the contract's testing window has not started yet"
    if isinstance(end, (int, float)) and not isinstance(end, bool) and moment > end:
        return False, "the contract's testing window has ended"
    return True, ""
