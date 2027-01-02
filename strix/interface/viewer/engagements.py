"""Engagements: a package sold to a client, its scans, checklists and hardening.

An engagement is persisted at ``clients/<client_id>/engagements/<id>.json`` and
carries:

* ``package`` -- a label only: "pentest" for every engagement created today, or
  a legacy "check" | "test" | "deep_test" on older records. It no longer gates
  which services an engagement exposes -- every engagement exposes the whole
  catalog (``catalog.engagement_services``).
* ``roe`` -- a snapshot of the client's agreement, taken at creation time. A
  later agreement edit does not change it silently; the operator re-applies the
  current agreement explicitly (``refresh_roe``), which keeps the previous
  snapshot in ``roeHistory``. A job always carries the roe it was launched with.
* ``scanRuns`` -- one entry per launched Strix scan: its service key, the job id
  it was written as, the Strix run name once the runner has recorded it, and
  whether it is a retest.
* ``checklists`` -- per ``checklist``-kind service, a list of hand-filled items,
  seeded from the catalog at creation time.
* ``hardeningItems`` -- the website-hardening remediation tracker.
* ``retestDone`` -- set once a retest scan completes.
* ``name`` -- the operator's name for the pentest (defaults to "Pentest <Mon
  YYYY>"; older records get that default on read, never written back).
* ``reviews`` -- the operator's sign-off per service: ``{service_key:
  {reviewedAt, note}}``. Separate from scan state: a scan can be done and not
  yet reviewed, or reviewed with no scan at all.

Scans are launched without waiting for the runner: a scan run is recorded with
``run_name`` null and ``refresh_scan_runs`` fills it in on a later read.

An "Ask" run (a free-form instruction) launched inside a pentest is recorded in
``scanRuns`` like any other scan, with ``service_key`` "ask" plus its
``instruction`` and a short ``title``, so it shows up in findings, reports and
the audit log alongside the catalog services.

This module also writes the job files that coding-env's runner consumes. The job
shape is a faithful match for ``coding-env/strix/runner.py``'s ``check_job`` /
``run_job``: ``targets`` ([{type, value}]), ``mode`` (one of runner.MODES),
``budget`` (dollars), ``minutes``, ``instruction``, ``confirmedOwner`` (required
for url targets), ``roe`` (the agreement snapshot), plus harmless extra
``clientId`` / ``engagementId`` metadata the runner ignores but that lets us
trace a finished run back to the engagement that launched it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import time
import uuid
from typing import TYPE_CHECKING, Any

from strix.core.paths import run_record_path
from strix.interface.viewer import catalog, clients, contracts, tools_runner
from strix.interface.viewer.transcript import read_coverage, read_vulnerabilities, severity_counts


if TYPE_CHECKING:
    from pathlib import Path


# Caps mirrored from coding-env/strix/runner.py so the UI and job writer agree
# with the runner's own validation (the runner is still the authority).
MAX_BUDGET = 50.0
DEFAULT_BUDGET = 5.0
MAX_MINUTES = 240
DEFAULT_MINUTES = 60

# "pentest" is the one kind of engagement created today. The legacy package keys
# are still accepted as labels so older records and callers keep working.
DEFAULT_PACKAGE = "pentest"
PACKAGE_KEYS = (DEFAULT_PACKAGE, "check", "test", "deep_test")

CHECKLIST_STATUSES = ("not_checked", "pass", "fail", "n_a")
HARDENING_STATUSES = ("not_started", "in_progress", "done", "client_declined")

MAX_NOTE = 10_000
MAX_DESCRIPTION = 2_000
MAX_NAME = 120
MAX_TITLE = 80

# The service key an "Ask" run is recorded under inside a pentest.
ASK_SERVICE_KEY = "ask"
# Keys the operator can sign off: every catalog service plus the hardening tracker.
HARDENING_SERVICE_KEY = "website_hardening"

# Runner states (coding-env runner.py status.json) after which a scan is over.
FINISHED_STATES = frozenset({"done", "failed", "stopped"})


def _new_id() -> str:
    return uuid.uuid4().hex[:16]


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


def engagement_path(data_root: Path, client_id: str, engagement_id: str) -> Path:
    return clients.engagements_dir(data_root, client_id) / f"{engagement_id}.json"


def default_name(created_at: float | None = None) -> str:
    return "Pentest " + time.strftime("%b %Y", time.localtime(created_at or time.time()))


def clean_name(value: Any, created_at: float | None = None) -> str:
    if value is not None and not isinstance(value, str):
        raise ValueError("name must be text")
    cleaned = " ".join(str(value or "").split())[:MAX_NAME]
    return cleaned or default_name(created_at)


def with_defaults(record: dict[str, Any]) -> dict[str, Any]:
    """Fill fields newer than the record, so old engagements load unchanged.

    Only the in-memory copy is filled; nothing is written back until the record
    is next saved for another reason.
    """
    record.setdefault("name", default_name(record.get("createdAt")))
    record.setdefault("status", "open")
    record.setdefault("scanRuns", [])
    checklists = record.setdefault("checklists", {})
    # Seed any checklist service the record predates (e.g. WSTG coverage added
    # after this engagement was created), so its card is usable, not empty.
    if isinstance(checklists, dict):
        for svc in catalog.engagement_services():
            if svc.kind == "checklist" and not checklists.get(svc.key):
                checklists[svc.key] = catalog.seed_checklist(svc.key)
    record.setdefault("hardeningItems", [])
    record.setdefault("reviews", {})
    record.setdefault("retestDone", False)
    return record


# --------------------------------------------------------------------------- #
# Create / read
# --------------------------------------------------------------------------- #


def create_engagement(
    data_root: Path, client_id: str, package: str | None = None, name: Any = None
) -> dict[str, Any]:
    """Create a pentest for a client, exposing every service in the catalog.

    ``package`` is an optional label (defaults to "pentest"); it does not decide
    which services the engagement contains. ``name`` is trimmed, capped at 120
    characters and defaults to "Pentest <Mon YYYY>".
    """
    if clients.get_client(data_root, client_id) is None:
        raise ValueError("unknown client")
    package = package or DEFAULT_PACKAGE
    if package not in PACKAGE_KEYS:
        raise ValueError("unknown package")
    engagement_id = _new_id()
    now = int(time.time())
    checklists: dict[str, list[dict[str, Any]]] = {}
    for svc in catalog.engagement_services():
        if svc.kind == "checklist":
            checklists[svc.key] = catalog.seed_checklist(svc.key)
    record = {
        "id": engagement_id,
        "clientId": client_id,
        "name": clean_name(name, now),
        "package": package,
        "createdAt": now,
        "status": "open",
        "roe": clients.agreement_snapshot(data_root, client_id),
        "scanRuns": [],
        "checklists": checklists,
        "hardeningItems": [],
        "reviews": {},
        "retestDone": False,
    }
    _write_json(engagement_path(data_root, client_id, engagement_id), record)
    return record


DEMO_CLIENT_NAME = "Demo (Juice Shop)"
DEMO_TARGET_URL = "http://juice-shop:3000"


def setup_demo(data_root: Path) -> dict[str, Any]:
    """Create (or reuse) the built-in demo: a 'Demo (Juice Shop)' client with a
    black-box pentest pointed at the practice target.

    The pentest is flagged ``demo`` so every scan in it carries the demo flag and
    the runner lets it reach the one internal practice host. No source is used --
    it is a url (black-box) target only. Start the target itself with:
    ``./scripts/compose.sh --profile demo up -d juice-shop``.
    """
    existing = next(
        (c for c in clients.list_clients(data_root) if c.get("name") == DEMO_CLIENT_NAME),
        None,
    )
    client = existing or clients.create_client(data_root, DEMO_CLIENT_NAME)
    engagement = create_engagement(data_root, client["id"], name="Juice Shop demo")
    engagement["demo"] = True
    engagement["demoTarget"] = DEMO_TARGET_URL
    save_engagement(data_root, engagement)
    return {
        "clientId": client["id"],
        "engagementId": engagement["id"],
        "target": DEMO_TARGET_URL,
    }


def list_engagements(data_root: Path, client_id: str) -> list[dict[str, Any]]:
    base = clients.engagements_dir(data_root, client_id)
    if not base.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for child in sorted(base.glob("*.json")):
        record = _read_json(child, default=None)
        if isinstance(record, dict) and record.get("id"):
            out.append(with_defaults(record))
    out.sort(key=lambda r: r.get("createdAt", 0), reverse=True)
    return out


def find_engagement(data_root: Path, engagement_id: str) -> dict[str, Any] | None:
    """Locate an engagement by id across every client (ids are globally unique)."""
    if not clients.valid_id(engagement_id):
        return None
    base = clients.clients_dir(data_root)
    if not base.is_dir():
        return None
    for client_child in base.iterdir():
        path = client_child / "engagements" / f"{engagement_id}.json"
        record = _read_json(path, default=None)
        if isinstance(record, dict) and record.get("id") == engagement_id:
            return with_defaults(record)
    return None


def find_engagement_by_run(data_root: Path, run_name: str) -> dict[str, Any] | None:
    """The pentest a Strix run was launched from, or None (e.g. a plain run)."""
    if not run_name:
        return None
    for client in clients.list_clients(data_root):
        for engagement in list_engagements(data_root, client["id"]):
            if any(s.get("run_name") == run_name for s in engagement.get("scanRuns", [])):
                return engagement
    return None


def active_engagement(data_root: Path, client_id: str) -> dict[str, Any] | None:
    """The client's newest open pentest, or None."""
    return next(
        (e for e in list_engagements(data_root, client_id) if e.get("status") == "open"), None
    )


def save_engagement(data_root: Path, record: dict[str, Any]) -> None:
    _write_json(engagement_path(data_root, record["clientId"], record["id"]), record)


# --------------------------------------------------------------------------- #
# Job writing (the runner contract)
# --------------------------------------------------------------------------- #


def _coerce_budget(value: Any) -> float:
    if value is None:
        return DEFAULT_BUDGET
    # ValueError (not TypeError): this validates a JSON body field, and the HTTP
    # layer maps ValueError to a 400 for the caller.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("budget must be a number")  # noqa: TRY004
    budget = float(value)
    if not 0 < budget <= MAX_BUDGET:
        raise ValueError(f"budget must be between 0 and {MAX_BUDGET:g} dollars")
    return budget


def _coerce_minutes(value: Any) -> int:
    if value is None:
        return DEFAULT_MINUTES
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("minutes must be a number")  # noqa: TRY004
    minutes = int(value)
    if not 1 <= minutes <= MAX_MINUTES:
        raise ValueError(f"minutes must be between 1 and {MAX_MINUTES}")
    return minutes


def build_job(
    *,
    target_kind: str,
    target_value: str,
    mode: str,
    instruction: str = "",
    budget: Any = None,
    minutes: Any = None,
    confirmed_owner: bool = False,
    roe: dict[str, Any] | None = None,
    client_id: str | None = None,
    engagement_id: str | None = None,
    service_key: str | None = None,
    demo: bool = False,
    scheduled_for: Any = None,
) -> dict[str, Any]:
    """Build a job dict in the exact shape coding-env's runner expects.

    Validation here is a friendly pre-check that mirrors the runner's own rules;
    the runner re-validates and remains the authority (and is where RoE window /
    excluded-host enforcement actually happens).
    """
    if target_kind not in ("url", "code"):
        raise ValueError("target must be url or code")
    value = str(target_value or "").strip()
    if not value:
        raise ValueError("a target value is required")
    if mode not in catalog.SCAN_MODES:
        raise ValueError(f"mode must be one of {', '.join(catalog.SCAN_MODES)}")

    job: dict[str, Any] = {
        "targets": [{"type": target_kind, "value": value}],
        "mode": mode,
        "budget": _coerce_budget(budget),
        "minutes": _coerce_minutes(minutes),
    }
    text = str(instruction or "").strip()
    if text:
        job["instruction"] = text
    if target_kind == "url":
        # The runner refuses a url scan unless the owner is confirmed.
        if confirmed_owner is not True:
            raise ValueError("confirm that you own, or are authorised to test, the URL target")
        job["confirmedOwner"] = True
    if roe:
        job["roe"] = roe
    # Harmless extra metadata the runner ignores; lets us trace a run back.
    if client_id:
        job["clientId"] = client_id
    if engagement_id:
        job["engagementId"] = engagement_id
    if service_key:
        job["serviceKey"] = service_key
    if demo:
        # Lets the runner reach the one internal practice-target host. Only ever
        # set for a scan in the built-in demo pentest, never from user input.
        job["demo"] = True
    when = _coerce_scheduled_for(scheduled_for)
    if when is not None:
        # The runner holds the job until this time, then launches it. A time in
        # the past is ignored (runs immediately).
        job["scheduledFor"] = when
    return job


def _coerce_scheduled_for(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    when = int(value)
    return when if when > int(time.time()) else None


def write_job(data_root: Path, job: dict[str, Any]) -> str:
    """Write a job file for the runner to pick up; return its job id."""
    job_id = f"{int(time.time())}-{uuid.uuid4().hex[:8]}"
    _write_json(data_root / "jobs" / f"{job_id}.json", job)
    return job_id


def run_status(data_root: Path, job_id: str) -> dict[str, Any] | None:
    """The runner's status.json for a job, or None until it exists."""
    status = _read_json(data_root / "runs" / job_id / "status.json", default=None)
    return status if isinstance(status, dict) else None


def poll_for_run_name(data_root: Path, job_id: str, *, timeout: float = 30.0) -> str | None:
    """Poll the runner's status.json until it records the Strix run name.

    Launches no longer call this (they return at once and the name is resolved
    on read); it is kept for callers that want to wait explicitly.

    Uses the same ~2s cadence the runner itself runs on. Returns the run name, or
    None if it has not appeared within ``timeout`` (the caller stores the job id
    and resolves the name lazily on a later read).
    """
    deadline = time.monotonic() + timeout
    while True:
        status = run_status(data_root, job_id)
        name = status.get("strixRun") if isinstance(status, dict) else None
        if isinstance(name, str) and name:
            return name
        if time.monotonic() >= deadline:
            return None
        time.sleep(2.0)


# --------------------------------------------------------------------------- #
# Starting a service / retest within an engagement
# --------------------------------------------------------------------------- #


def uses_uploaded_artifacts(svc: catalog.Service) -> bool:
    """True when a service's scan runs over the operator's uploaded files.

    These are the on-site services that ``collect`` artifacts and analyse them
    as a ``code`` target, rather than reaching a live target.
    """
    return bool(svc.collect) and svc.scan is not None and svc.scan.target_kind == "code"


def auth_instruction(accounts: Any) -> str:
    """An instruction block that hands the agent test accounts for authenticated
    and access-control testing. Returns '' when no usable account is given.

    Credentials ride in the job's instruction (which only the agent reads); they
    are never stored in the scan metadata, the audit log or the report.
    """
    if not isinstance(accounts, list):
        return ""
    rendered: list[str] = []
    for acc in accounts:
        if not isinstance(acc, dict):
            continue
        label = str(acc.get("label") or "").strip() or chr(ord("A") + len(rendered))
        token = str(acc.get("sessionToken") or "").strip()
        username = str(acc.get("username") or "").strip()
        secret = str(acc.get("secret") or "").strip()
        login_url = str(acc.get("loginUrl") or "").strip()
        notes = str(acc.get("notes") or "").strip()
        if not (token or username or secret or notes):
            continue
        parts = [f'Account "{label}"']
        if notes:
            parts.append(f"role: {notes}")
        if token:
            # Preferred path: the operator logged in outside the model and gave a
            # live session. Use it directly; the password is intentionally absent.
            parts.append(
                "use this session directly, do not log in -- send it as the "
                f"session cookie or Authorization header: {token}"
            )
            if login_url:
                parts.append(f"re-login at {login_url} only if the session expires")
        elif username or secret:
            if login_url:
                parts.append(f"log in at {login_url}")
            if username:
                parts.append(f"username: {username}")
            if secret:
                parts.append(f"secret: {secret}")
        rendered.append("- " + "; ".join(parts) + ".")
    if not rendered:
        return ""
    header = (
        "Authenticated testing. You have test accounts for this target, with the "
        "client's authorisation. Use each and test the authenticated surface. Spend "
        "real effort on ACCESS CONTROL between accounts: while acting as one, try to "
        "read or change another account's data (swap IDs in URLs, parameters and API "
        "calls), and try to reach admin-only functions as an ordinary user. Check "
        "that logout truly ends the session. Report every case that works, with the "
        "exact request and the data it exposed."
    )
    footer = (
        "Never reproduce these credentials or session tokens anywhere in your output "
        "-- findings, evidence, logs or the report. Refer to each account only by its "
        "label."
    )
    return header + "\n\n" + "\n".join(rendered) + "\n\n" + footer


def contract_gated_roe(
    data_root: Path, client_id: str | None, base_roe: Any, *, demo: bool
) -> Any:
    """Gate a client scan on a signed contract and return the RoE to run under.

    A client scan only launches under a signed contract, inside its dates and
    hours; the contract's scope is overlaid on the agreement's RoE. The runner
    re-enforces all of this (window, hours, in-scope allowlist) as the authority.
    Demo/practice runs and unscoped ad-hoc runs (no client) are exempt, as are
    clients marked internal (your own infrastructure: no third party to sign).
    Scope and the other runner rules still apply in every case.
    """
    if demo or not client_id:
        return base_roe
    client = clients.get_client(data_root, client_id)
    if isinstance(client, dict) and client.get("internal") is True:
        return base_roe
    contract = contracts.active_signed(data_root, client_id)
    ok, reason = contracts.signed_active(contract)
    if not ok:
        raise ValueError(f"cannot launch: {reason}; a signed, in-window contract is required")
    return contracts.merged_roe(base_roe, contract)


def start_service(
    data_root: Path,
    engagement: dict[str, Any],
    service_key: str,
    *,
    target_value: str = "",
    mode: str | None = None,
    budget: Any = None,
    minutes: Any = None,
    confirmed_owner: bool = False,
    confirmed_authorized: bool = False,
    accounts: Any = None,
    retest: bool = False,
    scheduled_for: Any = None,
) -> dict[str, Any]:
    """Launch a scan for one service in an engagement and record it.

    For an on-site service that analyses uploaded artifacts (``collect`` set)
    the target is the engagement's artifacts directory for that service and
    ``target_value`` is ignored. A ``requires_auth`` service also needs
    ``confirmed_authorized`` -- the operator's attestation that the real-world
    permission (connector deployment / on-site consent) is in place.

    Returns the updated engagement. Raises ``ValueError`` on bad input.
    """
    svc = catalog.service(service_key)
    if svc is None or svc.kind != "strix_scan" or svc.scan is None:
        raise ValueError("that service does not run as a scan")
    if svc.requires_auth and confirmed_authorized is not True:
        raise ValueError(
            "confirm you are authorised to run this engagement (connector deployed "
            "or on-site consent in place) before launching"
        )

    if uses_uploaded_artifacts(svc):
        # On-site services analyse (and, running locally, capture into) the
        # engagement's artifacts directory, so the target is that directory --
        # not an operator-entered address. It may be empty at launch: a local
        # run captures into it, and an upload is the fallback when a capture was
        # taken separately.
        artifacts = artifacts_dir(data_root, engagement["id"], service_key)
        artifacts.mkdir(parents=True, exist_ok=True)
        target_value = str(artifacts)

    instruction = svc.scan.instruction
    if svc.scan.skills:
        instruction = (
            f"{instruction}\n\nLoad these skills before you start: {', '.join(svc.scan.skills)}."
        )
    # Hand the agent the sanctioned tool/preset catalogue for this service so it
    # runs vetted tools (recorded into the pentest) rather than ad-hoc shell.
    tool_section = tools_runner.agent_instruction_section(service_key)
    if tool_section:
        instruction = f"{instruction}\n\n{tool_section}"
    auth_section = auth_instruction(accounts)
    if auth_section:
        instruction = f"{instruction}\n\n{auth_section}"
    demo = bool(engagement.get("demo"))
    roe = contract_gated_roe(data_root, engagement.get("clientId"), engagement.get("roe"), demo=demo)
    job = build_job(
        target_kind=svc.scan.target_kind,
        target_value=target_value,
        mode=mode or svc.scan.mode,
        instruction=instruction,
        budget=budget,
        minutes=minutes,
        confirmed_owner=confirmed_owner or demo,
        roe=roe,
        client_id=engagement.get("clientId"),
        engagement_id=engagement.get("id"),
        service_key=service_key,
        demo=demo,
        scheduled_for=scheduled_for,
    )
    job_id = write_job(data_root, job)
    # Do not wait for the runner: refresh_scan_runs resolves the run name later.
    scan_run = {
        "service_key": service_key,
        "job_id": job_id,
        "run_name": None,
        "started_at": int(time.time()),
        "retest": bool(retest),
        # Stored so a retest can re-run the same service against the same target
        # without the operator re-entering it.
        "target_kind": svc.scan.target_kind,
        "target_value": str(target_value).strip(),
    }
    # Record which signed contract version authorised this scan, so the audit log
    # and reports show what was tested under which contract.
    if isinstance(roe, dict) and roe.get("contractVersion") is not None:
        scan_run["contractVersion"] = roe.get("contractVersion")
        scan_run["contractId"] = roe.get("contractId")
    if job.get("scheduledFor"):
        scan_run["scheduledFor"] = job["scheduledFor"]
    engagement.setdefault("scanRuns", []).append(scan_run)
    save_engagement(data_root, engagement)
    return engagement


def refresh_scan_runs(data_root: Path, engagement: dict[str, Any]) -> dict[str, Any]:
    """Fill in run names / completion for scans launched earlier, and persist.

    Called when an engagement is read so a scan that had not yet been named by
    the runner gets resolved, and ``retestDone`` flips once a retest finishes.
    """
    changed = False
    for scan in engagement.get("scanRuns", []):
        status = run_status(data_root, scan.get("job_id", ""))
        if status is None:
            continue
        if not scan.get("run_name") and isinstance(status.get("strixRun"), str):
            scan["run_name"] = status["strixRun"]
            changed = True
        state = status.get("state")
        if scan.get("state") != state:
            scan["state"] = state
            changed = True
        if scan.get("retest") and state == "done" and not engagement.get("retestDone"):
            engagement["retestDone"] = True
            changed = True
    if changed:
        save_engagement(data_root, engagement)
    return engagement


def refresh_roe(data_root: Path, engagement: dict[str, Any]) -> dict[str, Any]:
    """Re-apply the client's current agreement to this engagement, explicitly.

    The previous snapshot is kept in ``roeHistory`` (with when it was replaced)
    so the record still shows which rules earlier scans ran under; each job
    already carries its own roe copy from launch time.
    """
    current = clients.agreement_snapshot(data_root, engagement["clientId"])
    if current == engagement.get("roe"):
        return engagement
    engagement.setdefault("roeHistory", []).append(
        {"roe": engagement.get("roe"), "replacedAt": int(time.time())}
    )
    engagement["roe"] = current
    save_engagement(data_root, engagement)
    return engagement


# --------------------------------------------------------------------------- #
# Checklist + hardening CRUD
# --------------------------------------------------------------------------- #


def update_checklist_item(
    data_root: Path,
    engagement: dict[str, Any],
    *,
    service_key: str,
    index: int,
    status: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    items = engagement.get("checklists", {}).get(service_key)
    if not isinstance(items, list) or not 0 <= index < len(items):
        raise ValueError("unknown checklist item")
    if status is not None:
        if status not in CHECKLIST_STATUSES:
            raise ValueError("invalid checklist status")
        items[index]["status"] = status
    if note is not None:
        items[index]["note"] = str(note)[:MAX_NOTE]
    save_engagement(data_root, engagement)
    return engagement


def add_hardening_item(
    data_root: Path,
    engagement: dict[str, Any],
    *,
    description: str,
    finding_id: str | None = None,
    status: str = "not_started",
    note: str = "",
) -> dict[str, Any]:
    desc = str(description or "").strip()
    if not desc:
        raise ValueError("a remediation item needs a description")
    if status not in HARDENING_STATUSES:
        raise ValueError("invalid hardening status")
    item = {
        "id": _new_id(),
        "description": desc[:MAX_DESCRIPTION],
        "findingId": str(finding_id)[:80] if finding_id else None,
        "status": status,
        "note": str(note)[:MAX_NOTE],
    }
    engagement.setdefault("hardeningItems", []).append(item)
    save_engagement(data_root, engagement)
    return engagement


def update_hardening_item(
    data_root: Path,
    engagement: dict[str, Any],
    *,
    item_id: str,
    description: str | None = None,
    finding_id: str | None = None,
    status: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    items = engagement.get("hardeningItems", [])
    target = next((i for i in items if i.get("id") == item_id), None)
    if target is None:
        raise ValueError("unknown hardening item")
    if description is not None:
        desc = str(description).strip()
        if not desc:
            raise ValueError("a remediation item needs a description")
        target["description"] = desc[:MAX_DESCRIPTION]
    if finding_id is not None:
        target["findingId"] = str(finding_id)[:80] if finding_id else None
    if status is not None:
        if status not in HARDENING_STATUSES:
            raise ValueError("invalid hardening status")
        target["status"] = status
    if note is not None:
        target["note"] = str(note)[:MAX_NOTE]
    save_engagement(data_root, engagement)
    return engagement


# --------------------------------------------------------------------------- #
# Ad-hoc runs + client history
# --------------------------------------------------------------------------- #


def start_adhoc_scan(
    data_root: Path,
    *,
    target_kind: str,
    target_value: str,
    instruction: str,
    mode: str = "standard",
    budget: Any = None,
    minutes: Any = None,
    confirmed_owner: bool = False,
    client_id: str | None = None,
    engagement: dict[str, Any] | None = None,
    accounts: Any = None,
    scheduled_for: Any = None,
) -> dict[str, Any]:
    """Launch a free-form "Ask" scan, optionally inside a pentest or for a client.

    Inside a pentest (``engagement`` given) the job takes that pentest's client
    and its roe snapshot, carries ``engagementId``, and is recorded in the
    pentest's ``scanRuns`` with service key "ask", the instruction and a short
    title, so it appears in findings, reports and the audit log like any scan.

    Scoped only to a client, it snapshots that client's current agreement into
    the job's roe and carries ``clientId`` but no ``engagementId``. Unscoped, it
    is a plain run with no roe; the runner's own url owner-confirmation check
    still applies. Returns immediately: ``run_name`` is null until the runner
    names the run.
    """
    roe = None
    engagement_id = None
    if engagement is not None:
        client_id = engagement.get("clientId")
        roe = engagement.get("roe")
        engagement_id = engagement.get("id")
    elif client_id:
        if clients.get_client(data_root, client_id) is None:
            raise ValueError("unknown client")
        roe = clients.agreement_snapshot(data_root, client_id)
    # Credentials go only to the agent's copy of the instruction, never the
    # stored/shown instruction below.
    auth_section = auth_instruction(accounts)
    job_instruction = f"{instruction}\n\n{auth_section}" if auth_section else instruction
    demo = bool(engagement.get("demo")) if engagement is not None else False
    roe = contract_gated_roe(data_root, client_id, roe, demo=demo)
    job = build_job(
        target_kind=target_kind,
        target_value=target_value,
        mode=mode,
        instruction=job_instruction,
        budget=budget,
        minutes=minutes,
        confirmed_owner=confirmed_owner or demo,
        roe=roe,
        client_id=client_id,
        engagement_id=engagement_id,
        service_key=ASK_SERVICE_KEY if engagement is not None else None,
        demo=demo,
        scheduled_for=scheduled_for,
    )
    job_id = write_job(data_root, job)
    result: dict[str, Any] = {"job_id": job_id, "run_name": None, "clientId": client_id}
    if engagement is not None:
        text = " ".join(str(instruction or "").split())
        engagement.setdefault("scanRuns", []).append(
            {
                "service_key": ASK_SERVICE_KEY,
                "job_id": job_id,
                "run_name": None,
                "started_at": int(time.time()),
                "retest": False,
                "target_kind": target_kind,
                "target_value": str(target_value).strip(),
                "instruction": str(instruction or ""),
                "title": text[:MAX_TITLE] or "Ask",
                **({"scheduledFor": job["scheduledFor"]} if job.get("scheduledFor") else {}),
            }
        )
        save_engagement(data_root, engagement)
        result["engagementId"] = engagement_id
        result["engagement"] = engagement
    return result


# --------------------------------------------------------------------------- #
# Operator sign-off
# --------------------------------------------------------------------------- #


def reviewable_keys() -> set[str]:
    return {s.key for s in catalog.all_services()} | {HARDENING_SERVICE_KEY}


def set_review(
    data_root: Path,
    engagement: dict[str, Any],
    *,
    service_key: str,
    reviewed: Any,
    note: Any = None,
) -> dict[str, Any]:
    """Tick a service off (or un-tick it). Independent of the scan's own state."""
    if service_key not in reviewable_keys():
        raise ValueError("unknown service")
    if not isinstance(reviewed, bool):
        raise ValueError("reviewed must be true or false")  # noqa: TRY004
    if note is not None and not isinstance(note, str):
        raise ValueError("note must be text")
    reviews = engagement.setdefault("reviews", {})
    if reviewed:
        reviews[service_key] = {"reviewedAt": int(time.time()), "note": (note or "")[:MAX_NOTE]}
    else:
        reviews.pop(service_key, None)
    save_engagement(data_root, engagement)
    return engagement


# --------------------------------------------------------------------------- #
# Run directories, findings, client summaries
# --------------------------------------------------------------------------- #


def artifacts_dir(data_root: Path, engagement_id: str, service_key: str) -> Path:
    """Where an on-site service's uploaded artifacts live.

    Kept beside the engagement under the shared data root (which the runner can
    read in-container), one directory per service. ``service_key`` is validated
    as a known catalog key by the caller, so it is never attacker-chosen here.
    """
    return (
        data_root
        / "engagement_artifacts"
        / clients._safe_segment(engagement_id)
        / clients._safe_segment(service_key)
    )


MAX_ARTIFACT_BYTES = 25 * 1024 * 1024

# Binary capture formats recognised by their leading magic bytes.
_ARTIFACT_MAGIC: tuple[tuple[bytes, str, str], ...] = (
    (b"\xd4\xc3\xb2\xa1", "pcap", "application/vnd.tcpdump.pcap"),
    (b"\xa1\xb2\xc3\xd4", "pcap", "application/vnd.tcpdump.pcap"),
    (b"\x4d\x3c\xb2\xa1", "pcap", "application/vnd.tcpdump.pcap"),
    (b"\xa1\xb2\x3c\x4d", "pcap", "application/vnd.tcpdump.pcap"),
    (b"\x0a\x0d\x0d\x0a", "pcapng", "application/x-pcapng"),
    (b"HCPX", "hccapx", "application/octet-stream"),
    (b"PK\x03\x04", "zip", "application/zip"),
)


def detect_artifact(raw: bytes, filename: str) -> tuple[str, str] | None:
    """Return ``(stored_ext, content_type)`` for an allowed artifact, else None.

    Capture formats are recognised by magic bytes; anything else must be valid
    UTF-8 text (a results export, SSID list, PMKID/EAPOL hash, JSON or CSV).
    """
    for magic, ext, content_type in _ARTIFACT_MAGIC:
        if raw.startswith(magic):
            return ext, content_type
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    suffix = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    text_ext = (
        suffix if suffix in {"csv", "txt", "json", "cap", "22000", "hc22000", "list"} else "txt"
    )
    content_type = {"csv": "text/csv", "json": "application/json"}.get(text_ext, "text/plain")
    return text_ext, content_type


def save_artifact(
    data_root: Path,
    engagement: dict[str, Any],
    service_key: str,
    filename: Any,
    content_base64: Any,
) -> dict[str, Any]:
    """Store an uploaded on-site artifact under the engagement's per-service dir.

    This is the fallback path for a capture taken separately; an on-site scan can
    also capture locally into the same directory itself. Validated by magic
    bytes / text, at most 25 MB, written under a server-chosen name.
    """
    svc = catalog.service(service_key)
    if svc is None or not svc.collect:
        raise ValueError("that service does not take uploaded artifacts")
    if not isinstance(content_base64, str) or not content_base64.strip():
        raise ValueError("contentBase64 is required")
    payload = content_base64.split(",", 1)[-1].strip()
    if len(payload) > (MAX_ARTIFACT_BYTES // 3 + 1) * 4 + 4:
        raise ValueError("the artifact must be at most 25 MB")
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("contentBase64 is not valid base64") from exc
    if not raw:
        raise ValueError("the artifact is empty")
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError("the artifact must be at most 25 MB")
    display = clients._display_name(filename, "bin")
    detected = detect_artifact(raw, display)
    if detected is None:
        raise ValueError(
            "unsupported artifact type (expected a capture, zip, csv, json or text file)"
        )
    ext, content_type = detected
    uploaded_at = int(time.time())
    stored_as = f"{uploaded_at}-{uuid.uuid4().hex[:12]}.{ext}"
    target_dir = artifacts_dir(data_root, engagement["id"], service_key)
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / stored_as).write_bytes(raw)
    entry = {
        "filename": display,
        "storedAs": stored_as,
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "uploadedAt": uploaded_at,
        "contentType": content_type,
    }
    index_path = target_dir / "index.json"
    index = _read_json(index_path, default=[])
    if not isinstance(index, list):
        index = []
    index.append(entry)
    _write_json(index_path, index)
    return _public_artifact(entry)


def _public_artifact(entry: dict[str, Any]) -> dict[str, Any]:
    return {k: entry.get(k) for k in ("filename", "size", "sha256", "uploadedAt", "contentType")}


def list_artifacts(data_root: Path, engagement_id: str, service_key: str) -> list[dict[str, Any]]:
    index = _read_json(
        artifacts_dir(data_root, engagement_id, service_key) / "index.json", default=[]
    )
    if not isinstance(index, list):
        return []
    return [_public_artifact(e) for e in index if isinstance(e, dict)]


def artifact_file(
    data_root: Path, engagement_id: str, service_key: str, sha256: str
) -> tuple[Path, dict[str, Any]] | None:
    """A stored artifact's path and entry by its sha256, or None."""
    base = artifacts_dir(data_root, engagement_id, service_key)
    index = _read_json(base / "index.json", default=[])
    if not isinstance(index, list):
        return None
    entry = next((e for e in index if isinstance(e, dict) and e.get("sha256") == sha256), None)
    if entry is None:
        return None
    stored = str(entry.get("storedAs") or "")
    if not re.fullmatch(r"\d+-[0-9a-f]{12}\.[a-z0-9]{1,8}", stored):
        return None
    path = base / stored
    return (path, entry) if path.is_file() else None


def tool_runs_dir(data_root: Path, engagement_id: str) -> Path:
    """Where single-tool run outputs for a pentest are stored as artifacts."""
    return data_root / "tool_runs" / clients._safe_segment(engagement_id)


def record_tool_run(data_root: Path, engagement_id: str, entry: dict[str, Any]) -> Path:
    """Append one resolved tool-run record to the pentest's tool-run log."""
    path = tool_runs_dir(data_root, engagement_id) / "runs.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(entry) + "\n")
    return path


def list_tool_runs(data_root: Path, engagement_id: str) -> list[dict[str, Any]]:
    """Every tool run recorded for the pentest, newest first."""
    path = tool_runs_dir(data_root, engagement_id) / "runs.jsonl"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for line in lines:
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            out.append(value)
    out.sort(key=lambda r: r.get("ranAt", 0), reverse=True)
    return out


def safe_run_dir(base_dir: Path, run_name: Any) -> Path | None:
    """A recorded run name to its Strix run directory, or None.

    The name comes from the runner's status file, so it is treated as untrusted:
    only a direct child of ``base_dir`` that holds a run record is accepted.
    """
    if not isinstance(run_name, str) or not run_name or run_name in (".", ".."):
        return None
    base = base_dir.resolve()
    candidate = (base / run_name).resolve()
    if candidate.parent != base or not run_record_path(candidate).is_file():
        return None
    return candidate


def engagement_findings(engagement: dict[str, Any], base_dir: Path) -> list[dict[str, Any]]:
    """Every finding across the pentest's scans that have a run directory.

    Finding ids are only unique within one run, so each carries ``key`` =
    "<runName>:<id>" alongside the run name, service key and job id.
    """
    out: list[dict[str, Any]] = []
    for scan in engagement.get("scanRuns", []):
        if not isinstance(scan, dict):
            continue
        run_dir = safe_run_dir(base_dir, scan.get("run_name"))
        if run_dir is None:
            continue
        run_name = run_dir.name
        for index, vuln in enumerate(read_vulnerabilities(run_dir)):
            if not isinstance(vuln, dict):
                continue
            finding_id = vuln.get("id") or f"finding-{index + 1}"
            out.append(
                {
                    **vuln,
                    "runName": run_name,
                    "serviceKey": scan.get("service_key"),
                    "jobId": scan.get("job_id"),
                    "key": f"{run_name}:{finding_id}",
                }
            )
    return out


#: Coverage outcomes, in report order, each with a label and a pass/fail-style
#: verdict the UI turns into a tick, cross or warning.
COVERAGE_OUTCOMES: dict[str, dict[str, str]] = {
    "reported": {"label": "Finding reported", "verdict": "fail"},
    "no_issue_found": {"label": "No issue identified", "verdict": "pass"},
    "ruled_out": {"label": "Ruled out", "verdict": "pass"},
    "not_applicable": {"label": "Not applicable", "verdict": "na"},
    "needs_follow_up": {"label": "Requires further review", "verdict": "followup"},
}


def engagement_coverage(engagement: dict[str, Any], base_dir: Path) -> dict[str, Any]:
    """Every coverage entry across the pentest's scans: what each agent assessed
    and how it closed. Returns the flattened ledger plus per-outcome counts, so
    the dashboard can show the full list of what was tested with pass/fail ticks.
    """
    entries: list[dict[str, Any]] = []
    counts: dict[str, int] = dict.fromkeys(COVERAGE_OUTCOMES, 0)
    for scan in engagement.get("scanRuns", []):
        if not isinstance(scan, dict):
            continue
        run_dir = safe_run_dir(base_dir, scan.get("run_name"))
        if run_dir is None:
            continue
        run_name = run_dir.name
        document = read_coverage(run_dir)
        ledger = document.get("entries") if isinstance(document, dict) else None
        if not isinstance(ledger, list):
            continue
        for index, entry in enumerate(ledger):
            if not isinstance(entry, dict):
                continue
            outcome = str(entry.get("outcome", "")).lower().strip()
            meta = COVERAGE_OUTCOMES.get(outcome, {"label": outcome or "Unknown", "verdict": "na"})
            if outcome in counts:
                counts[outcome] += 1
            entries.append(
                {
                    "surface": entry.get("surface", ""),
                    "riskArea": entry.get("risk_area", ""),
                    "outcome": outcome,
                    "outcomeLabel": entry.get("outcome_label") or meta["label"],
                    "verdict": meta["verdict"],
                    "evidence": entry.get("evidence", ""),
                    "recordedBy": entry.get("recorded_by", ""),
                    "runName": run_name,
                    "serviceKey": scan.get("service_key"),
                    "key": f"{run_name}:{index}",
                }
            )
    return {"entries": entries, "counts": counts}


def client_summary(
    data_root: Path, base_dir: Path, client: dict[str, Any], audit_mtime: float | None = None
) -> dict[str, Any]:
    """The client-list row: counts and the active pentest's state at a glance.

    ``openFindings`` counts every finding in the active pentest's scans (there
    is no per-finding closed state yet); ``running`` counts its scans the runner
    has not finished.
    """
    records = list_engagements(data_root, client["id"])
    active = next((e for e in records if e.get("status") == "open"), None)
    findings = dict.fromkeys(("critical", "high", "medium", "low"), 0)
    running = 0
    if active is not None:
        active = refresh_scan_runs(data_root, active)
        findings = severity_counts(engagement_findings(active, base_dir))
        running = sum(
            1 for s in active.get("scanRuns", []) if s.get("state") not in FINISHED_STATES
        )
    stamps: list[float] = []
    for record in records:
        stamps.append(record.get("createdAt") or 0)
        stamps.extend(s.get("started_at") or 0 for s in record.get("scanRuns", []))
        stamps.extend(
            (r or {}).get("reviewedAt") or 0 for r in (record.get("reviews") or {}).values()
        )
    if audit_mtime:
        stamps.append(audit_mtime)
    last = max(stamps, default=0)
    return {
        **client,
        "engagementCount": len(records),
        "activeEngagement": {"id": active["id"], "name": active["name"]} if active else None,
        "openFindings": findings,
        "running": running,
        "lastActivity": int(last) if last else None,
    }


def select_scans(engagement: dict[str, Any], job_ids: list[str] | None) -> list[dict[str, Any]]:
    """The pentest's scans, or only those with the given job ids.

    Raises ``ValueError`` naming any job id that is not part of this pentest.
    """
    scans = [s for s in engagement.get("scanRuns", []) if isinstance(s, dict)]
    if not job_ids:
        return scans
    known = {s.get("job_id") for s in scans}
    unknown = [j for j in job_ids if j not in known]
    if unknown:
        raise ValueError(f"not a scan in this pentest: {', '.join(unknown[:5])}")
    wanted = set(job_ids)
    return [s for s in scans if s.get("job_id") in wanted]


def runs_for_client(data_root: Path, client_id: str) -> list[dict[str, Any]]:
    """Every scan run launched for a client, across all its engagements.

    Matches on ``clientId`` alone, so an ad-hoc run scoped to the client (which
    has no ``engagementId``) is included alongside engagement scans.
    """
    out: list[dict[str, Any]] = []
    for engagement in list_engagements(data_root, client_id):
        out.extend(
            {**scan, "engagementId": engagement["id"]}
            for scan in engagement.get("scanRuns", [])
            if scan.get("run_name")
        )
    return out


__all__ = [
    "ASK_SERVICE_KEY",
    "CHECKLIST_STATUSES",
    "DEFAULT_BUDGET",
    "DEFAULT_MINUTES",
    "DEFAULT_PACKAGE",
    "FINISHED_STATES",
    "HARDENING_SERVICE_KEY",
    "HARDENING_STATUSES",
    "MAX_BUDGET",
    "MAX_MINUTES",
    "PACKAGE_KEYS",
    "active_engagement",
    "add_hardening_item",
    "build_job",
    "clean_name",
    "client_summary",
    "create_engagement",
    "default_name",
    "engagement_findings",
    "engagement_path",
    "find_engagement",
    "find_engagement_by_run",
    "list_engagements",
    "poll_for_run_name",
    "refresh_roe",
    "refresh_scan_runs",
    "reviewable_keys",
    "run_status",
    "runs_for_client",
    "safe_run_dir",
    "setup_demo",
    "save_engagement",
    "select_scans",
    "set_review",
    "start_adhoc_scan",
    "start_service",
    "update_checklist_item",
    "update_hardening_item",
    "with_defaults",
    "write_job",
]
