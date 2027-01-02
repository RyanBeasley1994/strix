"""Contracts: versioning, status lifecycle, the signed-and-active gate, and the
enforcement RoE derived from a contract's scope. The gate and RoE are what keep
unsigned, expired and out-of-window scans from running."""

from __future__ import annotations

from pathlib import Path

import pytest

from strix.interface.viewer import clients, contracts, engagements


def _client(data_root: Path) -> str:
    return clients.create_client(data_root, "Acme Ltd")["id"]


def _body() -> dict:
    return {
        "client": {"legalName": "Acme Ltd", "signatoryEmail": "ciso@acme.test"},
        "inScope": {
            "domains": ["acme.test"],
            "urls": ["https://app.acme.test"],
            "ipRanges": ["203.0.113.0/24"],
        },
        "outOfScope": {"systems": ["mail.acme.test"], "actions": ["denial of service"]},
        "schedule": {
            "start": 1000,
            "end": 2000,
            "hoursStart": "09:00",
            "hoursEnd": "17:00",
            "timezone": "Europe/London",
        },
    }


def test_create_then_version_bumps_and_starts_draft(tmp_path: Path) -> None:
    cid = _client(tmp_path)
    first = contracts.create_contract(tmp_path, cid, _body())
    assert first["version"] == 1
    assert first["status"] == "draft"
    second = contracts.new_version(tmp_path, cid, first["id"], _body())
    assert second["version"] == 2
    assert second["status"] == "draft"
    assert second["groupId"] == first["groupId"]
    assert {c["id"] for c in contracts.list_contracts(tmp_path, cid)} == {first["id"], second["id"]}


def test_signed_status_only_via_uploaded_pdf(tmp_path: Path) -> None:
    cid = _client(tmp_path)
    contract = contracts.create_contract(tmp_path, cid, _body())
    # Cannot jump straight to signed without the PDF on disk.
    with pytest.raises(contracts.ContractError):
        contracts.set_status(tmp_path, cid, contract["id"], "signed")
    with pytest.raises(contracts.ContractError):
        contracts.mark_signed(tmp_path, cid, contract["id"])
    contracts.signed_pdf_path(tmp_path, cid, contract["id"]).write_bytes(b"%PDF-signed")
    signed = contracts.mark_signed(tmp_path, cid, contract["id"])
    assert signed["status"] == "signed"
    assert signed["signedAt"]


def test_gate_blocks_missing_unsigned_and_out_of_window(tmp_path: Path) -> None:
    cid = _client(tmp_path)
    assert contracts.signed_active(None)[0] is False

    draft = contracts.create_contract(tmp_path, cid, _body())
    ok, reason = contracts.signed_active(draft, now=1500)
    assert ok is False and "not signed" in reason

    contracts.signed_pdf_path(tmp_path, cid, draft["id"]).write_bytes(b"%PDF")
    signed = contracts.mark_signed(tmp_path, cid, draft["id"])

    # Inside the window: allowed.
    assert contracts.signed_active(signed, now=1500)[0] is True
    # Before it starts, and after it ends: blocked.
    assert contracts.signed_active(signed, now=500)[0] is False
    assert contracts.signed_active(signed, now=5000)[0] is False


def test_enforcement_roe_flattens_scope_and_carries_version(tmp_path: Path) -> None:
    cid = _client(tmp_path)
    contract = contracts.create_contract(tmp_path, cid, _body())
    roe = contracts.enforcement_roe(contract)
    # Positive allowlist flattens every in-scope kind into one list.
    assert "acme.test" in roe["inScope"]
    assert "https://app.acme.test" in roe["inScope"]
    assert "203.0.113.0/24" in roe["inScope"]
    # Out-of-scope systems ride the existing excludedHosts the runner already reads.
    assert roe["excludedHosts"] == ["mail.acme.test"]
    assert roe["excludedActions"] == ["denial of service"]
    assert roe["testingWindow"] == {"start": 1000, "end": 2000}
    assert roe["testingHours"]["start"] == "09:00"
    assert roe["testingHours"]["timezone"] == "Europe/London"
    assert roe["contractId"] == contract["id"]
    assert roe["contractVersion"] == 1


def test_gate_blocks_client_scan_until_signed_then_supplies_scope(tmp_path: Path) -> None:
    cid = _client(tmp_path)
    # No signed contract: a client scan is refused outright.
    with pytest.raises(ValueError, match="signed"):
        engagements.contract_gated_roe(tmp_path, cid, None, demo=False)
    # Demo/practice and unscoped runs (no client) are exempt and pass through.
    assert engagements.contract_gated_roe(tmp_path, cid, {"x": 1}, demo=True) == {"x": 1}
    assert engagements.contract_gated_roe(tmp_path, None, {"x": 1}, demo=False) == {"x": 1}

    # A client marked internal (own infrastructure) is exempt: no contract needed,
    # base RoE passes straight through. Clearing the flag restores the gate.
    clients.set_internal(tmp_path, cid, True)
    assert engagements.contract_gated_roe(tmp_path, cid, {"x": 1}, demo=False) == {"x": 1}
    clients.set_internal(tmp_path, cid, False)
    with pytest.raises(ValueError, match="signed"):
        engagements.contract_gated_roe(tmp_path, cid, None, demo=False)

    # An open (no fixed dates) signed contract, so the dates gate does not apply.
    body = {
        "inScope": {"domains": ["acme.test"]},
        "outOfScope": {"systems": ["mail.acme.test"]},
    }
    contract = contracts.create_contract(tmp_path, cid, body)
    contracts.signed_pdf_path(tmp_path, cid, contract["id"]).write_bytes(b"%PDF")
    contracts.mark_signed(tmp_path, cid, contract["id"])
    roe = engagements.contract_gated_roe(
        tmp_path, cid, {"excludedHosts": ["agree.example"], "dataHandling": "keep UK"}, demo=False
    )
    assert "acme.test" in roe["inScope"]
    # Excluded hosts from the agreement and the contract are combined.
    assert "agree.example" in roe["excludedHosts"] and "mail.acme.test" in roe["excludedHosts"]
    assert roe["dataHandling"] == "keep UK"
    assert roe["contractVersion"] == 1


def test_scan_run_records_the_contract_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engagements, "write_job", lambda _root, _job: "job-x")
    monkeypatch.setattr(engagements, "poll_for_run_name", lambda *_a, **_k: None)
    cid = _client(tmp_path)
    contract = contracts.create_contract(tmp_path, cid, {"inScope": {"domains": ["acme.test"]}})
    contracts.signed_pdf_path(tmp_path, cid, contract["id"]).write_bytes(b"%PDF")
    contracts.mark_signed(tmp_path, cid, contract["id"])
    engagement = engagements.create_engagement(tmp_path, cid)
    engagement = engagements.start_service(
        tmp_path, engagement, "web_app_pentest",
        target_value="https://app.acme.test", confirmed_owner=True,
    )
    scan = engagement["scanRuns"][-1]
    assert scan["contractVersion"] == 1 and scan["contractId"] == contract["id"]


def test_contract_never_stores_credentials(tmp_path: Path) -> None:
    cid = _client(tmp_path)
    body = _body()
    body["testAccounts"] = [
        {"label": "admin", "role": "administrator", "password": "hunter2", "sessionToken": "abc"}
    ]
    contract = contracts.create_contract(tmp_path, cid, body)
    account = contract["testAccounts"][0]
    assert account == {"label": "admin", "role": "administrator"}
    assert "password" not in account and "sessionToken" not in account
