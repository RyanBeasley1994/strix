"""Tests for the pentest-as-a-service workflow: catalog, clients, agreements,
engagements, job-file shape, and checklist/hardening CRUD."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from strix.interface.viewer import catalog, clients, contracts, engagements


# --------------------------------------------------------------------------- #
# Catalog
# --------------------------------------------------------------------------- #


def test_catalog_packages_and_services_are_wired() -> None:
    payload = catalog.catalog_payload()
    pkg_keys = {p["key"] for p in payload["packages"]}
    assert pkg_keys == {"check", "test", "deep_test"}
    # Every package's service keys resolve to a real service.
    for pkg in catalog.packages():
        for key in pkg.service_keys:
            assert catalog.service(key) is not None
    # Health check and cloud/k8s are real scans (not checklists), per the brief.
    assert catalog.service("health_check").kind == "strix_scan"
    assert catalog.service("cloud_k8s_review").kind == "strix_scan"
    assert catalog.service("health_check").scan.skills == ("health_check",)


def test_every_service_carries_a_ui_stage_label() -> None:
    # The client dashboard groups its board by stage; every service names one and
    # it rides along in the catalog payload the frontend reads.
    for svc in catalog.all_services():
        assert svc.stage and svc.stage != "Other", svc.key
    payload = catalog.catalog_payload()
    stages = {s["key"]: s["stage"] for s in payload["services"]}
    assert stages["health_check"] == "Recon & hygiene"
    assert stages["web_app_pentest"] == stages["api_pentest"] == "Application"


def test_catalog_is_extensible_without_hardcoding_three() -> None:
    # services_for_package is driven by the catalog, so a 4th package would just
    # work. Guard that deep_test contains the whitebox + cloud services.
    keys = {s.key for s in catalog.services_for_package("deep_test")}
    assert {"whitebox_code_review", "cloud_k8s_review"} <= keys


# --------------------------------------------------------------------------- #
# Agreement validation (ported from the Rust validator)
# --------------------------------------------------------------------------- #


def test_valid_agreement_is_cleaned() -> None:
    agreement = clients.validate_agreement(
        {
            "excludedHosts": ["  evil.com ", "", "payments.example.com"],
            "techniqueRestrictions": "no dos",
            "dataHandling": "redact pii",
            "testingWindow": {"start": 100, "end": 200},
        }
    )
    assert agreement["excludedHosts"] == ["evil.com", "payments.example.com"]
    assert agreement["testingWindow"] == {"start": 100, "end": 200}


def test_agreement_window_end_before_start_is_rejected() -> None:
    with pytest.raises(clients.AgreementError):
        clients.validate_agreement({"testingWindow": {"start": 200, "end": 100}})


def test_agreement_window_requires_positive_bounds() -> None:
    with pytest.raises(clients.AgreementError):
        clients.validate_agreement({"testingWindow": {"start": 0, "end": 100}})


def test_agreement_excluded_hosts_capped_in_count_and_length() -> None:
    with pytest.raises(clients.AgreementError):
        clients.validate_agreement({"excludedHosts": ["x" * 301]})
    with pytest.raises(clients.AgreementError):
        clients.validate_agreement(
            {"excludedHosts": [f"host{i}.com" for i in range(clients.MAX_EXCLUDED_HOSTS + 1)]}
        )


def test_agreement_free_text_capped() -> None:
    with pytest.raises(clients.AgreementError):
        clients.validate_agreement({"techniqueRestrictions": "x" * (clients.MAX_FREE_TEXT + 1)})


# --------------------------------------------------------------------------- #
# Client + engagement persistence round-trips
# --------------------------------------------------------------------------- #


def test_client_persistence_round_trip(tmp_path: Path) -> None:
    created = clients.create_client(tmp_path, "Acme Ltd")
    assert created["name"] == "Acme Ltd"
    listed = clients.list_clients(tmp_path)
    assert [c["id"] for c in listed] == [created["id"]]
    assert clients.get_client(tmp_path, created["id"])["name"] == "Acme Ltd"


def test_agreement_snapshot_is_frozen_into_engagement(tmp_path: Path) -> None:
    client = clients.create_client(tmp_path, "Acme")
    clients.save_agreement(
        tmp_path,
        client["id"],
        {"excludedHosts": ["old.example.com"], "techniqueRestrictions": "", "dataHandling": ""},
    )
    engagement = engagements.create_engagement(tmp_path, client["id"], "test")
    assert engagement["roe"]["excludedHosts"] == ["old.example.com"]

    # A later change to the client's agreement must not touch the engagement.
    clients.save_agreement(
        tmp_path,
        client["id"],
        {"excludedHosts": ["new.example.com"], "techniqueRestrictions": "", "dataHandling": ""},
    )
    reloaded = engagements.find_engagement(tmp_path, engagement["id"])
    assert reloaded["roe"]["excludedHosts"] == ["old.example.com"]


def test_pentest_is_not_gated_by_a_package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = clients.create_client(tmp_path, "Acme")
    # No package picked up front: the engagement is a "pentest" label.
    engagement = engagements.create_engagement(tmp_path, client["id"])
    assert engagement["package"] == engagements.DEFAULT_PACKAGE
    every = {s.key for s in catalog.all_services()}
    assert {s.key for s in catalog.engagement_services()} == every

    # A signed contract is required before any client scan launches.
    contract = contracts.create_contract(tmp_path, client["id"], {"inScope": {"domains": ["acme.test"]}})
    contracts.signed_pdf_path(tmp_path, client["id"], contract["id"]).write_bytes(b"%PDF")
    contracts.mark_signed(tmp_path, client["id"], contract["id"])

    # Even a legacy "check" engagement can launch a service outside that tier.
    legacy = engagements.create_engagement(tmp_path, client["id"], "check")
    calls: list[dict] = []
    monkeypatch.setattr(engagements, "write_job", lambda _root, job: calls.append(job) or "job-1")
    monkeypatch.setattr(engagements, "poll_for_run_name", lambda *_a, **_k: None)
    updated = engagements.start_service(
        tmp_path, legacy, "whitebox_code_review", target_value="/workspace/repo"
    )
    assert updated["scanRuns"][-1]["service_key"] == "whitebox_code_review"
    assert calls[0]["serviceKey"] == "whitebox_code_review"


def test_refresh_roe_reapplies_agreement_and_keeps_history(tmp_path: Path) -> None:
    client = clients.create_client(tmp_path, "Acme")
    clients.save_agreement(tmp_path, client["id"], {"excludedHosts": ["old.example.com"]})
    engagement = engagements.create_engagement(tmp_path, client["id"])
    clients.save_agreement(tmp_path, client["id"], {"excludedHosts": ["new.example.com"]})

    engagement = engagements.refresh_roe(tmp_path, engagement)
    assert engagement["roe"]["excludedHosts"] == ["new.example.com"]
    assert engagement["roeHistory"][0]["roe"]["excludedHosts"] == ["old.example.com"]
    reloaded = engagements.find_engagement(tmp_path, engagement["id"])
    assert reloaded["roe"]["excludedHosts"] == ["new.example.com"]

    # Re-applying an unchanged agreement records nothing new.
    again = engagements.refresh_roe(tmp_path, reloaded)
    assert len(again["roeHistory"]) == 1


def test_engagement_unknown_package_rejected(tmp_path: Path) -> None:
    client = clients.create_client(tmp_path, "Acme")
    with pytest.raises(ValueError, match="package"):
        engagements.create_engagement(tmp_path, client["id"], "nope")


# --------------------------------------------------------------------------- #
# Checklist + hardening CRUD
# --------------------------------------------------------------------------- #


def test_hardening_item_crud(tmp_path: Path) -> None:
    client = clients.create_client(tmp_path, "Acme")
    engagement = engagements.create_engagement(tmp_path, client["id"], "deep_test")
    engagement = engagements.add_hardening_item(
        tmp_path, engagement, description="Add CSP header", finding_id="vuln-1"
    )
    item_id = engagement["hardeningItems"][0]["id"]
    assert engagement["hardeningItems"][0]["status"] == "not_started"

    engagement = engagements.update_hardening_item(
        tmp_path, engagement, item_id=item_id, status="done", note="shipped"
    )
    assert engagement["hardeningItems"][0]["status"] == "done"
    assert engagement["hardeningItems"][0]["note"] == "shipped"

    with pytest.raises(ValueError, match="status"):
        engagements.update_hardening_item(tmp_path, engagement, item_id=item_id, status="bogus")


def test_runs_for_client_matches_on_client_id_alone(tmp_path: Path) -> None:
    client = clients.create_client(tmp_path, "Acme")
    engagement = engagements.create_engagement(tmp_path, client["id"], "test")
    engagement.setdefault("scanRuns", []).append(
        {"service_key": "web_app_pentest", "job_id": "j1", "run_name": "run-a", "started_at": 1}
    )
    engagements.save_engagement(tmp_path, engagement)
    runs = engagements.runs_for_client(tmp_path, client["id"])
    assert [r["run_name"] for r in runs] == ["run-a"]


# --------------------------------------------------------------------------- #
# Job-file shape
# --------------------------------------------------------------------------- #


def test_build_job_url_shape() -> None:
    job = engagements.build_job(
        target_kind="url",
        target_value="https://acme.example.com",
        mode="standard",
        instruction="poke it",
        confirmed_owner=True,
        roe={"excludedHosts": ["evil.com"]},
        client_id="c1",
        engagement_id="e1",
        service_key="web_app_pentest",
    )
    assert job["targets"] == [{"type": "url", "value": "https://acme.example.com"}]
    assert job["mode"] == "standard"
    assert job["confirmedOwner"] is True
    assert isinstance(job["budget"], float) and 0 < job["budget"] <= engagements.MAX_BUDGET
    assert 1 <= job["minutes"] <= engagements.MAX_MINUTES
    assert job["roe"] == {"excludedHosts": ["evil.com"]}
    assert job["clientId"] == "c1" and job["engagementId"] == "e1"


def test_build_job_url_requires_owner_confirmation() -> None:
    with pytest.raises(ValueError, match="authorised"):
        engagements.build_job(target_kind="url", target_value="https://x.example.com", mode="quick")


def test_build_job_rejects_bad_mode_and_budget() -> None:
    with pytest.raises(ValueError, match="mode"):
        engagements.build_job(target_kind="code", target_value="/x", mode="turbo")
    with pytest.raises(ValueError, match="budget"):
        engagements.build_job(target_kind="code", target_value="/x", mode="quick", budget=999)


def test_build_job_scheduled_for_future_kept_past_ignored() -> None:
    import time

    future = int(time.time()) + 3600
    job = engagements.build_job(
        target_kind="code", target_value="/x", mode="quick", scheduled_for=future
    )
    assert job["scheduledFor"] == future
    # A time already passed means run now (no scheduling).
    past = engagements.build_job(
        target_kind="code", target_value="/x", mode="quick", scheduled_for=1
    )
    assert "scheduledFor" not in past


def test_with_defaults_backfills_missing_checklists() -> None:
    # An engagement created before WSTG coverage existed has no such checklist;
    # loading it seeds one so the card is usable, not empty.
    old = {"id": "e1", "checklists": {}}
    engagements.with_defaults(old)
    assert len(old["checklists"]["wstg_coverage"]) == 12
    # An existing, partly-filled checklist is left untouched.
    kept = {"id": "e2", "checklists": {"wstg_coverage": [{"label": "x", "status": "pass", "note": "done"}]}}
    engagements.with_defaults(kept)
    assert kept["checklists"]["wstg_coverage"] == [{"label": "x", "status": "pass", "note": "done"}]


def test_write_job_lands_in_jobs_dir(tmp_path: Path) -> None:
    job = engagements.build_job(target_kind="code", target_value="/workspace/x", mode="quick")
    job_id = engagements.write_job(tmp_path, job)
    written = tmp_path / "jobs" / f"{job_id}.json"
    assert written.is_file()
    assert json.loads(written.read_text())["targets"][0]["type"] == "code"


# --------------------------------------------------------------------------- #
# Cross-repo confidence check: the real runner accepts our job
# --------------------------------------------------------------------------- #

_RUNNER_PATH = Path(__file__).resolve().parents[2] / "coding-env" / "strix" / "runner.py"


@pytest.mark.skipif(
    not _RUNNER_PATH.is_file(),
    reason="coding-env sibling repo not present; structural assertions above still cover the shape",
)
def test_real_runner_accepts_our_job(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("STRIX_DATA", str(tmp_path))
    spec = importlib.util.spec_from_file_location("_ce_runner", _RUNNER_PATH)
    assert spec and spec.loader
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)

    job = engagements.build_job(
        target_kind="url",
        target_value="https://acme.example.com",
        mode="standard",
        instruction="x",
        confirmed_owner=True,
        roe={"excludedHosts": ["evil.com"], "testingWindow": {"start": 1, "end": 9999999999}},
    )
    args, uses_web, _budget, _minutes, _aggressive = runner.check_job(job)
    assert uses_web is True
    assert "--scan-mode" in args and "standard" in args

    # RoE enforcement (excluded host) fires on the runner side exactly as designed.
    blocked = engagements.build_job(
        target_kind="url",
        target_value="https://evil.com/app",
        mode="quick",
        confirmed_owner=True,
        roe={"excludedHosts": ["evil.com"]},
    )
    with pytest.raises(runner.JobError):
        runner.check_job(blocked)
