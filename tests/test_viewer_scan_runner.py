"""The Strix-native scan runner: rules-of-engagement enforcement (the same
containment the coding-env runner did, now in Strix so it runs standalone),
plus scheduled start times and parallel-safe claiming."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from strix.interface.viewer import scan_runner as sr


def _url_job(value: str, **extra: object) -> dict:
    return {"targets": [{"type": "url", "value": value}], "confirmedOwner": True, **extra}


# --- Rules of engagement --------------------------------------------------- #


def test_url_needs_owner_confirmation_and_public_host() -> None:
    with pytest.raises(sr.JobError):
        sr.check_job({"targets": [{"type": "url", "value": "https://example.com"}]})
    sr.check_job(_url_job("https://example.com"))
    for bad in ("https://localhost", "https://10.0.0.1", "https://x.internal"):
        with pytest.raises(sr.JobError):
            sr.check_job(_url_job(bad))


def test_in_scope_allowlist_blocks_off_list_targets() -> None:
    roe = {"inScope": ["app.example.com", "93.184.216.0/24"]}
    sr.check_job(_url_job("https://app.example.com/login", roe=roe))
    sr.check_job(_url_job("https://93.184.216.34/x", roe=roe))
    for bad in ("https://evil.com", "https://notapp.example.com.evil.com", "https://8.8.8.8"):
        with pytest.raises(sr.JobError):
            sr.check_job(_url_job(bad, roe=roe))


def test_window_and_hours_block() -> None:
    with pytest.raises(sr.JobError):
        sr.check_job(_url_job("https://example.com", roe={"testingWindow": {"start": 1, "end": 2}}))
    hour = time.gmtime().tm_hour
    far = (hour + 12) % 24
    with pytest.raises(sr.JobError):
        sr.check_job(
            _url_job(
                "https://example.com",
                roe={"testingHours": {"start": f"{far:02d}:00", "end": f"{far:02d}:30", "timezone": "UTC"}},
            )
        )


def test_demo_is_exempt_from_public_and_allowlist() -> None:
    job = {
        "targets": [{"type": "url", "value": f"http://{sr.DEMO_HOST}:3000"}],
        "confirmedOwner": True,
        "demo": True,
        "roe": {"inScope": ["only.example.com"]},
    }
    sr.check_job(job)


def test_roe_instruction_rides_ahead_of_the_users_own() -> None:
    args, *_ = sr.check_job(
        _url_job(
            "https://example.com",
            instruction="probe login",
            roe={"techniqueRestrictions": "no DoS"},
        )
    )
    idx = args.index("-i")
    sent = args[idx + 1]
    assert sent.index("no DoS") < sent.index("probe login")


def test_caps_validated() -> None:
    with pytest.raises(sr.JobError):
        sr.check_job(_url_job("https://example.com", budget=999))
    with pytest.raises(sr.JobError):
        sr.check_job(_url_job("https://example.com", minutes=0))
    with pytest.raises(sr.JobError):
        sr.check_job(_url_job("https://example.com", mode="turbo"))


def test_code_target_must_be_inside_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "workspace"
    (root / "app").mkdir(parents=True)
    monkeypatch.setattr(sr, "CODE_ROOT", str(root.resolve()))
    args, web, *_ = sr.check_job({"targets": [{"type": "code", "value": str(root / "app")}]})
    assert web is False and str((root / "app").resolve()) in args
    with pytest.raises(sr.JobError):
        sr.check_job({"targets": [{"type": "code", "value": str(tmp_path / "outside")}]})


# --- Model connection ------------------------------------------------------ #


def test_llm_env_routes_and_zdr() -> None:
    with pytest.raises(sr.JobError):
        sr.llm_env({"route": "anthropic", "model": "claude"})  # no key
    env = sr.llm_env({"route": "anthropic", "model": "claude-x", "apiKey": "k"})
    assert env["STRIX_LLM"] == "anthropic/claude-x" and env["LLM_API_KEY"] == "k"
    env = sr.llm_env(
        {"route": "custom", "model": "z/glm", "apiKey": "k", "baseUrl": "https://openrouter.ai/api/v1"}
    )
    body = json.loads(env["LLM_EXTRA_BODY"])
    assert body["provider"] == {"data_collection": "deny", "zdr": True}
    # A non-OpenRouter custom endpoint gets no provider body.
    env = sr.llm_env({"route": "custom", "model": "m", "apiKey": "k", "baseUrl": "https://api.local"})
    assert "LLM_EXTRA_BODY" not in env


# --- Scheduling + parallel claiming ---------------------------------------- #


def test_is_due_respects_scheduled_time() -> None:
    assert sr.is_due({}, 1000) is True
    assert sr.is_due({"scheduledFor": 500}, 1000) is True
    assert sr.is_due({"scheduledFor": 2000}, 1000) is False


def _write_job(data_root: Path, job_id: str, job: dict) -> None:
    (data_root / "jobs").mkdir(parents=True, exist_ok=True)
    (data_root / "jobs" / f"{job_id}.json").write_text(json.dumps(job), encoding="utf-8")


def test_due_job_ids_filters_scheduled_and_claimed(tmp_path: Path) -> None:
    _write_job(tmp_path, "a", {"targets": []})
    _write_job(tmp_path, "b", {"scheduledFor": 9999999999})  # far future
    _write_job(tmp_path, "c", {"targets": []})
    # c already claimed (run folder exists) -> excluded.
    (tmp_path / "runs" / "c").mkdir(parents=True)
    due = sr.due_job_ids(tmp_path, now=1000)
    assert due == ["a"]


def test_claim_is_won_once(tmp_path: Path) -> None:
    _write_job(tmp_path, "a", {"targets": []})
    assert sr.claim(tmp_path, "a") is True
    assert sr.claim(tmp_path, "a") is False


def test_recover_orphans_fails_stuck_runs(tmp_path: Path) -> None:
    run_dir = tmp_path / "runs" / "x"
    run_dir.mkdir(parents=True)
    sr.write_status(run_dir, state="running")
    sr.recover_orphans(tmp_path)
    status = json.loads((run_dir / "status.json").read_text())
    assert status["state"] == "failed"
