"""Tests for global settings: model config, branding, report signing and the
report-protection password."""

from __future__ import annotations

import base64
import json
import stat
from io import BytesIO
from typing import TYPE_CHECKING

import pytest
from pypdf import PdfReader

from strix.interface.viewer import report_pdf, settings


if TYPE_CHECKING:
    from pathlib import Path


# --------------------------------------------------------------------------- #
# Model config
# --------------------------------------------------------------------------- #


def test_model_config_validation_per_route(tmp_path: Path) -> None:
    with pytest.raises(settings.SettingsError):
        settings.save_model_config(tmp_path, {"route": "nope"})
    with pytest.raises(settings.SettingsError, match="API key"):
        settings.save_model_config(tmp_path, {"route": "anthropic", "model": "m"})
    with pytest.raises(settings.SettingsError, match="model"):
        settings.save_model_config(tmp_path, {"route": "anthropic", "apiKey": "k"})
    with pytest.raises(settings.SettingsError, match="base URL"):
        settings.save_model_config(tmp_path, {"route": "custom", "model": "m", "apiKey": "k"})


def test_model_config_chatgpt_defaults_model(tmp_path: Path) -> None:
    public = settings.save_model_config(tmp_path, {"route": "chatgpt"})
    assert public["model"] == settings.DEFAULT_CHATGPT_MODEL
    assert public["hasKey"] is False


def test_model_config_is_0600_and_masks_key(tmp_path: Path) -> None:
    public = settings.save_model_config(
        tmp_path, {"route": "anthropic", "model": "claude", "apiKey": "sk-secret"}
    )
    assert "apiKey" not in public
    assert public["hasKey"] is True
    mode = stat.S_IMODE(settings.config_path(tmp_path).stat().st_mode)
    assert mode == 0o600
    # The raw key is never in the public payload, but is on disk for the runner.
    assert json.loads(settings.config_path(tmp_path).read_text())["apiKey"] == "sk-secret"


def test_model_config_blank_key_preserves_existing(tmp_path: Path) -> None:
    settings.save_model_config(tmp_path, {"route": "anthropic", "model": "m", "apiKey": "sk-1"})
    settings.save_model_config(tmp_path, {"route": "anthropic", "model": "m2"})
    assert settings.read_model_config(tmp_path)["apiKey"] == "sk-1"


# --------------------------------------------------------------------------- #
# Branding
# --------------------------------------------------------------------------- #


def test_branding_round_trip_and_masks(tmp_path: Path) -> None:
    public = settings.save_branding(
        tmp_path,
        {"brandName": "Acme Sec", "preparedBy": "R B", "protectionPassword": "pw"},
    )
    assert public["brandName"] == "Acme Sec"
    assert public["hasPassword"] is True
    assert "protectionPassword" not in public
    assert settings.protection_password(tmp_path) == "pw"
    mode = stat.S_IMODE(settings.protection_path(tmp_path).stat().st_mode)
    assert mode == 0o600


def test_branding_logo_size_capped(tmp_path: Path) -> None:
    # The cap is 2 MB, matching the settings code and the upload UI's "≤2 MB".
    too_big = base64.b64encode(b"\x89PNG" + b"0" * (2 * 1024 * 1024 + 1)).decode()
    with pytest.raises(settings.SettingsError, match="2 MB"):
        settings.save_branding(tmp_path, {"logoBase64": too_big})


def test_branding_clears_password_when_blank(tmp_path: Path) -> None:
    settings.save_branding(tmp_path, {"protectionPassword": "pw"})
    settings.save_branding(tmp_path, {"protectionPassword": ""})
    assert settings.protection_password(tmp_path) is None


# --------------------------------------------------------------------------- #
# Signing
# --------------------------------------------------------------------------- #


def test_signing_key_is_0600_and_stable(tmp_path: Path) -> None:
    pem1 = settings.public_key_pem(tmp_path)
    pem2 = settings.public_key_pem(tmp_path)
    assert pem1 == pem2  # generated once, then loaded
    assert pem1.startswith("-----BEGIN PUBLIC KEY-----")
    mode = stat.S_IMODE(settings.signing_key_path(tmp_path).stat().st_mode)
    assert mode == 0o600


def test_signature_round_trip_and_tamper(tmp_path: Path) -> None:
    digest, sig = settings.sign_bytes(tmp_path, b"the report bytes")
    assert settings.verify_signature(tmp_path, digest, sig) is True
    assert settings.verify_signature(tmp_path, digest, sig[:-4] + "AAAA") is False
    assert settings.verify_signature(tmp_path, "deadbeef", sig) is False


# --------------------------------------------------------------------------- #
# Report signing + password protection end to end
# --------------------------------------------------------------------------- #


def _make_run(base_dir: Path) -> Path:
    run_dir = base_dir / "run1"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps({"run_name": "run1", "status": "completed", "end_time": "2026-01-01T00:00:00Z"}),
        encoding="utf-8",
    )
    (run_dir / "vulnerabilities.json").write_text(
        json.dumps([{"title": "XSS", "severity": "high", "description": "reflected"}]),
        encoding="utf-8",
    )
    return run_dir


def test_report_is_signed_and_verifies(tmp_path: Path) -> None:
    base_dir = tmp_path / "work" / "strix_runs"
    run_dir = _make_run(base_dir)
    pdf = report_pdf.generate_report_pdf(run_dir, tmp_path)
    digest, sig = report_pdf.report_signature(pdf)
    assert digest and sig
    assert settings.verify_signature(tmp_path, digest, sig) is True
    assert report_pdf.verify_report_pdf(tmp_path, pdf) is True


def test_report_tamper_fails_verification(tmp_path: Path) -> None:
    base_dir = tmp_path / "work" / "strix_runs"
    run_dir = _make_run(base_dir)
    pdf = report_pdf.generate_report_pdf(run_dir, tmp_path)
    digest, sig = report_pdf.report_signature(pdf)
    # Tampering with the signed hash/signature makes verification fail.
    assert settings.verify_signature(tmp_path, digest, sig[:-4] + "AAAA") is False


def test_unsigned_report_has_no_encryption(tmp_path: Path) -> None:
    base_dir = tmp_path / "work" / "strix_runs"
    run_dir = _make_run(base_dir)
    pdf = report_pdf.generate_report_pdf(run_dir)  # no data_root -> plain render
    assert PdfReader(BytesIO(pdf)).is_encrypted is False


def test_protection_password_encrypts_report(tmp_path: Path) -> None:
    base_dir = tmp_path / "work" / "strix_runs"
    run_dir = _make_run(base_dir)

    # No password set: no encryption.
    pdf_plain = report_pdf.generate_report_pdf(run_dir, tmp_path)
    assert PdfReader(BytesIO(pdf_plain)).is_encrypted is False

    # Password set: /Encrypt present, but the PDF still opens with no user password.
    settings.save_branding(tmp_path, {"protectionPassword": "lockit"})
    pdf_locked = report_pdf.generate_report_pdf(run_dir, tmp_path)
    reader = PdfReader(BytesIO(pdf_locked))
    assert reader.is_encrypted is True
    assert len(reader.pages) > 0  # readable without supplying a password
