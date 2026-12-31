"""Global dashboard settings: the Strix model/provider config, report branding,
and the report-signing keypair.

Three concerns, deliberately kept in separate files:

* ``config.json``        -- the LLM route/model/key coding-env's runner reads via
  ``llm_env``. Holds a real API key, so written ``0600``. Never echoed back: the
  read side masks the key as ``hasKey``.
* ``branding.json``      -- brand/company name, "prepared by", contact details.
  No secrets, ordinary permissions. The logo lives beside it at
  ``branding/logo.png``; the report-protection password (a secret) is kept out
  of this file in its own ``0600`` file and masked as ``hasPassword``.
* ``report_signing_key`` -- an Ed25519 private key, generated once on first use
  and written ``0600``. Reports carry a SHA-256 hash of their bytes signed with
  it; the public key is published so anyone can verify independently.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


if TYPE_CHECKING:
    from pathlib import Path


ROUTES = ("chatgpt", "anthropic", "custom")
DEFAULT_CHATGPT_MODEL = "gpt-5.4"
_MAX_BRANDING_FIELD = 300
_MAX_LOGO_BYTES = 2 * 1024 * 1024
_COST_FIELDS = ("inputCostPerMtok", "outputCostPerMtok", "cachedInputCostPerMtok")


class SettingsError(ValueError):
    """A settings payload is invalid."""


# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #


def config_path(data_root: Path) -> Path:
    return data_root / "config.json"


def branding_json_path(data_root: Path) -> Path:
    return data_root / "branding.json"


def logo_path(data_root: Path) -> Path:
    return data_root / "branding" / "logo.png"


def protection_path(data_root: Path) -> Path:
    return data_root / "report_protection"


def signing_key_path(data_root: Path) -> Path:
    return data_root / "report_signing_key"


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _write_json(path: Path, value: Any, *, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2), encoding="utf-8")
    if mode is not None:
        os.chmod(tmp, mode)  # noqa: PTH101 - chmod a path we just wrote
    tmp.replace(path)


# --------------------------------------------------------------------------- #
# Model config (the runner's llm_env contract)
# --------------------------------------------------------------------------- #


def read_model_config(data_root: Path) -> dict[str, Any]:
    record = _read_json(config_path(data_root), default={})
    return record if isinstance(record, dict) else {}


def model_config_public(data_root: Path) -> dict[str, Any]:
    """The config with the API key masked as ``hasKey`` (never echoes the key)."""
    record = read_model_config(data_root)
    public = {k: v for k, v in record.items() if k != "apiKey"}
    public["hasKey"] = bool(str(record.get("apiKey") or ""))
    return public


def _num_or_none(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if value >= 0 else None


def save_model_config(data_root: Path, body: Any) -> dict[str, Any]:
    """Validate (the same required-field combos ``llm_env`` enforces) and write
    ``config.json`` at ``0600``. An omitted/blank ``apiKey`` keeps the stored one
    so editing other fields never wipes the secret (write-only from the UI)."""
    if not isinstance(body, dict):
        raise SettingsError("settings must be an object")
    route = body.get("route")
    if route not in ROUTES:
        raise SettingsError("route must be chatgpt, anthropic or custom")

    existing = read_model_config(data_root)
    config: dict[str, Any] = {"route": route}

    model = str(body.get("model") or "").strip()
    if route == "chatgpt":
        config["model"] = model or DEFAULT_CHATGPT_MODEL
    else:
        if not model:
            raise SettingsError("model is required for this route")
        config["model"] = model

    # Write-only key: a blank submission preserves the stored key.
    supplied_key = str(body.get("apiKey") or "").strip()
    key = supplied_key or str(existing.get("apiKey") or "")
    if route in ("anthropic", "custom"):
        if not key:
            raise SettingsError("an API key is required for this route")
        config["apiKey"] = key
    elif key:
        config["apiKey"] = key

    if route == "custom":
        base_url = str(body.get("baseUrl") or "").strip()
        if not base_url:
            raise SettingsError("a base URL is required for a custom model")
        config["baseUrl"] = base_url
        config["chatCompletions"] = body.get("chatCompletions", True) is not False

    for field in _COST_FIELDS:
        value = _num_or_none(body.get(field))
        if value is not None:
            config[field] = value

    _write_json(config_path(data_root), config, mode=0o600)
    return model_config_public(data_root)


# --------------------------------------------------------------------------- #
# Branding
# --------------------------------------------------------------------------- #

_BRANDING_FIELDS = (
    "brandName",
    "preparedBy",
    "contactEmail",
    "contactPhone",
    # Business details for the contract (name deliberately a setting: it is the
    # legal/trading name used on authorisation documents).
    "businessLegalName",
    "businessAddress",
)


def read_branding(data_root: Path) -> dict[str, Any]:
    record = _read_json(branding_json_path(data_root), default={})
    return record if isinstance(record, dict) else {}


def branding_public(data_root: Path) -> dict[str, Any]:
    record = read_branding(data_root)
    public = {f: str(record.get(f) or "") for f in _BRANDING_FIELDS}
    public["hasLogo"] = logo_path(data_root).is_file()
    public["hasPassword"] = bool(protection_password(data_root))
    return public


def save_branding(data_root: Path, body: Any) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise SettingsError("branding must be an object")
    record = {
        field: str(body.get(field) or "").strip()[:_MAX_BRANDING_FIELD]
        for field in _BRANDING_FIELDS
    }
    _write_json(branding_json_path(data_root), record)

    # Optional logo, sent base64-encoded (keeps the stdlib server JSON-only).
    logo_b64 = body.get("logoBase64")
    if isinstance(logo_b64, str) and logo_b64.strip():
        try:
            raw = base64.b64decode(logo_b64.split(",", 1)[-1], validate=True)
        except (binascii.Error, ValueError) as exc:
            raise SettingsError("the logo is not valid base64") from exc
        if len(raw) > _MAX_LOGO_BYTES:
            raise SettingsError("the logo must be at most 2 MB")
        logo_path(data_root).parent.mkdir(parents=True, exist_ok=True)
        logo_path(data_root).write_bytes(raw)
    elif body.get("clearLogo") is True:
        with contextlib.suppress(OSError):
            logo_path(data_root).unlink()

    # Optional report-protection password: write-only, its own 0600 file.
    if "protectionPassword" in body:
        pw = str(body.get("protectionPassword") or "")
        if pw:
            _write_json(protection_path(data_root), {"password": pw}, mode=0o600)
        else:
            with contextlib.suppress(OSError):
                protection_path(data_root).unlink()
    return branding_public(data_root)


def protection_password(data_root: Path) -> str | None:
    record = _read_json(protection_path(data_root), default=None)
    if isinstance(record, dict) and str(record.get("password") or ""):
        return str(record["password"])
    return None


# --------------------------------------------------------------------------- #
# Report signing (Ed25519)
# --------------------------------------------------------------------------- #


def signing_key(data_root: Path) -> Ed25519PrivateKey:
    """Load the persisted private key, generating + storing it (0600) on first use."""
    path = signing_key_path(data_root)
    raw = None
    with contextlib.suppress(OSError):
        raw = path.read_bytes()
    if raw:
        with contextlib.suppress(ValueError):
            loaded = serialization.load_pem_private_key(raw, password=None)
            if isinstance(loaded, Ed25519PrivateKey):
                return loaded
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(pem)
    os.chmod(tmp, 0o600)  # noqa: PTH101
    tmp.replace(path)
    return key


def public_key_pem(data_root: Path) -> str:
    pub: Ed25519PublicKey = signing_key(data_root).public_key()
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def sign_bytes(data_root: Path, data: bytes) -> tuple[str, str]:
    """Return (sha256 hex of ``data``, base64 Ed25519 signature of that hash)."""
    digest = hashlib.sha256(data).hexdigest()
    sig = signing_key(data_root).sign(digest.encode("ascii"))
    return digest, base64.b64encode(sig).decode("ascii")


def verify_signature(data_root: Path, hash_hex: str, signature_b64: str) -> bool:
    """True iff ``signature_b64`` is our signature of ``hash_hex``."""
    try:
        sig = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError):
        return False
    pub = signing_key(data_root).public_key()
    try:
        pub.verify(sig, str(hash_hex).encode("ascii"))
    except InvalidSignature:
        return False
    return True


__all__ = [
    "DEFAULT_CHATGPT_MODEL",
    "ROUTES",
    "SettingsError",
    "branding_public",
    "logo_path",
    "model_config_public",
    "protection_password",
    "public_key_pem",
    "read_branding",
    "read_model_config",
    "save_branding",
    "save_model_config",
    "sign_bytes",
    "signing_key",
    "verify_signature",
]
