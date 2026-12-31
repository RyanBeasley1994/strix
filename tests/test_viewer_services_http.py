"""HTTP-level tests for the client/engagement/catalog endpoints and their
session gating, driven against a real ThreadingHTTPServer."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import pytest

from strix.interface.viewer.report_pdf import report_signature
from strix.interface.viewer.server import serve


if TYPE_CHECKING:
    from pathlib import Path


def _make_run(base: Path, name: str) -> Path:
    run_dir = base / "strix_runs" / name
    (run_dir / ".state").mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps({"run_name": name, "status": "completed", "end_time": "2026-01-01T00:00:00Z"}),
        encoding="utf-8",
    )
    return run_dir


def _bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assets = tmp_path / "bundle"
    assets.mkdir()
    (assets / "index.html").write_text("<!doctype html><div id=root></div>", encoding="utf-8")
    monkeypatch.setattr("strix.interface.viewer.server.bundle_dir", lambda: assets)


def _cookie_name(url: str) -> str:
    return f"strix_viewer_session_{urlsplit(url).port}"


def _session_cookie(url: str, token: str) -> str:
    with urllib.request.urlopen(f"{url}/?token={token}") as resp:  # noqa: S310  # nosec B310
        raw = str(resp.headers.get("Set-Cookie", ""))
    return raw.split(";", 1)[0]


def _get(url: str, path: str, *, cookie: str | None = None) -> tuple[int, dict]:
    headers = {"Cookie": cookie} if cookie else {}
    req = urllib.request.Request(url + path, headers=headers)  # noqa: S310
    try:
        with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _post(url: str, path: str, body: dict, *, cookie: str | None = None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(  # noqa: S310
        url + path, data=json.dumps(body).encode(), headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


@pytest.fixture()
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # Deterministic data root: no STRIX_DATA, so it falls back to run_dir.parent.parent.
    monkeypatch.delenv("STRIX_DATA", raising=False)
    _bundle(tmp_path, monkeypatch)
    run_dir = _make_run(tmp_path, "launch")
    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        yield url, token, tmp_path
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_catalog_requires_session(server) -> None:
    url, token, _ = server
    status, _ = _get(url, "/api/catalog")
    assert status == 403
    cookie = _session_cookie(url, token)
    status, payload = _get(url, "/api/catalog", cookie=cookie)
    assert status == 200
    assert {p["key"] for p in payload["packages"]} == {"check", "test", "deep_test"}


def test_client_and_engagement_lifecycle_over_http(server) -> None:
    url, token, _ = server
    cookie = _session_cookie(url, token)

    # Create a client.
    status, payload = _post(url, "/api/clients", {"name": "Acme Ltd"}, cookie=cookie)
    assert status == 200
    client_id = payload["client"]["id"]

    # Save an agreement.
    status, payload = _post(
        url,
        f"/api/clients/{client_id}/agreement",
        {"excludedHosts": ["evil.com"], "techniqueRestrictions": "no dos", "dataHandling": ""},
        cookie=cookie,
    )
    assert status == 200
    assert payload["agreement"]["excludedHosts"] == ["evil.com"]

    # Create an engagement; it snapshots the agreement.
    status, payload = _post(
        url, f"/api/clients/{client_id}/engagements", {"package": "test"}, cookie=cookie
    )
    assert status == 200
    engagement_id = payload["engagement"]["id"]
    assert payload["engagement"]["roe"]["excludedHosts"] == ["evil.com"]

    # Read it back with its enriched service list.
    status, payload = _get(url, f"/api/engagements/{engagement_id}", cookie=cookie)
    assert status == 200
    assert payload["client"]["name"] == "Acme Ltd"
    assert any(s["key"] == "web_app_pentest" for s in payload["services"])

    # Add a hardening item.
    status, payload = _post(
        url,
        f"/api/engagements/{engagement_id}/hardening",
        {"op": "add", "description": "Add CSP header"},
        cookie=cookie,
    )
    assert status == 200
    assert payload["engagement"]["hardeningItems"][0]["description"] == "Add CSP header"


def test_mutations_require_session(server) -> None:
    url, _token, _ = server
    status, _ = _post(url, "/api/clients", {"name": "x"})
    assert status == 403


def test_invalid_agreement_is_rejected(server) -> None:
    url, token, _ = server
    cookie = _session_cookie(url, token)
    status, payload = _post(url, "/api/clients", {"name": "Acme"}, cookie=cookie)
    client_id = payload["client"]["id"]
    status, payload = _post(
        url,
        f"/api/clients/{client_id}/agreement",
        {"testingWindow": {"start": 200, "end": 100}},
        cookie=cookie,
    )
    assert status == 400


def test_engagement_report_pdf_endpoint(server) -> None:
    url, token, _ = server
    cookie = _session_cookie(url, token)
    _status, payload = _post(url, "/api/clients", {"name": "Acme"}, cookie=cookie)
    client_id = payload["client"]["id"]
    _status, payload = _post(
        url, f"/api/clients/{client_id}/engagements", {"package": "check"}, cookie=cookie
    )
    engagement_id = payload["engagement"]["id"]

    # Unauthenticated PDF access is forbidden.
    req = urllib.request.Request(url + f"/api/engagements/{engagement_id}/report.pdf")  # noqa: S310
    try:
        with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
            code = resp.status
    except urllib.error.HTTPError as exc:
        code = exc.code
    assert code == 403

    # Authenticated access returns a well-formed PDF.
    req = urllib.request.Request(  # noqa: S310
        url + f"/api/engagements/{engagement_id}/report.pdf", headers={"Cookie": cookie}
    )
    with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
        body = resp.read()
        assert resp.headers.get("Content-Type") == "application/pdf"
    assert body.startswith(b"%PDF-")


def test_settings_model_endpoint_masks_key(server) -> None:
    url, token, _ = server
    cookie = _session_cookie(url, token)
    # Mutations require a session.
    status, _ = _post(url, "/api/settings/model", {"route": "chatgpt"})
    assert status == 403

    status, payload = _post(
        url,
        "/api/settings/model",
        {"route": "anthropic", "model": "claude", "apiKey": "sk-secret"},
        cookie=cookie,
    )
    assert status == 200
    assert payload["hasKey"] is True
    assert "apiKey" not in payload

    # Read-back never includes the raw key.
    status, payload = _get(url, "/api/settings/model", cookie=cookie)
    assert status == 200
    assert payload["hasKey"] is True
    assert "apiKey" not in payload


def test_settings_model_validation_over_http(server) -> None:
    url, token, _ = server
    cookie = _session_cookie(url, token)
    status, _payload = _post(
        url, "/api/settings/model", {"route": "custom", "model": "m", "apiKey": "k"}, cookie=cookie
    )
    assert status == 400


def test_branding_logo_round_trips_over_http(server) -> None:
    url, token, _ = server
    cookie = _session_cookie(url, token)

    # No logo yet.
    req = urllib.request.Request(url + "/api/settings/logo", headers={"Cookie": cookie})  # noqa: S310
    try:
        urllib.request.urlopen(req)  # noqa: S310  # nosec B310
        raise AssertionError("expected 404")
    except urllib.error.HTTPError as exc:
        assert exc.code == 404

    png = base64.b64encode(b"\x89PNG\r\n" + b"0" * 64).decode()
    status, payload = _post(url, "/api/settings/branding", {"logoBase64": png}, cookie=cookie)
    assert status == 200
    assert payload["hasLogo"] is True

    req = urllib.request.Request(url + "/api/settings/logo", headers={"Cookie": cookie})  # noqa: S310
    with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
        assert resp.headers.get("Content-Type") == "image/png"
        assert resp.read().startswith(b"\x89PNG")


def test_reports_verify_endpoint(server) -> None:
    url, token, _ = server
    cookie = _session_cookie(url, token)

    # Public key is available and a signed hash/sig verifies.
    status, payload = _get(url, "/api/reports/public-key", cookie=cookie)
    assert status == 200
    assert payload["publicKey"].startswith("-----BEGIN PUBLIC KEY-----")

    # Create a signed engagement report, then verify its printed hash/signature.
    status, payload = _post(url, "/api/clients", {"name": "Acme"}, cookie=cookie)
    client_id = payload["client"]["id"]
    _status, payload = _post(
        url, f"/api/clients/{client_id}/engagements", {"package": "check"}, cookie=cookie
    )
    engagement_id = payload["engagement"]["id"]
    req = urllib.request.Request(  # noqa: S310
        url + f"/api/engagements/{engagement_id}/report.pdf", headers={"Cookie": cookie}
    )
    with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
        pdf = resp.read()

    digest, signature = report_signature(pdf)
    status, payload = _post(
        url, "/api/reports/verify", {"hash": digest, "signature": signature}, cookie=cookie
    )
    assert status == 200
    assert payload["valid"] is True

    # A tampered signature fails.
    status, payload = _post(
        url,
        "/api/reports/verify",
        {"hash": digest, "signature": signature[:-4] + "AAAA"},
        cookie=cookie,
    )
    assert payload["valid"] is False

    # Re-uploading the PDF bytes verifies too.
    status, payload = _post(
        url,
        "/api/reports/verify",
        {"pdfBase64": base64.b64encode(pdf).decode()},
        cookie=cookie,
    )
    assert payload["valid"] is True
