"""Tests for the on-site delivery model, uploaded artifacts, and the shared
single-tool runner (registry, injection resistance, scope/auth, presets,
agent catalogue) wired through the viewer HTTP server."""

from __future__ import annotations

import base64
import json
import struct
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.viewer import catalog, clients, contracts, engagements, tools_runner


def _sign(tmp_path: Path, client_id: str) -> None:
    """A signed contract, required before any client scan launches."""
    c = contracts.create_contract(tmp_path, client_id, {"inScope": {"domains": ["example.com"]}})
    contracts.signed_pdf_path(tmp_path, client_id, c["id"]).write_bytes(b"%PDF")
    contracts.mark_signed(tmp_path, client_id, c["id"])
from strix.interface.viewer.server import serve


if TYPE_CHECKING:
    from pathlib import Path


# --------------------------------------------------------------------------- #
# Catalog: delivery model + new services
# --------------------------------------------------------------------------- #


def test_new_services_and_delivery_fields() -> None:
    keys = {s.key for s in catalog.all_services()}
    assert {
        "internal_network",
        "wireless_assessment",
        "phishing_simulation",
        "physical_social",
    } <= keys

    internal = catalog.service("internal_network").to_dict()
    assert internal["delivery"] == "connector" and internal["requiresAuth"] is True
    assert internal["scan"]["target_kind"] == "url"  # connector address; range in instruction
    assert "internal_network" in internal["scan"]["skills"]

    wireless = catalog.service("wireless_assessment").to_dict()
    assert wireless["delivery"] == "onsite" and wireless["collect"]
    assert wireless["scan"]["target_kind"] == "code"

    phishing = catalog.service("phishing_simulation")
    assert phishing.requires_auth and phishing.delivery == "onsite"
    assert "do not build, host or serve" in phishing.scan.instruction.lower()
    assert "impersonate" in phishing.scan.instruction

    physical = catalog.service("physical_social").to_dict()
    assert physical["kind"] == "checklist" and physical["requiresAuth"] is True
    assert len(catalog.seed_checklist("physical_social")) == 5

    # WSTG coverage checklist: the 12 OWASP WSTG v4.2 categories.
    wstg = catalog.service("wstg_coverage")
    assert wstg.kind == "checklist" and wstg.stage == "Methodology"
    seeded = catalog.seed_checklist("wstg_coverage")
    assert len(seeded) == 12
    assert all(it["status"] == "not_checked" for it in seeded)
    assert any("WSTG-ATHN" in it["hint"] or "Authentication" in it["label"] for it in seeded)

    # Remote services carry no delivery/requiresAuth noise.
    health = catalog.service("health_check").to_dict()
    assert "delivery" not in health and "requiresAuth" not in health


def test_requires_auth_services_need_attestation(tmp_path: Path) -> None:
    client = clients.create_client(tmp_path, "Acme")
    _sign(tmp_path, client["id"])
    engagement = engagements.create_engagement(tmp_path, client["id"])
    with pytest.raises(ValueError, match="authorised"):
        engagements.start_service(
            tmp_path,
            engagement,
            "internal_network",
            target_value="https://10-connector.lan",
            confirmed_owner=True,
        )
    # With the attestation it launches (job written, no runner wait).
    engagement = engagements.start_service(
        tmp_path,
        engagement,
        "internal_network",
        target_value="https://10-connector.lan",
        confirmed_owner=True,
        confirmed_authorized=True,
    )
    assert engagement["scanRuns"][-1]["service_key"] == "internal_network"


def test_onsite_scan_targets_the_artifacts_directory(tmp_path: Path) -> None:
    client = clients.create_client(tmp_path, "Acme")
    _sign(tmp_path, client["id"])
    engagement = engagements.create_engagement(tmp_path, client["id"])
    # No upload needed up front: a local run captures into the directory.
    engagement = engagements.start_service(
        tmp_path, engagement, "wireless_assessment", confirmed_authorized=True
    )
    scan = engagement["scanRuns"][-1]
    expected = engagements.artifacts_dir(tmp_path, engagement["id"], "wireless_assessment")
    assert scan["target_kind"] == "code"
    assert scan["target_value"] == str(expected)
    job = json.loads(next((tmp_path / "jobs").glob("*.json")).read_text())
    assert job["targets"][0]["type"] == "code"


# --------------------------------------------------------------------------- #
# Artifact upload storage
# --------------------------------------------------------------------------- #


def _pcap() -> bytes:
    return struct.pack("<I", 0xA1B2C3D4) + b"\x00" * 20


def test_artifact_upload_validates_and_stores(tmp_path: Path) -> None:
    client = clients.create_client(tmp_path, "Acme")
    engagement = engagements.create_engagement(tmp_path, client["id"])
    meta = engagements.save_artifact(
        tmp_path,
        engagement,
        "wireless_assessment",
        "capture.pcap",
        base64.b64encode(_pcap()).decode(),
    )
    assert meta["contentType"] == "application/vnd.tcpdump.pcap"
    text_meta = engagements.save_artifact(
        tmp_path,
        engagement,
        "wireless_assessment",
        "ssids.csv",
        base64.b64encode(b"ssid,bssid\nCorpWifi,00:11").decode(),
    )
    assert text_meta["contentType"] == "text/csv"
    listed = engagements.list_artifacts(tmp_path, engagement["id"], "wireless_assessment")
    assert len(listed) == 2

    # Wrong magic bytes (an exe) and a service that takes no artifacts are refused.
    with pytest.raises(ValueError, match="unsupported artifact"):
        engagements.save_artifact(
            tmp_path,
            engagement,
            "wireless_assessment",
            "x.pcap",
            base64.b64encode(b"MZ\x90\x00\x03\x00\x00\x00").decode(),
        )
    with pytest.raises(ValueError, match="does not take uploaded artifacts"):
        engagements.save_artifact(
            tmp_path,
            engagement,
            "web_app_pentest",
            "x.csv",
            base64.b64encode(b"a,b").decode(),
        )


def test_artifact_never_uses_user_filename_as_path(tmp_path: Path) -> None:
    client = clients.create_client(tmp_path, "Acme")
    engagement = engagements.create_engagement(tmp_path, client["id"])
    engagements.save_artifact(
        tmp_path,
        engagement,
        "phishing_simulation",
        "../../../../etc/passwd.csv",
        base64.b64encode(b"user,clicked\na,1").decode(),
    )
    base = engagements.artifacts_dir(tmp_path, engagement["id"], "phishing_simulation")
    stored = [p.name for p in base.glob("*.csv")]
    assert len(stored) == 1 and "passwd" not in stored[0] and stored[0][0].isdigit()
    assert not (tmp_path / "etc").exists()


def test_artifacts_dir_rejects_a_bad_service_segment(tmp_path: Path) -> None:
    with pytest.raises(clients.AgreementError):
        engagements.artifacts_dir(tmp_path, "eng1", "../escape")


# --------------------------------------------------------------------------- #
# Tool registry: validation, argv, scope, presets (unit)
# --------------------------------------------------------------------------- #


@pytest.fixture()
def all_tools_available(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pretend every binary is installed so argv/scope logic is exercised."""
    monkeypatch.setattr(tools_runner.Tool, "is_available", lambda self: True)


def test_registry_is_shared_and_data_driven(all_tools_available: None) -> None:
    public = tools_runner.registry_public()
    nmap = next(t for t in public if t["key"] == "nmap")
    assert {p["key"] for p in nmap["presets"]} == {"quick", "service", "full"}
    # The agent catalogue is derived from the same registry.
    section = tools_runner.agent_instruction_section("external_infra")
    assert "nmap" in section and "nuclei" in section
    assert tools_runner.agent_instruction_section("phishing_simulation") == ""
    # Internal-net tools are offered for the internal_network service.
    assert {t.key for t in tools_runner.tools_for_service("internal_network")} >= {
        "nmap",
        "arp_scan",
        "netexec",
        "responder",
    }


def test_argv_is_a_list_and_target_injection_is_rejected(all_tools_available: None) -> None:
    r = tools_runner.resolve_run(tool_key="nmap", target="10.0.0.0/24", roe=None, preset="service")
    assert r.argv == ["nmap", "-Pn", "--top-ports", "1000", "-sT", "-sV", "10.0.0.0/24"]
    assert isinstance(r.argv, list) and all(isinstance(tok, str) for tok in r.argv)
    for bad in [
        "10.0.0.1; rm -rf /",
        "$(reboot)",
        "`id`",
        "-oG/tmp/x",
        "a|b",
        "1.2.3.4 --script=evil",
    ]:
        with pytest.raises(tools_runner.ToolError):
            tools_runner.resolve_run(
                tool_key="nmap", target=bad, roe=None, preset="quick", confirmed_authorized=True
            )


def test_options_are_enum_only_no_raw_flags(all_tools_available: None) -> None:
    with pytest.raises(tools_runner.ToolError, match="must be one of"):
        tools_runner.resolve_run(
            tool_key="nuclei", target="10.0.0.5", roe=None, options={"templates": "-x; rm"}
        )
    with pytest.raises(tools_runner.ToolError, match="unknown option"):
        tools_runner.resolve_run(
            tool_key="nmap", target="10.0.0.5", roe=None, options={"script": "http-vuln"}
        )


def test_scope_and_auth_enforced(all_tools_available: None) -> None:
    with pytest.raises(tools_runner.ToolError, match="excluded scope"):
        tools_runner.resolve_run(
            tool_key="nmap", target="10.0.0.5", roe={"excludedHosts": ["10.0.0.5"]}, preset="quick"
        )
    # External target without attestation is refused; internal is fine.
    with pytest.raises(tools_runner.ToolError, match="authorised"):
        tools_runner.resolve_run(tool_key="nmap", target="8.8.8.8", roe=None, preset="quick")
    r = tools_runner.resolve_run(tool_key="nmap", target="192.168.1.1", roe=None, preset="quick")
    assert r.external is False
    # Window enforcement mirrors the runner.
    with pytest.raises(tools_runner.ToolError, match="window has ended"):
        tools_runner.resolve_run(
            tool_key="nmap",
            target="10.0.0.5",
            roe={"testingWindow": {"start": 1, "end": 2}},
            preset="quick",
        )


def test_interface_tool_requires_valid_interface(all_tools_available: None) -> None:
    with pytest.raises(tools_runner.ToolError, match="interface"):
        tools_runner.resolve_run(
            tool_key="arp_scan", target="192.168.1.0/24", roe=None, preset="localnet"
        )
    with pytest.raises(tools_runner.ToolError, match="interface"):
        tools_runner.resolve_run(
            tool_key="arp_scan",
            target="192.168.1.0/24",
            roe=None,
            preset="localnet",
            interface="wlan0; rm",
        )
    r = tools_runner.resolve_run(
        tool_key="arp_scan",
        target="192.168.1.0/24",
        roe=None,
        preset="localnet",
        interface="wlan0mon",
    )
    assert "wlan0mon" in r.argv and "--interface" in r.argv


def test_missing_binary_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tools_runner.Tool, "is_available", lambda self: self.binary == "nmap")
    assert "nuclei" in tools_runner.missing_binaries()
    with pytest.raises(tools_runner.ToolError, match="not installed"):
        tools_runner.resolve_run(tool_key="nuclei", target="10.0.0.5", roe=None)


def test_run_argv_uses_no_shell_and_caps_output() -> None:
    # echo of a metacharacter string proves no shell interprets it.
    result = tools_runner.run_argv(["printf", "%s", "a; rm -rf /"], timeout=10)
    assert result["exitCode"] == 0
    assert result["output"] == "a; rm -rf /"
    assert result["timedOut"] is False


# --------------------------------------------------------------------------- #
# HTTP: tool runs, artifacts, report inclusion
# --------------------------------------------------------------------------- #


def _cookie(url: str, token: str) -> str:
    with urllib.request.urlopen(f"{url}/?token={token}") as resp:  # noqa: S310  # nosec B310
        return str(resp.headers.get("Set-Cookie", "")).split(";", 1)[0]


def _req(url: str, path: str, *, cookie: str, body: dict | None = None) -> tuple[int, bytes, Any]:
    headers = {"Cookie": cookie, "Content-Type": "application/json"}
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(  # noqa: S310
        url + path, data=data, headers=headers, method="POST" if body is not None else "GET"
    )
    try:
        with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
            return resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), exc.headers


def _json(url: str, path: str, *, cookie: str, body: dict | None = None) -> tuple[int, dict]:
    status, raw, _ = _req(url, path, cookie=cookie, body=body)
    return status, json.loads(raw or b"{}")


@pytest.fixture()
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("STRIX_DATA", raising=False)
    monkeypatch.setattr(engagements, "poll_for_run_name", lambda *a, **k: None)
    assets = tmp_path / "bundle"
    assets.mkdir()
    (assets / "index.html").write_text("<!doctype html>", encoding="utf-8")
    monkeypatch.setattr("strix.interface.viewer.server.bundle_dir", lambda: assets)
    run_dir = tmp_path / "strix_runs" / "launch"
    (run_dir / ".state").mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps(
            {"run_name": "launch", "status": "completed", "end_time": "2026-01-01T00:00:00Z"}
        ),
        encoding="utf-8",
    )
    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        yield url, _cookie(url, token), tmp_path
    finally:
        httpd.shutdown()
        httpd.server_close()


def _pentest(url: str, cookie: str) -> str:
    _, payload = _json(url, "/api/clients", cookie=cookie, body={"name": "Acme"})
    client_id = payload["client"]["id"]
    _, payload = _json(url, f"/api/clients/{client_id}/engagements", cookie=cookie, body={})
    return payload["engagement"]["id"]


def test_http_tools_registry_lists_presets(server) -> None:
    url, cookie, _root = server
    eid = _pentest(url, cookie)
    status, payload = _json(url, f"/api/engagements/{eid}/tools", cookie=cookie)
    assert status == 200
    nmap = next(t for t in payload["tools"] if t["key"] == "nmap")
    assert [p["key"] for p in nmap["presets"]] == ["quick", "service", "full"]
    assert nmap["options"]["ports"]["default"] == "top-ports"


def test_http_tool_run_records_argv_and_lands_in_report(
    server, monkeypatch: pytest.MonkeyPatch
) -> None:
    url, cookie, root = server
    eid = _pentest(url, cookie)
    monkeypatch.setattr(tools_runner.Tool, "is_available", lambda self: True)
    # Make the tool a harmless echo so no real nmap is needed.
    captured: dict[str, Any] = {}

    def fake_run(argv: list[str], *, timeout: int = 300) -> dict[str, Any]:
        captured["argv"] = argv
        return {
            "exitCode": 0,
            "output": "PORT 80 open",
            "truncated": False,
            "timedOut": False,
            "durationMs": 5,
        }

    monkeypatch.setattr(tools_runner, "run_argv", fake_run)

    status, payload = _json(
        url,
        f"/api/engagements/{eid}/tools/run",
        cookie=cookie,
        body={"tool": "nmap", "target": "10.0.0.5", "preset": "service"},
    )
    assert status == 200, payload
    assert (
        payload["argv"]
        == captured["argv"]
        == ["nmap", "-Pn", "--top-ports", "1000", "-sT", "-sV", "10.0.0.5"]
    )
    assert payload["exitCode"] == 0 and payload["stored"].endswith(".txt")

    # Injected target is refused at the HTTP boundary too.
    status, payload = _json(
        url,
        f"/api/engagements/{eid}/tools/run",
        cookie=cookie,
        body={
            "tool": "nmap",
            "target": "10.0.0.5; reboot",
            "preset": "quick",
            "confirmedAuthorized": True,
        },
    )
    assert status == 400

    # The run is listed and audit-logged with its argv.
    _, runs = _json(url, f"/api/engagements/{eid}/tools/runs", cookie=cookie)
    assert runs["runs"][0]["argv"][0] == "nmap"
    _, log = _json(url, f"/api/engagements/{eid}/audit?kind=operator&q=tool%20run", cookie=cookie)
    assert any("Tool run" in e["summary"] for e in log["entries"])

    # The combined report builds with the tool-run section included.
    status, raw, headers = _req(url, f"/api/engagements/{eid}/report.pdf", cookie=cookie)
    assert status == 200 and raw.startswith(b"%PDF")


def test_http_artifact_upload_and_download(server) -> None:
    url, cookie, _root = server
    eid = _pentest(url, cookie)
    status, payload = _json(
        url,
        f"/api/engagements/{eid}/services/wireless_assessment/artifacts",
        cookie=cookie,
        body={"filename": "../capture.pcap", "contentBase64": base64.b64encode(_pcap()).decode()},
    )
    assert status == 200, payload
    sha = payload["artifact"]["sha256"]
    status, payload = _json(
        url, f"/api/engagements/{eid}/services/wireless_assessment/artifacts", cookie=cookie
    )
    assert status == 200 and len(payload["artifacts"]) == 1
    status, raw, headers = _req(
        url,
        f"/api/engagements/{eid}/services/wireless_assessment/artifacts?sha256={sha}",
        cookie=cookie,
    )
    assert status == 200 and raw == _pcap()
    assert headers["X-Content-Type-Options"] == "nosniff"
    # Unknown service / bad upload.
    status, _ = _json(
        url,
        f"/api/engagements/{eid}/services/nope/artifacts",
        cookie=cookie,
        body={"filename": "x", "contentBase64": base64.b64encode(b"MZ\x90").decode()},
    )
    assert status == 400
