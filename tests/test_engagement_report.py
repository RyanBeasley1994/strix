"""Tests for the combined engagement PDF report."""

from __future__ import annotations

import json
from io import BytesIO
from typing import TYPE_CHECKING

from pypdf import PdfReader

from strix.interface.viewer import clients, engagements
from strix.interface.viewer.report_pdf import generate_engagement_report_pdf


if TYPE_CHECKING:
    from pathlib import Path


def _make_run(base_dir: Path, name: str) -> None:
    run_dir = base_dir / name
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps(
            {
                "run_name": name,
                "targets_info": [{"original": "https://acme.example.com"}],
                "status": "completed",
                "end_time": "2026-01-01T01:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "vulnerabilities.json").write_text(
        json.dumps(
            [
                {
                    "title": "SQL Injection",
                    "severity": "critical",
                    "description": "User input reaches the query.",
                    "endpoint": "/login",
                    "method": "POST",
                    "remediation_steps": ["Use parameterized queries"],
                }
            ]
        ),
        encoding="utf-8",
    )


def _pdf_text(pdf: bytes) -> str:
    return "\n".join(page.extract_text() or "" for page in PdfReader(BytesIO(pdf)).pages)


def test_engagement_report_is_well_formed_pdf(tmp_path: Path) -> None:
    data_root = tmp_path / "data"
    base_dir = data_root / "work" / "strix_runs"
    base_dir.mkdir(parents=True)
    _make_run(base_dir, "run-acme")

    client = clients.create_client(data_root, "Acme Ltd")
    engagement = engagements.create_engagement(data_root, client["id"], "deep_test")
    engagement.setdefault("scanRuns", []).append(
        {
            "service_key": "web_app_pentest",
            "job_id": "j1",
            "run_name": "run-acme",
            "started_at": 1,
            "target_value": "https://acme.example.com",
            "state": "done",
        }
    )
    engagement = engagements.add_hardening_item(
        data_root,
        engagement,
        description="Add a Content-Security-Policy header",
        status="in_progress",
    )

    pdf = generate_engagement_report_pdf(engagement, client, base_dir)
    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 1000

    text = _pdf_text(pdf)
    assert "Acme Ltd" in text
    assert "Deep test" in text
    assert "SQL Injection" in text
    assert "Content-Security-Policy" in text
    # No raw JSON dumped into the document.
    assert '"severity"' not in text


def test_engagement_report_handles_no_scans(tmp_path: Path) -> None:
    data_root = tmp_path / "data"
    base_dir = data_root / "work" / "strix_runs"
    base_dir.mkdir(parents=True)
    client = clients.create_client(data_root, "Empty Co")
    engagement = engagements.create_engagement(data_root, client["id"], "check")
    pdf = generate_engagement_report_pdf(engagement, client, base_dir)
    assert pdf.startswith(b"%PDF-")
    assert "No retest has been run yet." in _pdf_text(pdf)
