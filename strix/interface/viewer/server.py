"""Local HTTP server that serves the viewer SPA and a run's data from disk.

Design notes:
- Uses only the standard library (no new runtime dependency). The workload is
  serving static files plus a handful of JSON reads off disk, so an async stack
  buys nothing here.
- The browser polls the JSON endpoints (~1s) rather than using SSE: a finished
  run stops polling, and short-lived polls survive sleep/network blips without
  server-side connection state, which suits a stdlib ThreadingHTTPServer.
- All reads happen per-request straight from disk, so the same server serves a
  live in-progress run and a finished one identically; the SPA distinguishes
  them via the ``finished`` flag on /api/run.
"""

from __future__ import annotations

import json
import logging
import mimetypes
import os
import re
import secrets
import threading
import time
import uuid
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

from strix.core import manager_handoff, steering
from strix.core.paths import run_record_path
from strix.interface.viewer import (
    audit,
    auth,
    catalog,
    clients,
    contracts,
    engagements,
    settings,
    tools_runner,
)
from strix.interface.viewer.transcript import (
    build_run_state,
    primary_target,
    read_report_markdown,
    read_run_summary,
    read_vulnerabilities,
    severity_counts,
)


if TYPE_CHECKING:
    from collections.abc import Callable


logger = logging.getLogger(__name__)


def bundle_dir() -> Path:
    """Directory holding the committed, prebuilt SPA (index.html + assets)."""
    return Path(__file__).resolve().parent / "static"


def bundle_is_built() -> bool:
    return (bundle_dir() / "index.html").is_file()


def _iter_run_dirs(base_dir: Path) -> list[Path]:
    """Every run directory under ``base_dir``, newest first by record mtime."""
    if not base_dir.is_dir():
        return []
    run_dirs = [child for child in base_dir.iterdir() if run_record_path(child).is_file()]
    run_dirs.sort(key=lambda child: run_record_path(child).stat().st_mtime, reverse=True)
    return run_dirs


def run_list_entry(run_dir: Path) -> dict[str, Any]:
    """Compact summary of a single run for the history list."""
    record = read_run_summary(run_dir)
    return {
        "name": record.get("run_name") or run_dir.name,
        "target": primary_target(record),
        "scan_mode": record.get("scan_mode"),
        "status": record.get("status"),
        "start_time": record.get("start_time"),
        "end_time": record.get("end_time"),
        "finished": bool(record.get("finished")),
        "severity_counts": severity_counts(read_vulnerabilities(run_dir)),
    }


def build_runs_payload(base_dir: Path, *, has_session: bool) -> dict[str, Any]:
    """The /api/runs payload. Gates the run list behind this process's session
    capability, so merely reaching an exposed --host port never leaks it; this
    fork has no cloud account/email-verification gate on top of that.

    The count is always advertised so the UI can show it even while locked.
    """
    run_dirs = _iter_run_dirs(base_dir)
    count = len(run_dirs)
    if not has_session:
        return {"locked": True, "count": count, "runs": []}
    return {"locked": False, "count": count, "runs": [run_list_entry(d) for d in run_dirs]}


def resolve_run_dir(base_dir: Path, run_param: str | None, default_run_dir: Path) -> Path | None:
    """Resolve a ``?run=`` value to a real run directory under ``base_dir``.

    Returns ``default_run_dir`` when no run is requested. Rejects traversal and
    unknown runs (returns None) so the caller can answer 404.
    """
    if not run_param:
        return default_run_dir
    base = base_dir.resolve()
    candidate = (base / run_param).resolve()
    # Only direct children of the runs base that actually hold a run record.
    if candidate.parent != base or not run_record_path(candidate).is_file():
        return None
    return candidate


# Prefix of the cookie carrying the per-process session capability. The bound
# port is appended (``strix_viewer_session_<port>``) because browsers scope
# cookies by host only, never by port: concurrent viewers on 127.0.0.1 would
# otherwise share one cookie slot and clobber each other's session.
SESSION_COOKIE_PREFIX = "strix_viewer_session"

# How long a minted one-time launch token stays redeemable before it is
# treated as expired. Generous enough for a port-forward + browser open to
# complete, short enough that an unused, leaked link closes itself quickly.
LAUNCH_TOKEN_TTL_SECONDS = 120.0


def resolve_data_root(run_dir: Path) -> Path:
    """The shared data root that holds ``clients/``, ``jobs/`` and ``runs/``.

    In the coding-env deployment the viewer runs in the same container as the
    job runner, which keeps its queue at ``$STRIX_DATA/jobs`` and run statuses
    at ``$STRIX_DATA/runs`` while Strix's own run folders live one level deeper
    at ``$STRIX_DATA/work/strix_runs``. So ``run_dir.parent`` (the strix_runs
    directory) is NOT the data root -- it is ``$STRIX_DATA/work``. Getting this
    wrong means job files are written where the runner never looks and scans
    silently never start, so we trust ``STRIX_DATA`` (which the viewer inherits
    in-container) when it is set.

    Standalone ``strix view`` has no runner and no ``STRIX_DATA``; there the data
    root is just the strix_runs directory's parent, keeping client data beside
    the runs. Job launching is a no-op there (nothing consumes the queue).
    """
    env = os.environ.get("STRIX_DATA")
    if env and env.strip():
        return Path(env.strip())
    return run_dir.parent.parent


# JSON request bodies are capped so a caller cannot make a handler buffer an
# arbitrary amount. Routes that carry a file as base64 get the larger cap: the
# signed-agreement upload (10 MB decoded) and report verification (a PDF).
MAX_JSON_BODY = 2 * 1024 * 1024
# Big enough for the largest base64 upload (a 25 MB artifact ~= 34 MB encoded)
# plus envelope; the per-route decoded caps (10 MB agreement, 25 MB artifact)
# are still enforced after decoding.
MAX_UPLOAD_BODY = 40 * 1024 * 1024
_UPLOAD_ROUTE = re.compile(
    r"^/api/clients/[A-Za-z0-9_-]{1,64}/agreement/file$"
    r"|^/api/clients/[A-Za-z0-9_-]{1,64}/contracts/[A-Za-z0-9_-]{1,64}/signed-file$"
    r"|^/api/engagements/[A-Za-z0-9_-]{1,64}/services/[A-Za-z0-9_-]{1,64}/artifacts$"
)


def body_limit(path: str) -> int:
    # The branding logo rides in the JSON body as base64; a 2 MB logo encodes to
    # ~2.7 MB, over MAX_JSON_BODY. Allow the larger envelope here — the decoded
    # 2 MB logo cap is still enforced in settings.py after decoding.
    if path in ("/api/reports/verify", "/api/settings/branding") or _UPLOAD_ROUTE.match(path):
        return MAX_UPLOAD_BODY
    return MAX_JSON_BODY


class _BodyTooLargeError(Exception):
    """The request body exceeds the route's cap."""


class _ViewerState:
    def __init__(
        self,
        run_dir: Path,
        assets_dir: Path,
        steer_handler: Callable[[str, str], bool] | None = None,
        approval_state: Callable[[], dict[str, Any]] | None = None,
        approval_decide: Callable[[str, bool], bool] | None = None,
    ) -> None:
        self.run_dir = run_dir
        self.assets_dir = assets_dir
        # The strix_runs directory that holds the launched run; used to
        # enumerate and resolve other runs for the history list.
        self.base_dir = run_dir.parent
        # The shared data root holding clients/, jobs/ and runs/ (see
        # resolve_data_root): where client/engagement state is persisted and
        # where launched scan jobs are written for the runner to pick up.
        self.data_root = resolve_data_root(run_dir)
        # Set only when the viewer runs inside a live scan process (the TUI
        # launcher), which can deliver a message to a running agent. Absent for
        # standalone ``strix view`` / finished runs, so steering is unavailable.
        self.steer_handler = steer_handler
        self.approval_state = approval_state
        self.approval_decide = approval_decide
        # Unguessable per-process capability. It is minted here, printed/opened
        # for the operator who started the server (see ``authorized_url``), and
        # exchanged for a session cookie only when presented on the initial page
        # load. It is the request-level authorization the review asked for:
        # reachability of the port (e.g. when bound with ``--host``) is not
        # enough to read run data, steer a live scan, trigger a report, or
        # browse history -- the token is never handed to a caller who merely
        # reaches ``/``.
        self.session_token = secrets.token_urlsafe(32)
        # Finalized in ``serve()`` once the port is known (the server binds
        # after this state is constructed); see SESSION_COOKIE_PREFIX.
        self.cookie_name = SESSION_COOKIE_PREFIX
        # Freshly minted, single-use bootstrap tokens (see mint_launch_token):
        # token -> the time.monotonic() it was minted. A caller who already
        # holds the long-lived session_token (same host, e.g. a launcher
        # process) can mint one of these instead of ever putting the
        # long-lived token itself in front of a person, so a leaked link only
        # ever opens the session once and expires quickly if unused.
        self.pending_tokens: dict[str, float] = {}
        self.pending_tokens_lock = threading.Lock()


def _make_handler(state: _ViewerState) -> type[BaseHTTPRequestHandler]:
    class ViewerHandler(BaseHTTPRequestHandler):
        server_version = "StrixViewer/1.0"

        def end_headers(self) -> None:
            # The viewer holds controls that act on a click, so no other page may frame it.
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
            super().end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            logger.debug("viewer %s - %s", self.address_string(), format % args)

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            path = parts.path
            try:
                if path.startswith("/api/"):
                    self._handle_api(path, parse_qs(parts.query))
                else:
                    self._handle_static(path, parse_qs(parts.query))
            except BrokenPipeError:
                # The browser closed the connection mid-response (e.g. it
                # navigated away between polls). Not an error.
                logger.debug("viewer client disconnected during %s", path)
            except Exception:
                # A bad request must never kill the worker thread.
                logger.exception("viewer request failed: %s", path)
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error"})

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            # Exact POST routes dispatched through a table so this method stays
            # flat; everything else (client/engagement/ad-hoc/settings) and 404s
            # are handled by _handle_other_post.
            routes = {
                "/api/event": self._handle_event,
                "/api/auth/otp/start": self._handle_otp_start,
                "/api/auth/otp/verify": self._handle_otp_verify,
                "/api/auth/forget": self._handle_forget,
                "/api/report/send": self._handle_report_send,
                "/api/feedback": self._handle_feedback,
                "/api/agents/steer": self._handle_steer,
                "/api/findings/manager": self._handle_manager_request,
                "/api/run/resume": self._handle_run_resume,
                "/api/approvals/decide": self._handle_approval_decision,
                "/api/launch-token": self._handle_mint_launch_token,
            }
            try:
                routes.get(path, lambda: self._handle_other_post(path))()
            except _BodyTooLargeError:
                self.close_connection = True
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "too_large"})
            except BrokenPipeError:
                logger.debug("viewer client disconnected during POST %s", path)
            except Exception:
                # A bad request must never kill the worker thread.
                logger.exception("viewer request failed: POST %s", path)
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error"})

        def _read_body(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length > body_limit(urlsplit(self.path).path):
                raise _BodyTooLargeError
            raw = self.rfile.read(length) if length > 0 else b""
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return {}
            return body if isinstance(body, dict) else {}

        # Funnel events the viewer is allowed to forward. This handler is the
        # trust boundary: only these event names, with only their known props,
        # ever reach PostHog. Everything else (including any PII) is dropped.
        _EMAIL_EVENTS = frozenset(
            {"email_submitted", "email_verified", "report_sent", "work_email_required"}
        )

        def _handle_event(self) -> None:
            body = self._read_body()
            # Forwarded as anonymous PostHog events that respect the global
            # telemetry opt-out. Never forward the email, code, or report body:
            # only the whitelisted event names and their known props are passed.
            event = body.get("event")
            if event == "cta_clicked":
                from strix.telemetry import posthog

                cta = str(body.get("cta") or "unknown")
                surface = body.get("surface")
                posthog.viewer_cta_clicked(cta, surface=str(surface) if surface else None)
            elif event in self._EMAIL_EVENTS:
                from strix.telemetry import posthog

                purpose = body.get("purpose")
                posthog.viewer_email_event(str(event), purpose=str(purpose) if purpose else None)
            elif event == "agent_steered":
                from strix.telemetry import posthog

                posthog.viewer_agent_steered()
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()

        def _handle_api(self, path: str, query: dict[str, list[str]]) -> None:
            # The cross-run history list (/api/runs) unlocks its entries only for
            # a caller that holds this process's session capability, so merely
            # reaching an exposed --host port never leaks the run list (the
            # payload still advertises the count while locked).
            if path == "/api/runs":
                payload = build_runs_payload(state.base_dir, has_session=self._has_session())
                self._send_json(HTTPStatus.OK, payload)
                return
            if path == "/api/capabilities":
                # Steering is only possible when the viewer shares a live scan's
                # coordinator + event loop (the TUI launcher wires a handler).
                self._send_json(HTTPStatus.OK, {"can_steer": self._can_steer()})
                return
            if path == "/api/auth/status":
                self._handle_auth_status()
                return

            # All remaining GET endpoints expose run metadata or scan output.
            # Require the capability even for the run used to launch the viewer;
            # reachability of an exposed --host port must not grant data access.
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return

            # Client / engagement / catalog / settings endpoints are not
            # run-scoped, so they are dispatched before the ``?run=`` resolution
            # the run endpoints need.
            if path == "/api/catalog" or path.startswith(
                ("/api/clients", "/api/engagements", "/api/settings", "/api/reports")
            ):
                self._handle_services_get(path, query)
                return

            run_values = query.get("run")
            run_param = run_values[0] if run_values else None
            run_dir = resolve_run_dir(state.base_dir, run_param, state.run_dir)
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return
            self._handle_run_endpoint(path, run_dir)

        def _handle_run_endpoint(self, path: str, run_dir: Path) -> None:
            # Run-scoped GET endpoints. (Fork: past runs are local files on this
            # machine, so they need only the session, not an email-verified
            # account -- that is what lets a link open an old scan's dashboard.)
            if path == "/api/run":
                self._send_json(HTTPStatus.OK, read_run_summary(run_dir))
            elif path == "/api/vulnerabilities":
                self._send_json(HTTPStatus.OK, read_vulnerabilities(run_dir))
            elif path == "/api/findings/manager":
                self._send_json(HTTPStatus.OK, {"findings": manager_handoff.states(run_dir)})
            elif path == "/api/report/pdf":
                self._handle_report_download(run_dir)
            elif path == "/api/report":
                self._send_json(HTTPStatus.OK, {"markdown": read_report_markdown(run_dir)})
            elif path == "/api/transcript":
                self._send_json(HTTPStatus.OK, build_run_state(run_dir))
            elif path == "/api/approvals":
                live = (
                    run_dir.resolve() == state.run_dir.resolve()
                    and state.approval_state is not None
                    and state.approval_decide is not None
                    and read_run_summary(run_dir).get("status")
                    not in {"completed", "stopped", "failed", "interrupted"}
                )
                payload = state.approval_state() if live and state.approval_state else {}
                self._send_json(
                    HTTPStatus.OK,
                    {"pending": [], "can_decide": False, **payload},
                )
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})

        def _handle_auth_status(self) -> None:
            # The cached verified email is only disclosed to a caller holding this
            # process's session capability, so a cookie-less client on an exposed
            # --host port cannot read it; everyone else looks unverified.
            # Verification is reported through is_verified() so an expired record
            # is advertised as unverified -- otherwise the SPA would suppress
            # re-verification while history stays locked, stranding the user.
            if not self._has_session():
                self._send_json(HTTPStatus.OK, {"verified": False, "email": None})
                return
            record = auth.read_auth()
            self._send_json(
                HTTPStatus.OK,
                {
                    "verified": auth.is_verified(),
                    "email": record.get("email") if record else None,
                },
            )

        def _handle_otp_start(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            email = str(self._read_body().get("email") or "").strip()
            if not email:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_email"})
                return
            try:
                auth.otp_start(email)
            except auth.RelayError as exc:
                self._send_relay_error(exc)
                return
            self._send_json(HTTPStatus.OK, {"ok": True})

        def _handle_otp_verify(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            body = self._read_body()
            email = str(body.get("email") or "").strip()
            code = str(body.get("code") or "").strip()
            if not email or not code:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_code"})
                return
            try:
                result = auth.otp_verify(email, code)
            except auth.RelayError as exc:
                self._send_relay_error(exc)
                return
            auth.write_auth(
                email=result.get("email") or email,
                token=result["token"],
                verified_at=result.get("expires_at") or "",
            )
            verified_email = result.get("email") or email
            self._send_json(HTTPStatus.OK, {"verified": True, "email": verified_email})

        def _handle_forget(self) -> None:
            # Clearing the cached verification is a state change, so it requires
            # this process's session capability: a cookie-less caller on an
            # exposed --host port must not be able to log the operator out.
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            auth.forget()
            self._send_json(HTTPStatus.OK, {"ok": True})

        def _handle_report_download(self, run_dir: Path) -> None:
            """The run's PDF report, built here and handed straight to the browser: nothing is emailed
            and no verification is needed, so it works offline and stays on this machine."""
            from strix.interface.viewer.report_pdf import generate_report_pdf

            summary = read_run_summary(run_dir)
            run_name = re.sub(r"[^\w.-]+", "-", str(summary.get("run_name") or run_dir.name))
            content = generate_report_pdf(run_dir, state.data_root)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(content)))
            self.send_header(
                "Content-Disposition", f'attachment; filename="strix-report-{run_name}.pdf"'
            )
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def _handle_report_send(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            record = auth.read_auth()
            if record is None:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unverified"})
                return
            run_param = str(self._read_body().get("run") or "") or None
            run_dir = resolve_run_dir(state.base_dir, run_param, state.run_dir)
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return

            summary = read_run_summary(run_dir)
            # Emailing only makes sense for a completed run; a live scan would
            # send a partial report. The UI hides the entry point, but fail
            # closed here too so the endpoint can't be driven mid-scan.
            if not summary.get("finished", False):
                self._send_json(HTTPStatus.CONFLICT, {"error": "run_not_finished"})
                return

            from strix.interface.viewer.report_pdf import build_encrypted_report

            pdf_bytes, password, filename = build_encrypted_report(run_dir)
            run_name = str(summary.get("run_name") or run_dir.name)
            target = primary_target(summary) or "unknown target"
            try:
                # The password is intentionally NOT passed here; only the
                # encrypted PDF bytes reach the relay.
                auth.report_send(record["token"], pdf_bytes, filename, run_name, target)
            except auth.RelayError as exc:
                self._send_relay_error(exc)
                return
            # The password is returned only to a session-authorized browser.
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "password": password, "filename": filename},
            )

        # Cap on a feedback message so a runaway client cannot flood the relay.
        _FEEDBACK_MESSAGE_MAX = 5000

        def _handle_feedback(self) -> None:
            # Requires this process's session capability, like the other POSTs,
            # so an exposed --host port can't be used to spam the relay.
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            body = self._read_body()
            email = str(body.get("email") or "").strip()
            message = str(body.get("message") or "").strip()
            if not email:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_email"})
                return
            if not message:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_message"})
                return
            message = message[: self._FEEDBACK_MESSAGE_MAX]
            try:
                auth.feedback_submit(email, message)
            except auth.RelayError as exc:
                self._send_relay_error(exc)
                return
            # Server-authoritative: fire only after a successful relay (respects
            # the telemetry opt-out; no message/email content is sent).
            from strix.telemetry import posthog

            posthog.viewer_feedback_submitted()
            self._send_json(HTTPStatus.OK, {"ok": True})

        # Cap on a steering message so a runaway client cannot flood the agent.
        _STEER_MESSAGE_MAX = 4000

        def _handle_approval_decision(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            if state.approval_decide is None:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "approvals_unavailable"})
                return
            body = self._read_body()
            approval_id, approved = body.get("approval_id"), body.get("approved")
            if (
                not isinstance(approval_id, str)
                or not approval_id.strip()
                or not isinstance(approved, bool)
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_decision"})
                return
            if body.get("run") not in (None, state.run_dir.name) or read_run_summary(
                state.run_dir
            ).get("status") in {"completed", "stopped", "failed", "interrupted"}:
                self._send_json(HTTPStatus.CONFLICT, {"error": "approvals_unavailable"})
                return
            if not state.approval_decide(approval_id, approved):
                self._send_json(
                    HTTPStatus.CONFLICT, {"error": "approval_already_settled_or_unknown"}
                )
                return
            self._send_json(HTTPStatus.OK, {"ok": True})

        def _handle_mint_launch_token(self) -> None:
            """Mints a one-time bootstrap token for a trusted local launcher.

            Authenticated by the process's own long-lived session_token, carried
            in a header rather than the query string so it never lands in an
            access log. A launcher (e.g. a desktop app on the same host) that
            already holds that long-lived token from wherever it was recorded
            calls this each time it wants to open the dashboard, so what it
            actually hands to a browser is single-use and short-lived instead
            of the long-lived secret itself.
            """
            supplied = self.headers.get("X-Viewer-Launch-Key", "")
            if not supplied or not secrets.compare_digest(supplied, state.session_token):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            token = _mint_launch_token(state)
            self._send_json(HTTPStatus.OK, {"token": token, "expires_in": LAUNCH_TOKEN_TTL_SECONDS})

        # ----------------------------------------------------------------- #
        # Clients / engagements / catalog (the pentest-as-a-service workflow)
        # ----------------------------------------------------------------- #

        def _handle_services_get(self, path: str, query: dict[str, list[str]]) -> None:
            data_root = state.data_root
            parts = [p for p in path.split("/") if p]  # ["api", ...]
            if path == "/api/settings/logo":
                self._serve_logo(data_root)
                return
            # Exact, non-parametric routes, dispatched through a table so this
            # method stays flat.
            exact = {
                "/api/catalog": catalog.catalog_payload,
                "/api/settings/model": lambda: settings.model_config_public(data_root),
                "/api/settings/branding": lambda: settings.branding_public(data_root),
                "/api/reports/public-key": lambda: {
                    "publicKey": settings.public_key_pem(data_root)
                },
                "/api/clients": lambda: {
                    "clients": [
                        engagements.client_summary(
                            data_root,
                            state.base_dir,
                            c,
                            audit.last_activity(data_root, c["id"]),
                        )
                        for c in clients.list_clients(data_root)
                    ]
                },
            }
            handler = exact.get(path)
            if handler is not None:
                self._send_json(HTTPStatus.OK, handler())
            elif len(parts) == 3 and parts[1] == "clients":  # /api/clients/<id>
                self._send_client(data_root, parts[2])
            elif parts[1:2] == ["clients"] and parts[3:] == ["agreement", "file"]:
                self._serve_agreement_file(data_root, parts[2])
            elif (
                parts[1:2] == ["clients"]
                and len(parts) == 6
                and parts[3] == "contracts"
                and parts[5] in ("draft.pdf", "signed.pdf")
            ):
                self._serve_contract_pdf(data_root, parts[2], parts[4], signed=parts[5] == "signed.pdf")
            elif len(parts) >= 3 and parts[1] == "engagements":
                self._engagement_get(data_root, parts, query)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})

        def _serve_logo(self, data_root: Path) -> None:
            logo = settings.logo_path(data_root)
            if not logo.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "no_logo"})
                return
            content = logo.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def _serve_agreement_file(self, data_root: Path, client_id: str) -> None:
            if clients.get_client(data_root, client_id) is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown client"})
                return
            found = clients.agreement_file_path(data_root, client_id)
            if found is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "no agreement file"})
                return
            path, entry = found
            content = path.read_bytes()
            name = str(entry.get("filename") or path.name)
            ascii_name = re.sub(r"[^\w. -]+", "_", name).strip() or path.name
            self.send_response(HTTPStatus.OK)
            content_type = str(entry.get("contentType") or "application/octet-stream")
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header(
                "Content-Disposition",
                f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name)}",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def _serve_contract_pdf(
            self, data_root: Path, client_id: str, contract_id: str, *, signed: bool
        ) -> None:
            contract = contracts.get_contract(data_root, client_id, contract_id)
            if contract is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown contract"})
                return
            if signed:
                path = contracts.signed_pdf_path(data_root, client_id, contract_id)
                if not path.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "no signed pdf"})
                    return
                content = path.read_bytes()
                name = f"contract-signed-v{contract.get('version', 1)}.pdf"
            else:
                from strix.interface.viewer.contract_pdf import generate_contract_pdf

                content = generate_contract_pdf(contract, data_root)
                name = f"contract-draft-v{contract.get('version', 1)}.pdf"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def _engagement_get(
            self, data_root: Path, parts: list[str], query: dict[str, list[str]]
        ) -> None:
            # /api/engagements/<id>[/report.pdf|/findings|/audit|/audit.csv|/tools
            #   |/tools/runs|/services/<key>/artifacts]
            engagement_id = parts[2]
            tail = parts[3:]
            if not tail:
                self._send_engagement(data_root, engagement_id)
                return
            # /api/engagements/<id>/tools needs no engagement load (static registry).
            if tail == ["tools"]:
                self._send_json(HTTPStatus.OK, {"tools": tools_runner.registry_public()})
                return
            engagement = engagements.find_engagement(data_root, engagement_id)
            if engagement is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown engagement"})
                return
            engagement = engagements.refresh_scan_runs(data_root, engagement)
            if tail == ["report.pdf"]:
                self._handle_engagement_report(data_root, engagement, query)
            elif tail == ["findings"]:
                self._send_json(
                    HTTPStatus.OK,
                    {"findings": engagements.engagement_findings(engagement, state.base_dir)},
                )
            elif tail == ["coverage"]:
                self._send_json(
                    HTTPStatus.OK,
                    engagements.engagement_coverage(engagement, state.base_dir),
                )
            elif tail == ["tools", "runs"]:
                self._send_json(
                    HTTPStatus.OK,
                    {"runs": engagements.list_tool_runs(data_root, engagement_id)},
                )
            elif len(tail) == 3 and tail[0] == "services" and tail[2] == "artifacts":
                self._handle_artifacts_get(data_root, engagement, tail[1], query)
            elif tail in (["audit"], ["audit.csv"]):
                self._send_audit(data_root, engagement, query, as_csv=tail == ["audit.csv"])
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})

        def _handle_artifacts_get(
            self,
            data_root: Path,
            engagement: dict[str, Any],
            service_key: str,
            query: dict[str, list[str]],
        ) -> None:
            if catalog.service(service_key) is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown service"})
                return
            sha = (query.get("sha256") or [""])[0]
            if not sha:
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "artifacts": engagements.list_artifacts(
                            data_root, engagement["id"], service_key
                        )
                    },
                )
                return
            found = engagements.artifact_file(data_root, engagement["id"], service_key, sha)
            if found is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown artifact"})
                return
            path, entry = found
            content = path.read_bytes()
            name = str(entry.get("filename") or path.name)
            ascii_name = re.sub(r"[^\w. -]+", "_", name).strip() or path.name
            self.send_response(HTTPStatus.OK)
            self.send_header(
                "Content-Type", str(entry.get("contentType") or "application/octet-stream")
            )
            self.send_header("Content-Length", str(len(content)))
            self.send_header(
                "Content-Disposition",
                f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name)}",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def _send_audit(
            self,
            data_root: Path,
            engagement: dict[str, Any],
            query: dict[str, list[str]],
            *,
            as_csv: bool,
        ) -> None:
            try:
                params = audit.parse_query(query)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            entries, chain_valid = audit.collect(data_root, state.base_dir, engagement)
            matching = audit.filter_entries(entries, params["kind"], params["q"])
            if as_csv:
                body = audit.to_csv(matching).encode("utf-8")
                safe = re.sub(r"[^\w.-]+", "-", str(engagement["id"]))
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Disposition", f'attachment; filename="audit-{safe}.csv"')
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Audit-Chain-Valid", "true" if chain_valid else "false")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            page, size = params["page"], params["page_size"]
            start = (page - 1) * size
            self._send_json(
                HTTPStatus.OK,
                {
                    "entries": matching[start : start + size],
                    "total": len(matching),
                    "page": page,
                    "pageSize": size,
                    "chainValid": chain_valid,
                },
            )

        def _send_client(self, data_root: Path, client_id: str) -> None:
            client = clients.get_client(data_root, client_id)
            if client is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown client"})
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "client": client,
                    "agreement": clients.read_agreement(data_root, client_id),
                    "agreementFile": clients.public_agreement_file(
                        clients.current_agreement_file(data_root, client_id)
                    ),
                    "contracts": contracts.list_contracts(data_root, client_id),
                    "engagements": engagements.list_engagements(data_root, client_id),
                    "runs": engagements.runs_for_client(data_root, client_id),
                },
            )

        def _send_engagement(self, data_root: Path, engagement_id: str) -> None:
            engagement = engagements.find_engagement(data_root, engagement_id)
            if engagement is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown engagement"})
                return
            engagement = engagements.refresh_scan_runs(data_root, engagement)
            client = clients.get_client(data_root, engagement["clientId"])
            # Every engagement exposes the whole catalog; package is a label only.
            services = [svc.to_dict() for svc in catalog.engagement_services()]
            self._send_json(
                HTTPStatus.OK,
                {"engagement": engagement, "client": client, "services": services},
            )

        def _handle_engagement_report(
            self, data_root: Path, engagement: dict[str, Any], query: dict[str, list[str]]
        ) -> None:
            job_ids = [j for j in query.get("job", []) if j]
            try:
                scans = engagements.select_scans(engagement, job_ids) if job_ids else None
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            include_hardening = (query.get("hardening") or ["1"])[0] != "0"
            client = clients.get_client(data_root, engagement["clientId"]) or {}
            from strix.interface.viewer.report_pdf import generate_engagement_report_pdf

            content = generate_engagement_report_pdf(
                engagement,
                client,
                state.base_dir,
                state.data_root,
                scans=scans,
                include_hardening=include_hardening,
            )
            audit.record(
                data_root,
                engagement,
                "Report exported",
                detail={
                    "jobs": job_ids or "all",
                    "hardening": include_hardening,
                },
            )
            safe = re.sub(r"[^\w.-]+", "-", str(client.get("name") or "client"))
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(content)))
            self.send_header(
                "Content-Disposition", f'attachment; filename="engagement-report-{safe}.pdf"'
            )
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def _handle_other_post(self, path: str) -> None:
            if path.startswith("/api/reports/"):
                self._handle_reports_post(path)
                return
            if path in ("/api/settings/model", "/api/settings/branding"):
                self._handle_settings_post(path)
                return
            if (
                path in ("/api/scans/adhoc", "/api/demo/setup")
                or path.startswith(("/api/clients", "/api/engagements"))
            ):
                self._handle_services_post(path)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})

        def _handle_services_post(self, path: str) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            data_root = state.data_root
            parts = [p for p in path.split("/") if p]
            body = self._read_body()
            try:
                self._dispatch_services_post(data_root, path, parts, body)
            except (clients.AgreementError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

        def _dispatch_services_post(
            self, data_root: Path, path: str, parts: list[str], body: dict[str, Any]
        ) -> None:
            # /api/scans/adhoc
            if path == "/api/scans/adhoc":
                self._start_adhoc(data_root, body)
                return
            # /api/demo/setup -- create (or reuse) the Juice Shop demo client+pentest
            if path == "/api/demo/setup":
                self._send_json(HTTPStatus.OK, engagements.setup_demo(data_root))
                return
            # /api/clients
            if path == "/api/clients":
                record = clients.create_client(data_root, str(body.get("name") or ""))
                self._send_json(HTTPStatus.OK, {"client": record})
                return
            # /api/clients/<id>/...
            if len(parts) >= 3 and parts[1] == "clients":
                self._client_action(data_root, parts[2], parts[3:], body)
                return
            # /api/engagements/<id>/...
            if len(parts) >= 4 and parts[1] == "engagements":
                self._engagement_action(data_root, parts[2], parts[3:], body)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})

        def _client_action(
            self, data_root: Path, client_id: str, action: list[str], body: dict[str, Any]
        ) -> None:
            if clients.get_client(data_root, client_id) is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown client"})
                return
            if action == ["agreement"]:
                if body.get("clear") is True:
                    clients.clear_agreement(data_root, client_id)
                    audit.record_for_client(data_root, client_id, "Scope cleared")
                    self._send_json(HTTPStatus.OK, {"ok": True, "agreement": None})
                    return
                agreement = clients.save_agreement(data_root, client_id, body)
                audit.record_for_client(
                    data_root,
                    client_id,
                    "Scope changed",
                    detail={k: v for k, v in agreement.items() if k != "updatedAt"},
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "agreement": agreement})
                return
            if action == ["agreement", "file"]:
                meta = clients.save_agreement_file(
                    data_root, client_id, body.get("filename"), body.get("contentBase64")
                )
                audit.record_for_client(
                    data_root,
                    client_id,
                    f"Signed agreement uploaded: {meta['filename']}",
                    detail={"size": meta["size"], "sha256": meta["sha256"]},
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "agreementFile": meta})
                return
            if action == ["internal"]:
                internal = body.get("internal") is True
                clients.set_internal(data_root, client_id, internal)
                audit.record_for_client(
                    data_root,
                    client_id,
                    "Marked as internal (own infrastructure); contract not required"
                    if internal
                    else "Internal flag cleared; a signed contract is required again",
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "internal": internal})
                return
            if action and action[0] == "contracts":
                self._contract_action(data_root, client_id, action[1:], body)
                return
            if action == ["engagements"]:
                record = engagements.create_engagement(
                    data_root,
                    client_id,
                    str(body.get("package") or "") or None,
                    name=body.get("name"),
                )
                audit.record(
                    data_root,
                    record,
                    f"Pentest created: {record['name']}",
                    detail={"roe": record.get("roe")},
                )
                self._send_json(HTTPStatus.OK, {"engagement": record})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})

        def _contract_action(
            self, data_root: Path, client_id: str, rest: list[str], body: dict[str, Any]
        ) -> None:
            # POST /api/clients/<id>/contracts              -> create (draft v1)
            #      .../contracts/<cid>                      -> edit a draft in place
            #      .../contracts/<cid>/version              -> new draft version
            #      .../contracts/<cid>/status   {status}    -> draft|sent|expired
            #      .../contracts/<cid>/signed-file {...}    -> upload signed PDF, sign
            try:
                if not rest:
                    record = contracts.create_contract(data_root, client_id, body)
                    audit.record_for_client(
                        data_root, client_id, f"Contract drafted (v{record['version']})"
                    )
                elif len(rest) == 1:
                    record = contracts.update_draft(data_root, client_id, rest[0], body)
                    audit.record_for_client(
                        data_root, client_id, f"Contract draft edited (v{record['version']})"
                    )
                elif rest[1] == "version":
                    record = contracts.new_version(data_root, client_id, rest[0], body)
                    audit.record_for_client(
                        data_root, client_id, f"Contract new version (v{record['version']})"
                    )
                elif rest[1] == "status":
                    record = contracts.set_status(
                        data_root, client_id, rest[0], str(body.get("status") or "")
                    )
                    audit.record_for_client(
                        data_root, client_id, f"Contract marked {record['status']} (v{record['version']})"
                    )
                elif rest[1] == "signed-file":
                    record = contracts.save_signed_pdf(
                        data_root, client_id, rest[0], body.get("contentBase64")
                    )
                    audit.record_for_client(
                        data_root, client_id, f"Signed contract uploaded (v{record['version']})"
                    )
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})
                    return
            except contracts.ContractError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"contract": record})

        def _engagement_action(
            self, data_root: Path, engagement_id: str, action: list[str], body: dict[str, Any]
        ) -> None:
            engagement = engagements.find_engagement(data_root, engagement_id)
            if engagement is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown engagement"})
                return
            verb = action[0] if action else ""
            before: set[Any] | None = None
            if verb == "checklist":
                updated = engagements.update_checklist_item(
                    data_root,
                    engagement,
                    service_key=str(body.get("service_key") or ""),
                    index=int(body.get("index", -1)),
                    status=body.get("status"),
                    note=body.get("note"),
                )
            elif verb == "hardening":
                before = {i.get("id") for i in engagement.get("hardeningItems", [])}
                if body.get("op") == "update":
                    updated = engagements.update_hardening_item(
                        data_root,
                        engagement,
                        item_id=str(body.get("id") or ""),
                        description=body.get("description"),
                        finding_id=body.get("findingId"),
                        status=body.get("status"),
                        note=body.get("note"),
                    )
                else:
                    updated = engagements.add_hardening_item(
                        data_root,
                        engagement,
                        description=str(body.get("description") or ""),
                        finding_id=body.get("findingId"),
                        status=str(body.get("status") or "not_started"),
                        note=str(body.get("note") or ""),
                    )
            elif action == ["services", "review"]:
                updated = engagements.set_review(
                    data_root,
                    engagement,
                    service_key=str(body.get("service_key") or ""),
                    reviewed=body.get("reviewed"),
                    note=body.get("note"),
                )
            elif action == ["services", "start"]:
                updated = engagements.start_service(
                    data_root,
                    engagement,
                    str(body.get("service_key") or ""),
                    target_value=str(body.get("target") or ""),
                    mode=body.get("mode"),
                    budget=body.get("budget"),
                    minutes=body.get("minutes"),
                    confirmed_owner=body.get("confirmedOwner") is True,
                    confirmed_authorized=body.get("confirmedAuthorized") is True,
                    accounts=body.get("accounts"),
                    scheduled_for=body.get("scheduledFor"),
                )
            elif len(action) == 3 and action[0] == "services" and action[2] == "artifacts":
                self._handle_artifact_upload(data_root, engagement, action[1], body)
                return
            elif action == ["tools", "run"]:
                self._handle_tool_run(data_root, engagement, body)
                return
            elif verb == "retest":
                updated = self._run_retest(data_root, engagement, body)
            elif verb == "roe":
                # Explicitly re-apply the client's current agreement.
                updated = engagements.refresh_roe(data_root, engagement)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})
                return
            self._audit_engagement_action(data_root, updated, action, body, before)
            updated = engagements.refresh_scan_runs(data_root, updated)
            self._send_json(HTTPStatus.OK, {"engagement": updated})

        def _audit_engagement_action(
            self,
            data_root: Path,
            engagement: dict[str, Any],
            action: list[str],
            body: dict[str, Any],
            hardening_before: set[Any] | None,
        ) -> None:
            """One operator audit line for a successful pentest mutation."""
            verb = action[0] if action else ""
            service_key = str(body.get("service_key") or "") or None
            if verb in ("retest", "services") and action != ["services", "review"]:
                scan = engagement.get("scanRuns", [])[-1]
                kind = "Retest" if verb == "retest" else "Scan"
                audit.record(
                    data_root,
                    engagement,
                    f"{kind} launched: {scan.get('service_key')} "
                    f"against {scan.get('target_value')}",
                    detail={
                        "jobId": scan.get("job_id"),
                        "target": scan.get("target_value"),
                        "mode": body.get("mode"),
                        "budget": body.get("budget"),
                        "minutes": body.get("minutes"),
                        # The operator's real-world authorization attestation for
                        # a connector/on-site service, recorded with the launch.
                        "confirmedAuthorized": body.get("confirmedAuthorized") is True,
                        # Which signed contract version authorised this scan.
                        "contractVersion": scan.get("contractVersion"),
                    },
                    service_key=scan.get("service_key"),
                )
            elif action == ["services", "review"]:
                reviewed = body.get("reviewed") is True
                audit.record(
                    data_root,
                    engagement,
                    f"Service {'reviewed' if reviewed else 'review cleared'}: {service_key}",
                    detail={"note": body.get("note") or ""},
                    service_key=service_key,
                )
            elif verb == "hardening":
                items = engagement.get("hardeningItems", [])
                added = [i for i in items if i.get("id") not in (hardening_before or set())]
                item = (
                    added[0]
                    if added
                    else next((i for i in items if i.get("id") == body.get("id")), {})
                )
                audit.record(
                    data_root,
                    engagement,
                    f"Fix {'added' if added else 'changed'}: {item.get('description', '')}",
                    detail={
                        "id": item.get("id"),
                        "status": item.get("status"),
                        "findingId": item.get("findingId"),
                    },
                )
            elif verb == "checklist":
                audit.record(
                    data_root,
                    engagement,
                    f"Checklist item updated: {service_key} #{body.get('index')}",
                    detail={"status": body.get("status"), "note": body.get("note")},
                    service_key=service_key,
                )
            elif verb == "roe":
                audit.record(
                    data_root, engagement, "Scope re-applied", detail={"roe": engagement.get("roe")}
                )

        def _run_retest(
            self, data_root: Path, engagement: dict[str, Any], body: dict[str, Any]
        ) -> dict[str, Any]:
            """Re-run one service against the target it was last scanned with."""
            service_key = str(body.get("service_key") or "")
            prior = next(
                (
                    s
                    for s in reversed(engagement.get("scanRuns", []))
                    if s.get("service_key") == service_key and s.get("target_value")
                ),
                None,
            )
            target = body.get("target") or (prior or {}).get("target_value")
            if not target:
                raise ValueError("no earlier scan to retest; start the service first")
            return engagements.start_service(
                data_root,
                engagement,
                service_key,
                target_value=str(target),
                mode=body.get("mode"),
                budget=body.get("budget"),
                minutes=body.get("minutes"),
                confirmed_owner=body.get("confirmedOwner") is True,
                confirmed_authorized=body.get("confirmedAuthorized") is True,
                retest=True,
            )

        def _handle_artifact_upload(
            self,
            data_root: Path,
            engagement: dict[str, Any],
            service_key: str,
            body: dict[str, Any],
        ) -> None:
            meta = engagements.save_artifact(
                data_root,
                engagement,
                service_key,
                body.get("filename"),
                body.get("contentBase64"),
            )
            audit.record(
                data_root,
                engagement,
                f"Artifact uploaded for {service_key}: {meta['filename']}",
                detail={"size": meta["size"], "sha256": meta["sha256"]},
                service_key=service_key,
            )
            self._send_json(HTTPStatus.OK, {"ok": True, "artifact": meta})

        def _handle_tool_run(
            self, data_root: Path, engagement: dict[str, Any], body: dict[str, Any]
        ) -> None:
            """Run one allow-listed tool inside a pentest and record it.

            Scope and authorization come from the pentest's RoE snapshot; the
            resolved argv (never a shell string) is audit-logged and the full
            output is stored as a tool-run artifact on the pentest.
            """
            try:
                resolved = tools_runner.resolve_run(
                    tool_key=body.get("tool"),
                    target=body.get("target"),
                    roe=engagement.get("roe"),
                    preset=body.get("preset"),
                    options=body.get("options") if isinstance(body.get("options"), dict) else None,
                    interface=body.get("interface"),
                    confirmed_authorized=body.get("confirmedAuthorized") is True,
                )
            except tools_runner.ToolError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            result = tools_runner.run_argv(
                resolved.argv, timeout=int(body.get("timeout") or tools_runner.DEFAULT_TIMEOUT)
            )
            run_id = uuid.uuid4().hex[:16]
            entry = {
                "runId": run_id,
                "tool": resolved.tool.key,
                "label": resolved.tool.label,
                "target": resolved.target,
                "preset": resolved.preset,
                "options": resolved.options,
                "argv": resolved.argv,
                "exitCode": result["exitCode"],
                "timedOut": result["timedOut"],
                "truncated": result["truncated"],
                "durationMs": result["durationMs"],
                "ranAt": int(time.time()),
                "actor": "operator",
            }
            # Full output stored as the pentest artifact; a truncated copy is
            # returned to the caller and kept in the run record for listing.
            stored_dir = engagements.tool_runs_dir(data_root, engagement["id"])
            stored_dir.mkdir(parents=True, exist_ok=True)
            output_name = f"{run_id}.txt"
            (stored_dir / output_name).write_text(result["output"], encoding="utf-8")
            entry["outputFile"] = output_name
            entry["output"] = result["output"]
            engagements.record_tool_run(data_root, engagement["id"], entry)
            audit.record(
                data_root,
                engagement,
                f"Tool run: {resolved.tool.key} {resolved.target or ''}".strip(),
                detail={
                    "runId": run_id,
                    "argv": resolved.argv,
                    "exitCode": result["exitCode"],
                    "timedOut": result["timedOut"],
                    "preset": resolved.preset,
                },
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "runId": run_id,
                    "argv": resolved.argv,
                    "exitCode": result["exitCode"],
                    "output": result["output"],
                    "truncated": result["truncated"],
                    "timedOut": result["timedOut"],
                    "stored": output_name,
                },
            )

        def _handle_settings_post(self, path: str) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            body = self._read_body()
            try:
                if path == "/api/settings/model":
                    public = settings.save_model_config(state.data_root, body)
                else:
                    public = settings.save_branding(state.data_root, body)
            except settings.SettingsError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, **public})

        def _handle_reports_post(self, path: str) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            if path != "/api/reports/verify":
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})
                return
            body = self._read_body()
            # Verify either a {hash, signature} pair (the values printed on the
            # report) or a re-uploaded PDF (base64), whose embedded detached
            # signature is extracted and checked.
            pdf_b64 = body.get("pdfBase64")
            if isinstance(pdf_b64, str) and pdf_b64.strip():
                import base64

                from strix.interface.viewer.report_pdf import verify_report_pdf

                try:
                    raw = base64.b64decode(pdf_b64.split(",", 1)[-1], validate=True)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_pdf"})
                    return
                self._send_json(HTTPStatus.OK, {"valid": verify_report_pdf(state.data_root, raw)})
                return
            hash_hex = str(body.get("hash") or "")
            signature = str(body.get("signature") or "")
            if not hash_hex or not signature:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "nothing_to_verify"})
                return
            valid = settings.verify_signature(state.data_root, hash_hex, signature)
            self._send_json(HTTPStatus.OK, {"valid": valid})

        def _start_adhoc(self, data_root: Path, body: dict[str, Any]) -> None:
            engagement = None
            if body.get("engagement_id"):
                engagement = engagements.find_engagement(data_root, str(body["engagement_id"]))
                if engagement is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown engagement"})
                    return
            result = engagements.start_adhoc_scan(
                data_root,
                target_kind=str(body.get("target_kind") or "url"),
                target_value=str(body.get("target") or ""),
                instruction=str(body.get("instruction") or ""),
                mode=str(body.get("mode") or "standard"),
                budget=body.get("budget"),
                minutes=body.get("minutes"),
                confirmed_owner=body.get("confirmedOwner") is True,
                client_id=(str(body["clientId"]) if body.get("clientId") else None),
                engagement=engagement,
                accounts=body.get("accounts"),
                scheduled_for=body.get("scheduledFor"),
            )
            if engagement is not None:
                scan = engagement["scanRuns"][-1]
                audit.record(
                    data_root,
                    engagement,
                    f"Ask launched: {scan.get('title')}",
                    detail={
                        "jobId": scan.get("job_id"),
                        "target": scan.get("target_value"),
                        "instruction": scan.get("instruction"),
                        "mode": body.get("mode") or "standard",
                    },
                    service_key=engagements.ASK_SERVICE_KEY,
                )
            self._send_json(HTTPStatus.OK, result)

        # A whole finding (description, impact, PoC, fix) goes to the manager, so more than a steering note.
        _MANAGER_MESSAGE_MAX = 20000

        def _handle_run_resume(self) -> None:
            """Asks for a finished run to be resumed and searched deeper: an instruction, plus optionally a
            deeper scan mode and bigger caps. Left for whatever launched the run to pick up, like a message
            sent to a finished run (see steering.request_resume)."""
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            body = self._read_body()
            run_param = body.get("run")
            run_dir = resolve_run_dir(
                state.base_dir,
                run_param if isinstance(run_param, str) and run_param else None,
                state.run_dir,
            )
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return
            if not read_run_summary(run_dir).get("finished", False):
                # A live scan is steered with a message instead; resuming one that is still running makes no sense.
                self._send_json(HTTPStatus.CONFLICT, {"error": "run_not_finished"})
                return
            message = body.get("message")
            if not isinstance(message, str) or not message.strip():
                message = (
                    "Resume this scan and search deeper. Re-check the areas already covered for what was "
                    "missed, follow up every lead and partial finding, chain what was found into real impact, "
                    "and look at the parts of the target not yet explored."
                )
            if len(message) > self._STEER_MESSAGE_MAX:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_message"})
                return
            steering.request_resume(run_dir, message.strip(), body)
            self._send_json(HTTPStatus.OK, {"ok": True, "resumeRequested": True})

        def _handle_manager_request(self) -> None:
            """Leaves a finding for Tendril to hand to the project manager (see manager_handoff)."""
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            body = self._read_body()
            finding_id, title, message = (
                body.get("finding_id"),
                body.get("title"),
                body.get("message"),
            )
            if not manager_handoff.valid_finding_id(finding_id):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_finding_id"})
                return
            if (
                not isinstance(message, str)
                or not message.strip()
                or len(message) > self._MANAGER_MESSAGE_MAX
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_message"})
                return
            run_dir = self._body_run_dir(body)
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return
            record = manager_handoff.request(
                run_dir, str(finding_id), title if isinstance(title, str) else "", message
            )
            self._audit_run_action(
                run_dir, f"Finding sent to manager: {finding_id}", {"title": title}
            )
            self._send_json(HTTPStatus.OK, {"ok": True, "status": record["status"]})

        def _body_run_dir(self, body: dict[str, Any]) -> Path | None:
            """The run a POST acts on: its validated ``run`` name, else the launched run.

            Absent (missing or null) means the launched run. Anything else must
            name a real run under the runs base; an unknown or invalid name is
            None (the caller answers 404) and never falls back to the launched run.
            """
            run_param = body.get("run")
            if run_param is None:
                return state.run_dir
            if not isinstance(run_param, str) or not run_param:
                return None
            return resolve_run_dir(state.base_dir, run_param, state.run_dir)

        def _audit_run_action(self, run_dir: Path, summary: str, detail: Any) -> None:
            """Record an operator action on a run in its pentest's audit log, if any."""
            engagement = engagements.find_engagement_by_run(state.data_root, run_dir.name)
            if engagement is None:
                return
            scan = next(
                (s for s in engagement.get("scanRuns", []) if s.get("run_name") == run_dir.name),
                {},
            )
            audit.record(
                state.data_root,
                engagement,
                summary,
                detail=detail,
                run_name=run_dir.name,
                service_key=scan.get("service_key"),
            )

        def _can_steer(self) -> bool:
            """Every viewer can take a message now: in-process delivers it directly, a standalone
            viewer of a live run queues it in the run's steering inbox, and a standalone viewer of a
            finished run leaves a resume request for whatever launched the run to pick up."""
            return True

        def _handle_steer(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            body = self._read_body()
            agent_id = body.get("agent_id")
            message = body.get("message")
            if not isinstance(agent_id, str) or not agent_id.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_agent_id"})
                return
            if (
                not isinstance(message, str)
                or not message.strip()
                or len(message) > self._STEER_MESSAGE_MAX
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_message"})
                return
            run_dir = self._body_run_dir(body)
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return
            self._audit_run_action(
                run_dir, f"Agent steered: {agent_id.strip()}", {"message": message}
            )
            launched = run_dir.resolve() == state.run_dir.resolve()
            # The in-process handler only reaches the launched run's agents; any
            # other run goes through its own file-based inbox / resume request.
            if state.steer_handler is None or not launched:
                if read_run_summary(run_dir).get("finished", True):
                    steering.request_resume(run_dir, message)
                    self._send_json(HTTPStatus.OK, {"ok": True, "resumeRequested": True})
                else:
                    steering.enqueue(run_dir, agent_id.strip(), message)
                    self._send_json(HTTPStatus.OK, {"ok": True, "queued": True})
                return
            delivered = state.steer_handler(agent_id, message)
            if delivered:
                self._send_json(HTTPStatus.OK, {"ok": True})
            else:
                self._send_json(HTTPStatus.OK, {"ok": False, "error": "not_delivered"})

        def _send_relay_error(self, exc: auth.RelayError) -> None:
            status_by_code = {
                "rate_limited": HTTPStatus.TOO_MANY_REQUESTS,
                "invalid_email": HTTPStatus.BAD_REQUEST,
                "invalid_message": HTTPStatus.BAD_REQUEST,
                "work_email_required": HTTPStatus.BAD_REQUEST,
                "invalid_code": HTTPStatus.FORBIDDEN,
                "reverify": HTTPStatus.UNAUTHORIZED,
                "forbidden": HTTPStatus.FORBIDDEN,
                "too_large": HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                "unavailable": HTTPStatus.BAD_GATEWAY,
            }
            status = status_by_code.get(exc.code, HTTPStatus.BAD_GATEWAY)
            self._send_json(status, {"error": exc.code})

        def _cookies(self) -> dict[str, str]:
            jar: dict[str, str] = {}
            for chunk in (self.headers.get("Cookie") or "").split(";"):
                name, sep, value = chunk.strip().partition("=")
                if sep:
                    jar[name] = value
            return jar

        def _has_session(self) -> bool:
            """True when the request carries this process's session capability.

            The cookie is set only when the SPA is served (index.html), so only
            the browser this process handed the page to can pass. A direct
            caller on an exposed port has no cookie and is rejected.
            """
            supplied = self._cookies().get(state.cookie_name, "")
            return bool(supplied) and secrets.compare_digest(supplied, state.session_token)

        def _token_presented(self, query: dict[str, list[str]]) -> bool:
            """True when the request carries a valid bootstrap token.

            Either the process's own long-lived token (the channel it reaches
            the operator through is one an arbitrary network caller on an
            exposed port cannot observe), or a freshly minted one-time token
            (see ``/api/launch-token``) -- consumed here, so it authorizes at
            most one page load.
            """
            supplied = (query.get("token") or [""])[0]
            if not supplied:
                return False
            if secrets.compare_digest(supplied, state.session_token):
                return True
            return _consume_launch_token(state, supplied)

        def _handle_static(self, path: str, query: dict[str, list[str]]) -> None:
            target = self._resolve_asset(path)
            if target is None:
                # SPA fallback: unknown non-asset routes render index.html so
                # client-side deep links work.
                target = state.assets_dir / "index.html"
            is_index = target.name == "index.html"
            if not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            content = target.read_bytes()
            content_type, _ = mimetypes.guess_type(str(target))
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type or "application/octet-stream")
            self.send_header("Content-Length", str(len(content)))
            if is_index and self._token_presented(query):
                # Exchange the bootstrap token for the per-process session
                # capability. Issued only when the correct token is presented,
                # so a caller who merely reaches ``/`` never obtains it.
                # HttpOnly (JS never needs it; fetch sends it automatically) and
                # SameSite=Strict (never sent from a cross-site context).
                self.send_header(
                    "Set-Cookie",
                    f"{state.cookie_name}={state.session_token}; Path=/; HttpOnly; SameSite=Strict",
                )
            self.end_headers()
            self.wfile.write(content)

        def _resolve_asset(self, path: str) -> Path | None:
            rel = unquote(path).lstrip("/")
            if not rel or rel.endswith("/"):
                return None
            root = state.assets_dir.resolve()
            candidate = (root / rel).resolve()
            # Path-traversal guard: never serve outside the bundle root.
            if root != candidate and root not in candidate.parents:
                logger.warning("viewer rejected traversal attempt: %s", path)
                return None
            return candidate if candidate.is_file() else None

        def _send_json(self, status: HTTPStatus, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return ViewerHandler


def _mint_launch_token(state: _ViewerState) -> str:
    """A fresh single-use bootstrap token, good for one `authorized_url` visit."""
    token = secrets.token_urlsafe(32)
    now = time.monotonic()
    with state.pending_tokens_lock:
        # Opportunistic sweep so an unused token list never grows unbounded.
        expired = [
            t
            for t, minted in state.pending_tokens.items()
            if now - minted > LAUNCH_TOKEN_TTL_SECONDS
        ]
        for t in expired:
            del state.pending_tokens[t]
        state.pending_tokens[token] = now
    return token


def _consume_launch_token(state: _ViewerState, token: str) -> bool:
    """True, and the token is deleted, iff it was minted and is still within its TTL."""
    if not token:
        return False
    with state.pending_tokens_lock:
        minted = state.pending_tokens.pop(token, None)
    return minted is not None and time.monotonic() - minted <= LAUNCH_TOKEN_TTL_SECONDS


def authorized_url(base_url: str, token: str) -> str:
    """URL that bootstraps the viewer session for the operator.

    Presenting ``token`` on the initial page load is what mints the session
    cookie, so this URL is printed / opened only for the operator who started
    the server. Sharing it (rather than the bare ``base_url``) is what lets a
    trusted remote user authorize when the viewer is exposed with ``--host``.
    """
    return f"{base_url}/?{urlencode({'token': token})}"


def serve(
    run_dir: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    open_browser: bool = True,
    steer_handler: Callable[[str, str], bool] | None = None,
    approval_state: Callable[[], dict[str, Any]] | None = None,
    approval_decide: Callable[[str, bool], bool] | None = None,
) -> tuple[ThreadingHTTPServer, str, str]:
    """Start the viewer server on a background thread; return (server, url, token).

    ``url`` is the bare base; pass it through ``authorized_url(url, token)`` to
    build the operator link that authorizes the browser.

    Binds an ephemeral port by default. If a fixed ``port`` is requested but in
    use, falls back to an ephemeral port. Reused by both the ``strix view``
    command and the in-TUI launcher; callers own the server's lifetime.

    ``steer_handler`` is supplied only by the in-TUI launcher, which runs inside
    the live scan process and can forward a message to a running agent. Left
    ``None`` (standalone ``strix view``), steering is reported unavailable.
    """
    assets_dir = bundle_dir()
    state = _ViewerState(
        run_dir=run_dir,
        assets_dir=assets_dir,
        steer_handler=steer_handler,
        approval_state=approval_state,
        approval_decide=approval_decide,
    )
    handler = _make_handler(state)

    try:
        httpd = ThreadingHTTPServer((host, port), handler)
    except OSError:
        if port == 0:
            raise
        logger.info("viewer port %s unavailable, falling back to an ephemeral port", port)
        httpd = ThreadingHTTPServer((host, 0), handler)

    httpd.daemon_threads = True
    bound_port = int(httpd.server_address[1])
    state.cookie_name = f"{SESSION_COOKIE_PREFIX}_{bound_port}"
    url = f"http://{host}:{bound_port}"

    thread = threading.Thread(target=httpd.serve_forever, name="strix-viewer", daemon=True)
    thread.start()

    # Standalone Strix runs the scan queue in-process (opt-in via STRIX_RUN_SCANS),
    # so one command serves the dashboard and launches scans. Off by default, so a
    # deployment with its own runner (coding-env) never double-consumes the queue.
    if os.environ.get("STRIX_RUN_SCANS", "").strip().lower() not in ("", "0", "false", "no"):
        from strix.interface.viewer import scan_runner

        scan_runner.start_background(state.data_root)

    if open_browser:
        _open_browser(authorized_url(url, state.session_token))

    return httpd, url, state.session_token


def _open_browser(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:  # noqa: BLE001 - launching the browser is best-effort
        logger.debug("could not open browser for %s", url, exc_info=True)


__all__ = ["authorized_url", "bundle_dir", "bundle_is_built", "serve"]
