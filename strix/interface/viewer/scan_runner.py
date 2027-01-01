"""Strix-native scan runner: consumes the job queue the viewer writes and runs
each scan, so Strix is a self-contained product (no separate coding-env stack).

The viewer writes a job at ``$STRIX_DATA/jobs/<id>.json``; this runner validates
and enforces the rules of engagement (containment is decided here, never by the
agent's prompt), then launches ``strix -n`` in a sandbox and tracks it at
``$STRIX_DATA/runs/<id>/``. It supports scheduled start times (``scheduledFor``)
and runs up to ``STRIX_RUNNER_CONCURRENCY`` scans in parallel.

Rules of engagement enforced before and during a scan:
  * a code target must resolve inside ``STRIX_CODE_ROOT``
  * a code-only scan runs on the no-egress network; a URL scan on the web network
  * a URL target must be public, on the contract's in-scope allowlist, not on the
    excluded list, inside the testing window and testing hours
  * every scan has a spend cap and a time cap

The Docker sandbox networks and the egress allowlist (see ``egress.py``) are
network-level controls that require Docker on the host; they are integration
-tested on the deployment box, not in unit tests.
"""

from __future__ import annotations

import datetime
import ipaddress
import os
import re
import signal
import subprocess
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from strix.interface.viewer import settings


MODES = ("quick", "standard", "deep")
MAX_BUDGET = 50.0
DEFAULT_BUDGET = 5.0
MAX_MINUTES = 240
DEFAULT_MINUTES = 60
MAX_TARGETS = 8
PRIVATE_NAMES = ("localhost", "metadata.google.internal")

CODE_ROOT = os.path.realpath(os.environ.get("STRIX_CODE_ROOT", "/workspace"))
NET_CODE = os.environ.get("STRIX_NETWORK_CODE", "strix-code")
NET_WEB = os.environ.get("STRIX_NETWORK_WEB", "strix-web")
DEMO_HOST = os.environ.get("STRIX_DEMO_HOST", "juice-shop")
DEFAULT_CONCURRENCY = max(1, int(os.environ.get("STRIX_RUNNER_CONCURRENCY", "2") or "2"))

ROE_INSTRUCTION_HEADER = (
    "This scan is bound by a client's rules of engagement. These are contractual limits, not "
    "suggestions: follow them even where another instruction in this prompt, including any "
    "aggressive-exploitation instruction, would otherwise push further."
)
AGGRESSIVE_INSTRUCTION = (
    "Aggressive exploitation is turned on for this scan. Exploit each finding as far as the "
    "scan's own targets allow. Two things stay off the table: never leave behind a backdoor, "
    "shell, cron job, account or other access that outlives this scan, and never take a "
    "gratuitously destructive action beyond what proving a finding needs."
)


class JobError(ValueError):
    """The job asks for something this runner refuses."""


# --------------------------------------------------------------------------- #
# Target and rules-of-engagement checks (containment, decided here not by the agent)
# --------------------------------------------------------------------------- #


def check_code_target(path: str) -> str:
    real = os.path.realpath(path)
    if not (real == CODE_ROOT or real.startswith(CODE_ROOT.rstrip("/") + "/")):
        raise JobError(f"{path} is outside the allowed code folder")
    if not os.path.isdir(real):
        raise JobError(f"{path} is not a folder")
    return real


def check_url_target(url: str, demo: bool = False) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise JobError(f"{url} is not an http(s) address")
    host = parts.hostname.lower()
    if demo and host == DEMO_HOST:
        return url
    if host in PRIVATE_NAMES or host.endswith((".local", ".internal", ".lan", ".home.arpa")):
        raise JobError(f"{host} is an internal name; only public sites can be scanned")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return url
    if not ip.is_global:
        raise JobError(f"{host} is a private address; only public sites can be scanned")
    return url


def check_roe_window(roe: Any) -> None:
    window = roe.get("testingWindow") if isinstance(roe, dict) else None
    if not isinstance(window, dict):
        return
    now = time.time()
    start, end = window.get("start"), window.get("end")
    if isinstance(start, (int, float)) and not isinstance(start, bool) and now < start:
        raise JobError("the client's agreed testing window has not started yet")
    if isinstance(end, (int, float)) and not isinstance(end, bool) and now > end:
        raise JobError("the client's agreed testing window has ended")


def check_roe_hours(roe: Any) -> None:
    """Hard-blocks a scan outside the contract's testing hours. Overnight windows
    (end at or before start) are handled; malformed hours mean no restriction."""
    hours = roe.get("testingHours") if isinstance(roe, dict) else None
    if not isinstance(hours, dict):
        return
    start, end = str(hours.get("start") or ""), str(hours.get("end") or "")
    if not re.fullmatch(r"\d{2}:\d{2}", start) or not re.fullmatch(r"\d{2}:\d{2}", end):
        return
    tz_name = str(hours.get("timezone") or "UTC")
    try:
        tz = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError):
        tz = datetime.timezone.utc
    now = datetime.datetime.now(tz).strftime("%H:%M")
    inside = start <= now < end if start < end else (now >= start or now < end)
    if not inside:
        raise JobError(
            f"the client's agreed testing hours ({start}-{end} {tz_name}) are not open right now"
        )


def check_roe_targets(roe: Any, targets: list[dict[str, Any]]) -> None:
    excluded = roe.get("excludedHosts") if isinstance(roe, dict) else None
    if not isinstance(excluded, list) or not excluded:
        return
    needles = [str(x).strip().lower() for x in excluded if str(x).strip()]
    for target in targets:
        value = str((target or {}).get("value") or "").lower()
        for needle in needles:
            if needle and needle in value:
                raise JobError(
                    f"{(target or {}).get('value')} falls inside the agreement's excluded scope "
                    f"({needle})"
                )


def _scope_hosts_and_nets(entries: Any) -> tuple[list[str], list[Any]]:
    domains: list[str] = []
    nets: list[Any] = []
    for raw in entries or []:
        text = str(raw).strip().lower()
        if not text:
            continue
        if "://" in text:
            text = (urllib.parse.urlsplit(text).hostname or "").lower()
            if not text:
                continue
        try:
            nets.append(ipaddress.ip_network(text, strict=False))
            continue
        except ValueError:
            pass
        candidate = text.rstrip(".")
        if "." in candidate and re.fullmatch(r"[a-z0-9.-]+", candidate):
            domains.append(candidate)
    return domains, nets


def host_in_scope(host: str, domains: list[str], nets: list[Any]) -> bool:
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return any(ip in net for net in nets)
    return any(host == d or host.endswith("." + d) for d in domains)


def check_roe_scope(roe: Any, targets: list[dict[str, Any]]) -> None:
    """Hard-blocks a URL target not on the contract's positive in-scope allowlist.
    Skipped when there is no allowlist or it names no resolvable host/network."""
    allowlist = roe.get("inScope") if isinstance(roe, dict) else None
    if not isinstance(allowlist, list) or not allowlist:
        return
    domains, nets = _scope_hosts_and_nets(allowlist)
    if not domains and not nets:
        return
    for target in targets:
        if (target or {}).get("type") != "url":
            continue
        value = str((target or {}).get("value") or "")
        host = (urllib.parse.urlsplit(value).hostname or "").lower()
        if not host_in_scope(host, domains, nets):
            raise JobError(f"{value} is not on the contract's in-scope allowlist")


def roe_instruction(roe: Any) -> str:
    if not isinstance(roe, dict):
        return ""
    parts = []
    techniques = str(roe.get("techniqueRestrictions") or "").strip()
    if techniques:
        parts.append(f"Technique restrictions this agreement requires: {techniques}")
    data_handling = str(roe.get("dataHandling") or "").strip()
    if data_handling:
        parts.append(f"Data handling this agreement requires: {data_handling}")
    excluded_actions = roe.get("excludedActions")
    if isinstance(excluded_actions, list) and excluded_actions:
        joined = ", ".join(str(a).strip() for a in excluded_actions if str(a).strip())
        if joined:
            parts.append(f"Actions the contract excludes (never perform): {joined}")
    if not parts:
        return ""
    return "\n\n".join([ROE_INSTRUCTION_HEADER, *parts])


def known_findings_instruction(known_findings: Any) -> str:
    if not isinstance(known_findings, list) or not known_findings:
        return ""
    lines = []
    for item in known_findings[:200]:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()
        if not title:
            continue
        bits = [title]
        severity = str(item.get("severity") or "").strip()
        if severity:
            bits.append(f"severity {severity}")
        endpoint = str(item.get("endpoint") or "").strip()
        if endpoint:
            bits.append(endpoint)
        lines.append("- " + " - ".join(bits))
    if not lines:
        return ""
    return (
        "Earlier scans for this client already confirmed the following. Skip a finding already "
        "here and build on it rather than re-reporting it.\n\n" + "\n".join(lines)
    )


def check_job(job: dict[str, Any]) -> tuple[list[str], bool, float, int, bool]:
    """Validate a job and return (strix_args, uses_web, budget, minutes, aggressive)."""
    targets = job.get("targets")
    if not isinstance(targets, list) or not targets or len(targets) > MAX_TARGETS:
        raise JobError(f"a scan needs between 1 and {MAX_TARGETS} targets")
    roe = job.get("roe") if isinstance(job.get("roe"), dict) else None
    demo = job.get("demo") is True
    if roe is not None:
        check_roe_window(roe)
        check_roe_hours(roe)
        check_roe_targets(roe, targets)
        if not demo:
            check_roe_scope(roe, targets)
    args: list[str] = []
    uses_web = False
    for target in targets:
        kind, value = (target or {}).get("type"), str((target or {}).get("value") or "")
        if kind == "code":
            args += ["-t", check_code_target(value)]
        elif kind == "url":
            args += ["-t", check_url_target(value, demo=demo)]
            uses_web = True
        else:
            raise JobError("a target is neither code nor url")
    if uses_web and job.get("confirmedOwner") is not True:
        raise JobError("confirm that you own, or are authorised to test, the URL targets")
    mode = job.get("mode", "quick")
    if mode not in MODES:
        raise JobError(f"mode must be one of {', '.join(MODES)}")
    resume = job.get("resume")
    if resume is not None:
        if not isinstance(resume, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", resume):
            raise JobError("that is not a run name")
        args = ["--resume", resume, "--scan-mode", mode]
    else:
        args += ["--scan-mode", mode]
    budget = float(DEFAULT_BUDGET if job.get("budget") is None else job["budget"])
    if not 0 < budget <= MAX_BUDGET:
        raise JobError(f"budget must be between 0 and {MAX_BUDGET:g} dollars")
    args += ["--max-budget", f"{budget:g}"]
    minutes = int(DEFAULT_MINUTES if job.get("minutes") is None else job["minutes"])
    if not 1 <= minutes <= MAX_MINUTES:
        raise JobError(f"time limit must be between 1 and {MAX_MINUTES} minutes")
    aggressive = job.get("aggressive") is True
    instruction = str(job.get("instruction") or "").strip()
    if aggressive:
        instruction = f"{AGGRESSIVE_INSTRUCTION}\n\n{instruction}".strip()
    roe_text = roe_instruction(roe)
    if roe_text:
        instruction = f"{roe_text}\n\n{instruction}".strip()
    findings_text = known_findings_instruction(job.get("knownFindings"))
    if findings_text:
        instruction = f"{instruction}\n\n{findings_text}".strip()
    if instruction:
        args += ["-i", instruction]
    return args, uses_web, budget, minutes, aggressive


# --------------------------------------------------------------------------- #
# Model connection, ported from the coding-env runner's llm_env
# --------------------------------------------------------------------------- #


def llm_env(config: dict[str, Any]) -> dict[str, str]:
    """Environment for the chosen model route. Raises JobError if not set up.
    Mirrors the Security/Settings view's saved model config."""
    import json as _json

    route = config.get("route")
    env: dict[str, str] = {}
    if route == "chatgpt":
        env["STRIX_LLM"] = "chatgpt/" + (config.get("model") or "gpt-5.4")
    elif route in ("anthropic", "custom"):
        model = config.get("model")
        key = config.get("apiKey")
        if not model or not key:
            raise JobError("the model and API key are not set")
        prefix = "anthropic/" if route == "anthropic" else "openai/"
        env["STRIX_LLM"] = model if model.startswith(prefix) else prefix + model
        env["LLM_API_KEY"] = key
        for field, name in (
            ("inputCostPerMtok", "STRIX_LLM_INPUT_COST_PER_MTOK"),
            ("outputCostPerMtok", "STRIX_LLM_OUTPUT_COST_PER_MTOK"),
            ("cachedInputCostPerMtok", "STRIX_LLM_CACHED_INPUT_COST_PER_MTOK"),
        ):
            value = config.get(field)
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
                env[name] = f"{value:g}"
        if route == "custom":
            if not config.get("baseUrl"):
                raise JobError("a custom model needs its base URL")
            env["LLM_API_BASE"] = config["baseUrl"]
            if config.get("chatCompletions", True):
                env["STRIX_API_TYPE"] = "chat_completions"
    else:
        raise JobError("no model route is chosen yet")
    # Zero data retention / no prompt collection for OpenRouter requests.
    model_name = env.get("STRIX_LLM", "")
    base_url = str(config.get("baseUrl") or "").lower()
    if model_name.startswith("openrouter/") or "openrouter.ai" in base_url:
        env["LLM_EXTRA_BODY"] = _json.dumps(
            {"provider": {"data_collection": "deny", "zdr": True}}
        )
    return env


# --------------------------------------------------------------------------- #
# Queue + scheduling (pure logic, unit-tested)
# --------------------------------------------------------------------------- #


def is_due(job: dict[str, Any], now: float) -> bool:
    """A scheduled job is due once its ``scheduledFor`` time has passed. A job
    with no schedule is due immediately."""
    when = job.get("scheduledFor")
    if isinstance(when, (int, float)) and not isinstance(when, bool):
        return now >= when
    return True


def jobs_dir(data_root: Path) -> Path:
    return data_root / "jobs"


def runs_dir(data_root: Path) -> Path:
    return data_root / "runs"


def _read_json(path: Path, default: Any = None) -> Any:
    try:
        import json

        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def due_job_ids(data_root: Path, now: float | None = None) -> list[str]:
    """Queued jobs (a .json with no run folder yet) whose schedule is due, oldest
    name first. Claiming is separate, so callers race safely via ``claim``."""
    moment = time.time() if now is None else now
    base = jobs_dir(data_root)
    if not base.is_dir():
        return []
    out: list[str] = []
    for child in sorted(base.glob("*.json")):
        job_id = child.stem
        if (runs_dir(data_root) / job_id / "status.json").exists():
            continue
        if (runs_dir(data_root) / job_id).exists():
            continue  # claimed by a worker, not yet status-written
        job = _read_json(child, {})
        if isinstance(job, dict) and is_due(job, moment):
            out.append(job_id)
    return out


def claim(data_root: Path, job_id: str) -> bool:
    """Atomically claim a job for this worker by creating its run folder. The
    first worker to create the directory wins; others get False."""
    try:
        (runs_dir(data_root) / job_id).mkdir(parents=True, exist_ok=False)
        return True
    except FileExistsError:
        return False
    except OSError:
        return False


def write_status(run_dir: Path, **fields: Any) -> None:
    import json

    status_path = run_dir / "status.json"
    current = _read_json(status_path, {})
    if not isinstance(current, dict):
        current = {}
    current.update(fields)
    run_dir.mkdir(parents=True, exist_ok=True)
    tmp = run_dir / "status.json.tmp"
    tmp.write_text(json.dumps(current), encoding="utf-8")
    os.replace(tmp, status_path)


def run_names() -> set[str]:
    base = Path(os.environ.get("STRIX_DATA", "")) / "work" / "strix_runs"
    try:
        return {p.name for p in base.iterdir() if p.is_dir()}
    except OSError:
        return set()


def recover_orphans(data_root: Path) -> None:
    """Mark scans left running/queued by a previous runner as failed, so the
    dashboard stops showing them as live."""
    base = runs_dir(data_root)
    if not base.is_dir():
        return
    for run_dir in base.iterdir():
        status = _read_json(run_dir / "status.json", {})
        if isinstance(status, dict) and status.get("state") in ("running", "queued"):
            write_status(
                run_dir,
                state="failed",
                error="the scanner restarted while this scan was running",
                finishedAt=int(time.time()),
            )
            job = jobs_dir(data_root) / f"{run_dir.name}.json"
            if job.exists():
                os.replace(job, str(job) + ".done")


# --------------------------------------------------------------------------- #
# Execution (needs the strix binary + Docker; integration-tested on the host)
# --------------------------------------------------------------------------- #


def _egress_enabled() -> bool:
    return os.environ.get("STRIX_EGRESS_PROXY", "").strip().lower() not in ("", "0", "false", "no")


def _maybe_start_egress(roe: dict | None, uses_web: bool, env: dict) -> Any:
    """Start a per-scan forced egress proxy and point the sandbox at it, when
    enabled. Returns the server (to shut down) or None. Only for a web scan that
    carries an in-scope allowlist; a scan with no allowlist is left to the
    sandbox network's own isolation. Imported lazily to avoid an import cycle."""
    if not (_egress_enabled() and uses_web and isinstance(roe, dict)):
        return None
    from strix.interface.viewer import egress

    domains, nets = egress.allowlist(roe)
    if not domains and not nets:
        return None
    server, port = egress.serve_proxy(roe, host="0.0.0.0")
    # The address the sandbox container reaches the host on (docker bridge
    # gateway by default); configurable per host.
    proxy_host = os.environ.get("STRIX_EGRESS_PROXY_HOST", "172.17.0.1")
    url = f"http://{proxy_host}:{port}"
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env[name] = url
    env["NO_PROXY"] = ""
    env["no_proxy"] = ""
    return server


def run_job(data_root: Path, job_id: str) -> None:
    job_path = jobs_dir(data_root) / f"{job_id}.json"
    run_dir = runs_dir(data_root) / job_id
    run_dir.mkdir(parents=True, exist_ok=True)
    try:
        job = _read_json(job_path, {})
        args, uses_web, budget, minutes, aggressive = check_job(job)
        roe = job.get("roe") if isinstance(job.get("roe"), dict) else None
        window = roe.get("testingWindow") if isinstance(roe, dict) else None
        window_end = window.get("end") if isinstance(window, dict) else None
        if not (isinstance(window_end, (int, float)) and not isinstance(window_end, bool)):
            window_end = None
        env = dict(os.environ)
        env.update(llm_env(settings.read_model_config(data_root)))
    except (JobError, ValueError) as error:
        write_status(run_dir, state="failed", error=str(error))
        os.replace(job_path, str(job_path) + ".done")
        return

    env["STRIX_DOCKER_SANDBOX_NETWORK"] = NET_WEB if uses_web else NET_CODE
    env.setdefault("STRIX_SANDBOX_MEM_LIMIT", "4g")
    env.setdefault("STRIX_SANDBOX_CPUS", "2")
    env.setdefault("STRIX_ACTION_APPROVALS", "true")
    env.setdefault("STRIX_ACTION_APPROVAL_MODE", "ask")
    env.setdefault("STRIX_ACTION_APPROVAL_ON_TIMEOUT", "block")

    # Opt-in network egress allowlist: force the sandbox's web traffic through a
    # per-scan proxy that allows only the contract's in-scope hosts. Off by
    # default (STRIX_EGRESS_PROXY unset); enabled on the deployment host where the
    # sandbox network makes the proxy the sandbox's only route out. See
    # docs/egress-allowlist.md.
    proxy_server = _maybe_start_egress(roe, uses_web, env)

    work = str(data_root / "work")
    os.makedirs(work, exist_ok=True)
    before = run_names()
    write_status(
        run_dir,
        state="running",
        startedAt=int(time.time()),
        web=uses_web,
        budget=budget,
        minutes=minutes,
        aggressive=aggressive,
    )
    cancel_path = jobs_dir(data_root) / f"{job_id}.cancel"
    state, detail = "done", None
    try:
        with (run_dir / "log.txt").open("ab") as log:
            proc = subprocess.Popen(  # noqa: S603,S607 - fixed argv, trusted strix binary
                ["strix", "-n", *args],
                cwd=work,
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            deadline = time.time() + minutes * 60
            named = bool(job.get("resume"))
            if named:
                write_status(run_dir, strixRun=job["resume"])
            while proc.poll() is None:
                if not named:
                    fresh = sorted(run_names() - before)
                    if fresh:
                        named = True
                        write_status(run_dir, strixRun=fresh[-1])
                if cancel_path.exists():
                    state = "stopped"
                elif time.time() > deadline:
                    state, detail = "stopped", f"time limit of {minutes} minutes reached"
                elif window_end is not None and time.time() > window_end:
                    state, detail = "stopped", "the client's agreed testing window ended"
                if state == "stopped":
                    _terminate(proc)
                    break
                time.sleep(2)
            code = proc.wait()
        if state == "done" and code not in (0, 2):
            state, detail = "failed", f"strix exited with code {code}"
        write_status(
            run_dir,
            state=state,
            exitCode=code,
            foundIssues=(code == 2),
            finishedAt=int(time.time()),
            error=detail,
        )
        os.replace(job_path, str(job_path) + ".done")
    finally:
        if proxy_server is not None:
            proxy_server.shutdown()


def _terminate(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, OSError):
        pass


def run_loop(
    data_root: Path,
    *,
    concurrency: int = DEFAULT_CONCURRENCY,
    stop: threading.Event | None = None,
    poll_seconds: float = 2.0,
) -> None:
    """Consume the queue, running up to ``concurrency`` scans at once. Each tick
    claims due, unclaimed jobs and runs them on worker threads."""
    stop = stop or threading.Event()
    for sub in ("jobs", "runs", "work"):
        (data_root / sub).mkdir(parents=True, exist_ok=True)
    recover_orphans(data_root)
    active: dict[str, threading.Thread] = {}
    while not stop.is_set():
        active = {jid: t for jid, t in active.items() if t.is_alive()}
        if len(active) < concurrency:
            for job_id in due_job_ids(data_root):
                if job_id in active or len(active) >= concurrency:
                    break
                if not claim(data_root, job_id):
                    continue
                thread = threading.Thread(
                    target=run_job, args=(data_root, job_id), name=f"scan-{job_id}", daemon=True
                )
                active[job_id] = thread
                thread.start()
        stop.wait(poll_seconds)


def start_background(data_root: Path, *, concurrency: int = DEFAULT_CONCURRENCY) -> threading.Event:
    """Start the runner on a daemon thread and return its stop event. For the
    standalone viewer to call so one process serves the UI and runs scans."""
    stop = threading.Event()
    threading.Thread(
        target=run_loop,
        args=(data_root,),
        kwargs={"concurrency": concurrency, "stop": stop},
        name="strix-scan-runner",
        daemon=True,
    ).start()
    return stop
