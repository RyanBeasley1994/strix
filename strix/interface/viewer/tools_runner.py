"""A data-driven, injection-proof registry of individual security tools.

One registry is the single source of truth for two callers:

* the operator's **manual single-tool runs** (``POST
  /api/engagements/<id>/tools/run``), and
* **agentic scans**, which are handed the same tool + preset catalogue in their
  instruction (``agent_instruction_section``) so the agent runs sanctioned tools
  and records each run into the same pentest, audit log and report.

Safety model -- every one of these holds, with no exception:

* A **fixed allow-list** of tools. Nothing outside it runs.
* The final command is built as an **argv list and executed without a shell**
  (``shell=False``). User text is never interpolated into a shell string, so
  shell metacharacters in a value are inert -- they can only ever be one argv
  element, and only if they first pass validation (they never do for a target).
* Parameters are **typed slots**: a ``target`` validated as hostname / IPv4 /
  IPv6 / CIDR / URL (per the tool), or an ``enum`` option restricted to an
  explicit allow-list of literal argv tokens. There are **no free-form flags**:
  a value that is neither a known enum choice nor a validated target is
  rejected.
* **Presets** are named bundles of enum choices (still only allow-listed
  values). The manual runner accepts a preset name as shorthand or explicit
  options; both resolve to the same validated argv.

Scope, authorization, timeout and output caps are enforced by the caller via
``resolve_run`` before anything executes; see ``build_argv`` /
``check_target_scope`` / ``run_tool``.

This module imports neither ``engagements`` nor ``server`` so it can be used
from both without a cycle; callers pass in the data it needs.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit


class ToolError(ValueError):
    """A tool request was invalid (unknown tool/option, bad target, out of scope)."""


# --------------------------------------------------------------------------- #
# Target validation
# --------------------------------------------------------------------------- #

TargetKind = str  # one of: hostname, ipv4, ipv6, cidr, url

_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_INTERFACE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")


def _is_ip(value: str, version: int) -> bool:
    try:
        return ipaddress.ip_address(value).version == version
    except ValueError:
        return False


def _is_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return "/" in value


def _is_url(value: str) -> bool:
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    host = parts.hostname
    return bool(_HOSTNAME.match(host)) or _is_ip(host, 4) or _is_ip(host, 6)


def _matches_kind(value: str, kind: TargetKind) -> bool:
    return {
        "hostname": lambda v: bool(_HOSTNAME.match(v)) and not _is_ip(v, 4),
        "ipv4": lambda v: _is_ip(v, 4),
        "ipv6": lambda v: _is_ip(v, 6),
        "cidr": _is_cidr,
        "url": _is_url,
    }[kind](value)


def validate_target(value: Any, kinds: tuple[TargetKind, ...]) -> str:
    """Return the target unchanged iff it matches one of ``kinds``; else raise.

    A target is a single, fully-validated token. Anything that is not exactly a
    hostname / IP / CIDR / URL of an accepted kind -- including anything holding
    whitespace, a shell metacharacter or a leading ``-`` -- is rejected here and
    never reaches ``build_argv``.
    """
    text = str(value or "").strip()
    if not text or len(text) > 2048:
        raise ToolError("a target is required")
    # A value that looks like a flag or carries a shell metacharacter can never
    # be a valid target; reject early with a clear message.
    if text[0] == "-" or any(c in text for c in " \t\n\r;|&$`<>()!*?\\'\""):
        raise ToolError(f"invalid target: {text!r}")
    for kind in kinds:
        if _matches_kind(text, kind):
            return text
    raise ToolError(f"target must be one of: {', '.join(kinds)}")


def target_is_external(value: str) -> bool:
    """True when a target is not plainly an internal/private address.

    Private, loopback, link-local and unspecified IPs/ranges are internal.
    Hostnames and URLs can't be judged without resolving, so they count as
    external -- the safe default, which forces the authorization attestation.
    """

    def _internal_ip(ip: ipaddress._BaseAddress) -> bool:
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified)

    try:
        return not _internal_ip(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        return not _internal_ip(ipaddress.ip_network(value, strict=False).network_address)
    except ValueError:
        return True


# --------------------------------------------------------------------------- #
# Registry data model
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class EnumOption:
    """One option slot: the operator/agent picks a value; each maps to fixed tokens."""

    label: str
    # value -> the literal argv tokens it contributes. No other value is accepted.
    choices: dict[str, tuple[str, ...]]
    default: str
    placement: str = "before_target"  # "before_target" | "after_target"


@dataclass(frozen=True)
class Preset:
    label: str
    description: str
    # option name -> chosen value (must be a key in that option's choices).
    options: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Tool:
    key: str
    label: str
    description: str
    binary: str
    # Accepted target kinds; empty means the tool takes no network target (it
    # acts on a local interface instead -- see ``interface``).
    target_kinds: tuple[TargetKind, ...] = ()
    # Flag that precedes the target (e.g. "-u"); None places it positionally.
    target_flag: str | None = None
    base_args: tuple[str, ...] = ()
    options: dict[str, EnumOption] = field(default_factory=dict)
    presets: dict[str, Preset] = field(default_factory=dict)
    # A local network interface slot (wireless capture, Responder): validated as
    # an interface name, never scope-checked, passed after ``interface_flag``.
    interface_flag: str | None = None
    delivery: str = "remote"  # "remote" | "onsite" (needs host hardware/root)
    needs_root: bool = False
    # Catalog service keys this tool is offered for (manual UI + agent section).
    services: tuple[str, ...] = ()

    def resolve_options(self, preset: str | None, options: dict[str, Any] | None) -> dict[str, str]:
        """Merge a preset's options with explicit overrides; validate every one.

        Explicit options win over the preset; any option not given falls back to
        its declared default. Raises ``ToolError`` for an unknown option name or
        a value outside that option's allow-list.
        """
        chosen: dict[str, str] = {name: opt.default for name, opt in self.options.items()}
        if preset is not None:
            if preset not in self.presets:
                raise ToolError(f"unknown preset: {preset}")
            chosen.update(self.presets[preset].options)
        for name, value in (options or {}).items():
            if name not in self.options:
                raise ToolError(f"unknown option: {name}")
            if not isinstance(value, str) or value not in self.options[name].choices:
                allowed = ", ".join(self.options[name].choices)
                raise ToolError(f"option {name} must be one of: {allowed}")
            chosen[name] = value
        return chosen

    def to_public(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "description": self.description,
            "binary": self.binary,
            "available": self.is_available(),
            "delivery": self.delivery,
            "needsRoot": self.needs_root,
            "targetKinds": list(self.target_kinds),
            "needsInterface": self.interface_flag is not None,
            "services": list(self.services),
            "options": {
                name: {"label": opt.label, "choices": list(opt.choices), "default": opt.default}
                for name, opt in self.options.items()
            },
            "presets": [
                {
                    "key": key,
                    "label": p.label,
                    "description": p.description,
                    "options": p.options,
                }
                for key, p in self.presets.items()
            ],
        }

    def is_available(self) -> bool:
        return shutil.which(self.binary) is not None


def _enum(
    label: str, choices: dict[str, tuple[str, ...]], default: str, placement: str = "before_target"
) -> EnumOption:
    return EnumOption(label=label, choices=choices, default=default, placement=placement)


# --------------------------------------------------------------------------- #
# The seed registry
# --------------------------------------------------------------------------- #

_TOOLS: tuple[Tool, ...] = (
    Tool(
        key="dig",
        label="dig (DNS lookup)",
        description="Resolve DNS records for a host.",
        binary="dig",
        target_kinds=("hostname",),
        base_args=("+nocmd", "+noall", "+answer", "+nocomments"),
        options={
            "record": _enum(
                "Record type",
                {
                    "A": ("A",),
                    "AAAA": ("AAAA",),
                    "MX": ("MX",),
                    "TXT": ("TXT",),
                    "NS": ("NS",),
                    "CNAME": ("CNAME",),
                    "ANY": ("ANY",),
                },
                "A",
                placement="after_target",
            )
        },
        presets={
            "a": Preset("A records", "IPv4 address records", {"record": "A"}),
            "mail": Preset("Mail (MX/TXT)", "Mail and SPF/DMARC text records", {"record": "MX"}),
        },
        services=("health_check", "external_infra"),
    ),
    Tool(
        key="whois",
        label="whois",
        description="Registration / ownership for a domain or IP.",
        binary="whois",
        target_kinds=("hostname", "ipv4", "ipv6"),
        services=("health_check", "external_infra"),
    ),
    Tool(
        key="checkdmarc",
        label="checkdmarc (SPF/DKIM/DMARC)",
        description="Assess a domain's email anti-spoofing posture.",
        binary="checkdmarc",
        target_kinds=("hostname",),
        services=("health_check",),
    ),
    Tool(
        key="testssl",
        label="testssl.sh (TLS)",
        description="TLS/SSL configuration and certificate review.",
        binary="testssl",
        target_kinds=("hostname", "url", "ipv4"),
        options={
            "scope": _enum(
                "Checks",
                {
                    "protocols": ("-p",),
                    "vulns": ("-U",),
                    "full": ("-p", "-U", "-S", "-H"),
                },
                "full",
            )
        },
        presets={
            "full": Preset("Full TLS", "Protocols, vulnerabilities, headers", {"scope": "full"}),
            "protocols": Preset("Protocols only", "Supported protocols", {"scope": "protocols"}),
        },
        services=("health_check", "web_app_pentest", "external_infra"),
    ),
    Tool(
        key="httpx",
        label="httpx (HTTP probe)",
        description="Probe a URL/host for live HTTP, titles, tech and status.",
        binary="httpx",
        target_kinds=("url", "hostname", "ipv4"),
        target_flag="-u",
        base_args=("-silent", "-no-color"),
        options={
            "detail": _enum(
                "Detail",
                {
                    "basic": ("-status-code", "-title"),
                    "tech": ("-status-code", "-title", "-tech-detect", "-web-server"),
                },
                "tech",
            )
        },
        presets={"tech": Preset("Fingerprint", "Status, title, tech, server", {"detail": "tech"})},
        services=("health_check", "web_app_pentest", "api_pentest", "external_infra"),
    ),
    Tool(
        key="nmap",
        label="nmap (port/service scan)",
        description="Port and service discovery with safe presets only.",
        binary="nmap",
        target_kinds=("hostname", "ipv4", "ipv6", "cidr"),
        base_args=("-Pn",),
        options={
            "ports": _enum(
                "Port set",
                {
                    "top-ports": ("--top-ports", "100"),
                    "top-1000": ("--top-ports", "1000"),
                    "full-tcp": ("-p-",),
                },
                "top-ports",
            ),
            "detection": _enum(
                "Detection",
                {
                    "connect": ("-sT",),
                    "service-version": ("-sT", "-sV"),
                },
                "connect",
            ),
        },
        presets={
            "quick": Preset(
                "Quick top ports",
                "Top 100 TCP ports, connect scan",
                {"ports": "top-ports", "detection": "connect"},
            ),
            "service": Preset(
                "Service + version",
                "Top 1000 ports with service/version detection",
                {"ports": "top-1000", "detection": "service-version"},
            ),
            "full": Preset(
                "Full TCP",
                "All 65535 TCP ports with service/version detection",
                {"ports": "full-tcp", "detection": "service-version"},
            ),
        },
        services=("external_infra", "internal_network"),
    ),
    Tool(
        key="nuclei",
        label="nuclei (templated checks)",
        description="Run curated nuclei template sets against a target.",
        binary="nuclei",
        target_kinds=("url", "hostname", "ipv4"),
        target_flag="-u",
        base_args=("-silent", "-no-color"),
        options={
            "templates": _enum(
                "Template set",
                {
                    "cves": ("-tags", "cve"),
                    "exposures": ("-tags", "exposure,misconfig"),
                    "tech": ("-tags", "tech"),
                },
                "cves",
            ),
            "severity": _enum(
                "Minimum severity",
                {
                    "all": (),
                    "medium-plus": ("-severity", "medium,high,critical"),
                    "high-plus": ("-severity", "high,critical"),
                },
                "medium-plus",
            ),
        },
        presets={
            "cves": Preset(
                "Known CVEs",
                "CVE templates, medium severity and up",
                {"templates": "cves", "severity": "medium-plus"},
            ),
            "exposures": Preset(
                "Exposures/misconfig",
                "Exposed files and misconfigurations",
                {"templates": "exposures", "severity": "all"},
            ),
        },
        services=("web_app_pentest", "api_pentest", "external_infra", "internal_network"),
    ),
    Tool(
        key="nikto",
        label="nikto (web server scan)",
        description="Web server misconfiguration and known-issue scan.",
        binary="nikto",
        target_kinds=("url", "hostname", "ipv4"),
        target_flag="-h",
        options={
            "tuning": _enum(
                "Tuning",
                {
                    "default": (),
                    "misconfig": ("-Tuning", "2367"),
                },
                "default",
            )
        },
        presets={"default": Preset("Default scan", "Standard nikto checks", {"tuning": "default"})},
        services=("web_app_pentest", "external_infra"),
    ),
    # ---- On-site: local network (need Strix on the LAN; some need root) ---- #
    Tool(
        key="arp_scan",
        label="arp-scan (LAN discovery)",
        description="Discover hosts on the local subnet via ARP. Needs root + a local interface.",
        binary="arp-scan",
        target_kinds=("cidr", "ipv4"),
        options={"mode": _enum("Mode", {"range": (), "localnet": ("--localnet",)}, "range")},
        presets={
            "localnet": Preset("Local subnet", "Scan the attached subnet", {"mode": "localnet"})
        },
        interface_flag="--interface",
        delivery="onsite",
        needs_root=True,
        services=("internal_network",),
    ),
    Tool(
        key="netexec",
        label="netexec (AD/SMB)",
        description="Active Directory / SMB enumeration and least-privilege checks.",
        binary="netexec",
        base_args=("smb",),
        target_kinds=("hostname", "ipv4", "cidr"),
        options={
            "action": _enum(
                "Action",
                {
                    "shares": ("--shares",),
                    "users": ("--users",),
                    "pass-pol": ("--pass-pol",),
                },
                "shares",
            )
        },
        presets={
            "shares": Preset("SMB shares", "Enumerate accessible shares", {"action": "shares"}),
            "pass-pol": Preset(
                "Password policy", "Dump the password policy", {"action": "pass-pol"}
            ),
        },
        delivery="onsite",
        services=("internal_network",),
    ),
    Tool(
        key="responder",
        label="Responder (LLMNR/NBT-NS)",
        description="Passive-to-active name-poisoning capture. Needs root + a local interface.",
        binary="responder",
        base_args=("-A",),  # -A = analyze mode: observe, do not actively poison
        interface_flag="-I",
        options={
            "mode": _enum(
                "Mode",
                {"analyze": ("-A",), "listen": ()},
                "analyze",
            )
        },
        presets={
            "analyze": Preset("Analyze (passive)", "Observe without poisoning", {"mode": "analyze"})
        },
        delivery="onsite",
        needs_root=True,
        services=("internal_network",),
    ),
    # ---- On-site: wireless (need monitor-mode adapter + root on Linux) ----- #
    Tool(
        key="hcxdumptool",
        label="hcxdumptool (Wi-Fi capture)",
        description=(
            "Capture WPA/WPA2 handshakes / PMKIDs. Needs a monitor-mode adapter + root (Linux)."
        ),
        binary="hcxdumptool",
        interface_flag="-i",
        base_args=(),
        options={
            "duration": _enum(
                "Capture time",
                {"short": ("--stop_after=60",), "medium": ("--stop_after=300",)},
                "short",
            )
        },
        presets={"short": Preset("Short capture", "60-second capture", {"duration": "short"})},
        delivery="onsite",
        needs_root=True,
        services=("wireless_assessment",),
    ),
    Tool(
        key="hcxpcapngtool",
        label="hcxpcapngtool (convert capture)",
        description="Convert a capture to a hashcat 22000 hash list.",
        binary="hcxpcapngtool",
        target_kinds=(),
        delivery="onsite",
        services=("wireless_assessment",),
    ),
    Tool(
        key="hashcat",
        label="hashcat (offline crack)",
        description="Offline WPA crack of a converted capture against a wordlist.",
        binary="hashcat",
        base_args=("-m", "22000"),
        options={
            "attack": _enum(
                "Attack",
                {"wordlist": ("-a", "0"), "wordlist-rules": ("-a", "0", "-r", "rules/best64.rule")},
                "wordlist",
            )
        },
        presets={
            "wordlist": Preset("Wordlist", "Straight dictionary attack", {"attack": "wordlist"})
        },
        delivery="onsite",
        services=("wireless_assessment",),
    ),
    Tool(
        key="aircrack_ng",
        label="aircrack-ng (WPA crack)",
        description="Crack a captured WPA handshake against a wordlist.",
        binary="aircrack-ng",
        delivery="onsite",
        services=("wireless_assessment",),
    ),
)

_TOOL_BY_KEY: dict[str, Tool] = {t.key: t for t in _TOOLS}


def tools() -> tuple[Tool, ...]:
    return _TOOLS


def get_tool(key: str) -> Tool | None:
    return _TOOL_BY_KEY.get(key)


def tools_for_service(service_key: str) -> list[Tool]:
    return [t for t in _TOOLS if service_key in t.services]


def registry_public() -> list[dict[str, Any]]:
    return [t.to_public() for t in _TOOLS]


def missing_binaries() -> list[str]:
    return [t.binary for t in _TOOLS if not t.is_available()]


# --------------------------------------------------------------------------- #
# Argv building
# --------------------------------------------------------------------------- #


def build_argv(
    tool: Tool,
    *,
    target: str | None,
    chosen_options: dict[str, str],
    interface: str | None = None,
    extra: list[str] | None = None,
) -> list[str]:
    """Build the exact argv list (never a shell string) for a validated request.

    ``target`` must already be validated with ``validate_target``; options must
    already be resolved with ``tool.resolve_options``. Every token here is
    either the binary, a literal from the registry, a validated interface name,
    a validated target, or a caller-provided ``extra`` path the caller vouches
    for (e.g. a capture file inside the engagement dir).
    """
    before: list[str] = []
    after: list[str] = []
    for name, opt in tool.options.items():
        tokens = list(opt.choices[chosen_options[name]])
        (after if opt.placement == "after_target" else before).extend(tokens)
    argv = [tool.binary, *tool.base_args, *before]
    if tool.interface_flag is not None and interface is not None:
        if not _INTERFACE.match(interface):
            raise ToolError("invalid interface name")
        argv += [tool.interface_flag, interface]
    if target is not None:
        if tool.target_flag is not None:
            argv += [tool.target_flag, target]
        else:
            argv.append(target)
    argv += after
    if extra:
        argv += list(extra)
    return argv


def check_target_scope(roe: dict[str, Any] | None, target: str) -> None:
    """Block a target excluded by, or outside the window of, the RoE snapshot.

    Mirrors coding-env's ``check_roe_targets`` (case-insensitive substring match
    on ``excludedHosts``) and ``check_roe_window`` so a manual tool run is held
    to the same scope as an agentic scan. Raises ``ToolError``.
    """
    if not isinstance(roe, dict):
        return
    needle_src = roe.get("excludedHosts")
    value = target.lower()
    if isinstance(needle_src, list):
        for raw in needle_src:
            needle = str(raw).strip().lower()
            if needle and needle in value:
                raise ToolError(f"{target} is inside the agreement's excluded scope ({needle})")
    window = roe.get("testingWindow")
    if isinstance(window, dict):
        now = time.time()
        start, end = window.get("start"), window.get("end")
        if isinstance(start, (int, float)) and not isinstance(start, bool) and now < start:
            raise ToolError("the client's agreed testing window has not started yet")
        if isinstance(end, (int, float)) and not isinstance(end, bool) and now > end:
            raise ToolError("the client's agreed testing window has ended")


@dataclass
class ResolvedRun:
    tool: Tool
    argv: list[str]
    target: str | None
    external: bool
    preset: str | None
    options: dict[str, str]


def resolve_run(
    *,
    tool_key: Any,
    target: Any,
    roe: dict[str, Any] | None,
    preset: Any = None,
    options: dict[str, Any] | None = None,
    interface: Any = None,
    confirmed_authorized: bool = False,
) -> ResolvedRun:
    """Validate a tool request end-to-end and return the resolved argv.

    Raises ``ToolError`` on any problem: unknown tool, missing binary, bad
    option/preset, invalid or out-of-scope target, a missing interface for a
    local tool, or a missing authorization attestation for an external target.
    Nothing is executed here.
    """
    tool = get_tool(str(tool_key or ""))
    if tool is None:
        raise ToolError("unknown tool")
    if not tool.is_available():
        raise ToolError(f"{tool.binary} is not installed on this machine")
    if preset is not None and not isinstance(preset, str):
        raise ToolError("preset must be text")
    chosen = tool.resolve_options(preset, options if isinstance(options, dict) else None)

    validated: str | None = None
    external = False
    if tool.target_kinds:
        validated = validate_target(target, tool.target_kinds)
        check_target_scope(roe, validated)
        external = target_is_external(validated)
        if external and confirmed_authorized is not True:
            raise ToolError(
                "confirm you are authorised to test this external target before running"
            )
    elif target not in (None, ""):
        raise ToolError("this tool does not take a target")

    iface: str | None = None
    if tool.interface_flag is not None:
        if not isinstance(interface, str) or not _INTERFACE.match(interface):
            raise ToolError("a local interface name is required for this tool")
        iface = interface

    argv = build_argv(tool, target=validated, chosen_options=chosen, interface=iface)
    return ResolvedRun(
        tool=tool,
        argv=argv,
        target=validated,
        external=external,
        preset=preset if isinstance(preset, str) else None,
        options=chosen,
    )


# --------------------------------------------------------------------------- #
# Execution
# --------------------------------------------------------------------------- #

DEFAULT_TIMEOUT = 300
MAX_TIMEOUT = 1800
MAX_OUTPUT_BYTES = 256 * 1024


def run_argv(argv: list[str], *, timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Run a prepared argv with no shell; capture output, cap size, enforce a timeout.

    Returns ``{exitCode, output, truncated, timedOut, durationMs}``. The argv is
    executed exactly as given -- a list, ``shell=False`` -- so nothing in it is
    ever re-parsed by a shell.
    """
    timeout = max(1, min(int(timeout), MAX_TIMEOUT))
    started = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(  # noqa: S603 - argv list, shell=False, validated by resolve_run
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        exit_code: int | None = proc.returncode
        output = (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = None
        output = (exc.stdout or "") + (exc.stderr or "") if isinstance(exc.stdout, str) else ""
    except (OSError, ValueError) as exc:
        return {
            "exitCode": None,
            "output": f"failed to launch: {exc}",
            "truncated": False,
            "timedOut": False,
            "durationMs": int((time.monotonic() - started) * 1000),
        }
    truncated = len(output.encode("utf-8", "replace")) > MAX_OUTPUT_BYTES
    if truncated:
        output = output.encode("utf-8", "replace")[:MAX_OUTPUT_BYTES].decode("utf-8", "replace")
        output += "\n…output truncated…"
    return {
        "exitCode": exit_code,
        "output": output,
        "truncated": truncated,
        "timedOut": timed_out,
        "durationMs": int((time.monotonic() - started) * 1000),
    }


# --------------------------------------------------------------------------- #
# Agent-facing catalogue
# --------------------------------------------------------------------------- #


def agent_instruction_section(service_key: str) -> str:
    """A prompt block listing the sanctioned tools + presets for a service.

    Handed to an agentic scan so it runs these vetted tools/presets (which land
    in the pentest record, audit log and report) rather than ad-hoc shell lines.
    Empty for a service with no registered tools (e.g. phishing, which is
    plan-and-analyse only).
    """
    relevant = tools_for_service(service_key)
    if not relevant:
        return ""
    lines = [
        "SANCTIONED TOOLS. Use these allow-listed tools with their named presets "
        "for this service; prefer them over ad-hoc shell commands. Each run is "
        "recorded into this pentest's record, audit log and report.",
    ]
    for tool in relevant:
        presets = "; ".join(f"{p.label} ({key})" for key, p in tool.presets.items())
        note = " [needs root + local hardware]" if tool.needs_root else ""
        lines.append(
            f"- {tool.key}: {tool.description}{note}" + (f" Presets: {presets}." if presets else "")
        )
    lines.append(
        "Run only what the target needs. Do not pass raw flags outside these "
        "presets, and never run a tool against a host in the excluded scope."
    )
    return "\n".join(lines)


__all__ = [
    "DEFAULT_TIMEOUT",
    "MAX_OUTPUT_BYTES",
    "MAX_TIMEOUT",
    "EnumOption",
    "Preset",
    "ResolvedRun",
    "Tool",
    "ToolError",
    "agent_instruction_section",
    "build_argv",
    "check_target_scope",
    "get_tool",
    "missing_binaries",
    "registry_public",
    "resolve_run",
    "run_argv",
    "target_is_external",
    "tools",
    "tools_for_service",
    "validate_target",
]
