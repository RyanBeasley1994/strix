"""The static service catalog and package definitions for client engagements.

This is code, not persisted state: it describes the services the operator sells
(a security health check, website/API/infra pentests, a white-box code review, a
cloud/Kubernetes review) and the three packages that bundle them (Check, Test,
Deep test). Adding a fourth package or a new service later is a matter of adding
an entry here, never restructuring the code that consumes it -- nothing hardcodes
"exactly three packages".

Each service has a ``kind`` that tells the rest of the system how it runs:

* ``strix_scan``  -- a real Strix scan. ``scan`` carries the target type the
  service expects (``url`` or ``code``), the scan mode to launch at, an
  instruction appended to the agent's prompt, and any skills the agent should
  load. The health check and the cloud/K8s review are real scans too: they lean
  on dedicated skills (``health_check`` / ``cloud_k8s_review``) that teach the
  agent which real tools to reach for.
* ``checklist``   -- a fixed, hand-filled list of items (label/status/note). Kept
  for a future service that genuinely has no tooling; none of the services
  shipped today use it, but the shape and the seeding path are supported.
* ``manual_tracker`` -- the website-hardening remediation tracker: no seed
  items, the operator adds remediation items as they do the work.

An engagement snapshots the seed lists at creation time, so editing this catalog
later never retroactively changes an existing engagement.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Literal


ServiceKind = Literal["strix_scan", "checklist", "manual_tracker"]
TargetKind = Literal["url", "code"]
PackageKey = Literal["check", "test", "deep_test"]

# Scan modes accepted by coding-env's runner (runner.MODES). Kept in sync by hand;
# a service that names a mode outside this set would be rejected at job time.
SCAN_MODES = ("quick", "standard", "deep")


@dataclass(frozen=True)
class ScanConfig:
    """How a ``strix_scan`` service launches."""

    target_kind: TargetKind
    mode: str
    # Appended to the agent's prompt so the run is aimed at this service's angle.
    instruction: str = ""
    # Skills the agent should load for this service (bare names under
    # ``strix/skills/<category>/<name>.md``). Surfaced in the instruction so the
    # agent loads them even when its own relevance heuristic would not.
    skills: tuple[str, ...] = ()


@dataclass(frozen=True)
class ChecklistItem:
    """A seed item for a ``checklist`` service."""

    label: str
    # Short, practical hint shown under the label.
    hint: str = ""


# How a service is delivered. ``remote`` runs straight from the platform;
# ``connector`` reaches the client's internal network through a deployed tunnel;
# ``onsite`` needs the operator physically present (or running their own
# campaign) and then uploading what they captured.
Delivery = Literal["remote", "connector", "onsite"]


@dataclass(frozen=True)
class Service:
    key: str
    label: str
    description: str
    kind: ServiceKind
    scan: ScanConfig | None = None
    checklist_seed: tuple[ChecklistItem, ...] = ()
    # Purely a UI-grouping label: the client dashboard groups its board of
    # services into stages ("Recon & hygiene", "Application", ...). Nothing in
    # the backend branches on it.
    stage: str = "Other"
    # How this service reaches the target (see ``Delivery``).
    delivery: Delivery = "remote"
    # Operator-facing setup notes for the connector / on-site part (what to
    # deploy or do before the scan can run). Shown in the UI, never sent to a
    # scan.
    setup: str = ""
    # Artifact types the operator captures on site and uploads for an onsite
    # service (e.g. a handshake capture). The analysis scan runs over the
    # uploaded files; empty for services that need no upload.
    collect: tuple[str, ...] = ()
    # True for connector/onsite work: launching needs an explicit authorization
    # attestation on top of the client's signed scope, because the operator is
    # asserting a real-world permission the platform cannot verify itself.
    requires_auth: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        # Drop empty optionals so the API payload stays tidy. ``requiresAuth`` is
        # camelCased for the frontend to match the request field it drives.
        if self.scan is None:
            data.pop("scan", None)
        if not self.checklist_seed:
            data.pop("checklist_seed", None)
        if self.delivery == "remote":
            data.pop("delivery", None)
        if not self.setup:
            data.pop("setup", None)
        if not self.collect:
            data.pop("collect", None)
        data.pop("requires_auth", None)
        if self.requires_auth:
            data["requiresAuth"] = True
        return data


@dataclass(frozen=True)
class Package:
    key: str
    label: str
    description: str
    service_keys: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
# Services
# --------------------------------------------------------------------------- #

_SERVICES: tuple[Service, ...] = (
    Service(
        key="health_check",
        stage="Recon & hygiene",
        label="Security health check",
        description=(
            "Email spoofing (SPF/DKIM/DMARC), DNS, exposed logins and admin "
            "panels, MFA posture and backup exposure, with a plain-English fix "
            "list."
        ),
        kind="strix_scan",
        scan=ScanConfig(
            target_kind="url",
            # The lightest mode: a health check surveys posture, it is not a deep
            # exploitation pass.
            mode="quick",
            instruction=(
                "This is a SECURITY HEALTH CHECK, not a full exploitation pentest. "
                "Load the health_check skill and follow it: resolve and judge the "
                "domain's SPF, DKIM and DMARC records; look for exposed login/admin "
                "panels; note MFA posture where it is observable; and flag exposed "
                "backups or sensitive files (.git, .env, backup archives). Report "
                "each issue with a short, plain-English fix. Do not attempt "
                "intrusive exploitation."
            ),
            skills=("health_check",),
        ),
    ),
    Service(
        key="web_app_pentest",
        stage="Application",
        label="Website & app penetration test",
        description=(
            "Real exploitation attempts on logins, user data, injection, file "
            "uploads and admin areas."
        ),
        kind="strix_scan",
        scan=ScanConfig(
            target_kind="url",
            mode="standard",
            instruction=(
                "Penetration-test this web application: authentication and session "
                "handling, access control between users, injection (SQL, command, "
                "template), file uploads, and admin areas. Confirm each finding with "
                "a working proof of concept."
            ),
        ),
    ),
    Service(
        key="api_pentest",
        stage="Application",
        label="API penetration test",
        description=(
            "Access to other accounts, weak tokens, missing rate limits and data "
            "leaks across the API surface."
        ),
        kind="strix_scan",
        scan=ScanConfig(
            target_kind="url",
            mode="standard",
            instruction=(
                "Focus on the API surface of this target: broken object/function "
                "level authorization (reaching other accounts' data), weak or "
                "forgeable tokens, missing rate limits, and data leaks. Record each "
                "finding's endpoint and method so API issues are distinguishable "
                "from page issues in the report."
            ),
        ),
    ),
    Service(
        key="external_infra",
        stage="Infrastructure",
        label="External server & infrastructure test",
        description=(
            "Internet-facing servers, firewalls, load balancers and VPNs, exploited where safe."
        ),
        kind="strix_scan",
        scan=ScanConfig(
            target_kind="url",
            mode="standard",
            instruction=(
                "Test the internet-facing infrastructure behind this target: "
                "exposed services and ports, server and framework versions with "
                "known CVEs, firewall/load-balancer/VPN exposure and "
                "misconfiguration. Exploit only where it is safe to do so."
            ),
        ),
    ),
    Service(
        key="whitebox_code_review",
        stage="Code",
        label="White-box code review",
        description=(
            "Read the client's source for auth flaws, injection, leaked secrets "
            "and risky dependencies, confirmed on a test copy."
        ),
        kind="strix_scan",
        scan=ScanConfig(
            target_kind="code",
            mode="deep",
            instruction=(
                "This is a WHITE-BOX source code review. Read the source for "
                "authentication/authorization flaws, injection sinks, hardcoded or "
                "leaked secrets, and risky or known-vulnerable dependencies. For "
                "each issue cite the exact file and line and confirm it against the "
                "code rather than guessing."
            ),
            skills=("source_aware_sast", "dependency_cve_scanning"),
        ),
    ),
    Service(
        key="cloud_k8s_review",
        stage="Cloud",
        label="Cloud & Kubernetes review",
        description=(
            "IAM/permissions, secrets, network rules and exposed dashboards across "
            "cloud accounts and Kubernetes clusters."
        ),
        kind="strix_scan",
        scan=ScanConfig(
            target_kind="url",
            mode="standard",
            instruction=(
                "This is a CLOUD / KUBERNETES security review. Load the "
                "cloud_k8s_review skill and follow it: review IAM/permissions "
                "against least privilege, secrets handling, network rules, and any "
                "management dashboards or APIs exposed to the internet. This needs "
                "the client's own read-only/audit credentials or a kubeconfig, "
                "supplied out-of-band; say so clearly if they are absent rather "
                "than guessing."
            ),
            skills=("cloud_k8s_review",),
        ),
    ),
    Service(
        key="internal_network",
        label="Internal network penetration test",
        description=(
            "Internal-range testing through a deployed connector: host and "
            "service enumeration, default credentials, known CVEs, Active "
            "Directory recon and least-privilege review. Non-destructive."
        ),
        kind="strix_scan",
        stage="Internal network",
        delivery="connector",
        requires_auth=True,
        setup=(
            "Deploy the connector box or VM on the client's LAN, confirm the "
            "tunnel is up, and enter its tunnel-reachable address as the target. "
            "State the CIDR / range to test in the engagement notes."
        ),
        scan=ScanConfig(
            # The runner only accepts url|code targets, so the connector's
            # reachable address is passed as a "url" target and the CIDR/range is
            # stated in the instruction. See INTERNAL_NETWORK_TARGET_NOTE.
            target_kind="url",
            mode="standard",
            instruction=(
                "This is an INTERNAL NETWORK penetration test reached through a "
                "deployed connector. The target value is the connector's "
                "reachable address; the operator states the in-scope CIDR/range "
                "in the engagement notes -- test only within that range. Load the "
                "internal_network skill and follow it: enumerate live hosts and "
                "services, check for default or weak credentials and known CVEs, "
                "run Responder / NetExec / BloodHound-style Active Directory "
                "reconnaissance, and assess least privilege. Take NO destructive "
                "actions (no account lockouts, no disruption of services)."
            ),
            skills=("internal_network",),
        ),
    ),
    Service(
        key="wireless_assessment",
        label="Wireless network assessment",
        description=(
            "Analysis of a WPA/WPA2 handshake captured on site: offline cracking "
            "against a wordlist, encryption and rogue-AP exposure, with a fix list."
        ),
        kind="strix_scan",
        stage="Wireless",
        delivery="onsite",
        requires_auth=True,
        collect=(
            "WPA/WPA2 handshake capture (.pcap/.cap/.hccapx/.22000)",
            "In-scope SSID/BSSID list (.txt/.csv)",
        ),
        setup=(
            "Capture the handshake on site with a monitor-mode adapter against an "
            "in-scope SSID, then upload the capture and the SSID/BSSID list."
        ),
        scan=ScanConfig(
            # Analysis runs over the engagement's uploaded-artifacts directory for
            # this service (a "code" target); nothing is captured remotely.
            target_kind="code",
            mode="standard",
            instruction=(
                "This is a WIRELESS assessment that analyses artifacts captured on "
                "site (the target is the uploaded-artifacts directory). Attempt to "
                "crack the provided WPA/WPA2 handshake with hashcat against a "
                "provided wordlist, judge the encryption strength and any rogue-AP "
                "or evil-twin exposure indicated by the capture, and report each "
                "issue with a plain-English fix. Work only with the uploaded "
                "files; do not attempt any live wireless attack."
            ),
        ),
    ),
    Service(
        key="phishing_simulation",
        label="Phishing simulation (analysis)",
        description=(
            "Planning and analysis of an authorized phishing awareness campaign. "
            "Strix plans scenarios and analyses the operator's campaign results "
            "ONLY -- it does not build, host or serve phishing pages and does not "
            "impersonate any real brand or person. The operator runs the campaign "
            "on their own platform with the client's written consent."
        ),
        kind="strix_scan",
        stage="People",
        delivery="onsite",
        requires_auth=True,
        collect=(
            "Campaign results export (.csv/.json/.txt)",
            "Authorized scope: domain + employee list with consent (.csv/.txt)",
        ),
        setup=(
            "Run the authorized campaign on your own phishing tooling with the "
            "client's written consent, then upload the results export."
        ),
        scan=ScanConfig(
            target_kind="code",
            mode="standard",
            instruction=(
                "This is a PHISHING SIMULATION analysis. You plan scenarios and "
                "analyse results ONLY. You do NOT build, host or serve phishing "
                "pages, write credential-harvesting pages, or impersonate any real "
                "brand or person -- the operator ran the campaign on their own "
                "platform with the client's written consent. The target is the "
                "uploaded-artifacts directory holding the campaign results export "
                "and the authorized scope. Summarise open / click / submit rates, "
                "flag high-risk patterns (departments, pretexts, repeat clickers), "
                "and produce a security-awareness training writeup with concrete "
                "recommendations."
            ),
        ),
    ),
    Service(
        key="physical_social",
        label="Physical & social engineering review",
        description=(
            "On-site physical and social-engineering checks, recorded by the "
            "operator: tailgating, badge cloning, reception pretexting, visitor "
            "controls and clean-desk / screen-lock hygiene."
        ),
        kind="checklist",
        stage="People",
        delivery="onsite",
        requires_auth=True,
        setup=(
            "Perform the authorized on-site assessment and record the result of "
            "each check with notes."
        ),
        checklist_seed=(
            ChecklistItem(
                label="Tailgating / piggybacking",
                hint="Could you follow staff through a controlled door without a badge?",
            ),
            ChecklistItem(
                label="Badge cloning",
                hint="Were RFID/proximity badges cloneable or reusable?",
            ),
            ChecklistItem(
                label="Reception pretext",
                hint="Did a pretext (delivery, contractor, new starter) get you past reception?",
            ),
            ChecklistItem(
                label="Visitor controls",
                hint="Are visitors signed in, escorted and badged?",
            ),
            ChecklistItem(
                label="Clean-desk / screen-lock",
                hint="Unattended unlocked machines, passwords on desks, sensitive printouts?",
            ),
        ),
    ),
    Service(
        key="wstg_coverage",
        label="WSTG coverage",
        description=(
            "Methodology checklist tracking coverage against the OWASP Web "
            "Security Testing Guide (WSTG v4.2). Mark each category as you work it "
            "so the report shows exactly what was and wasn't tested."
        ),
        kind="checklist",
        stage="Methodology",
        delivery="remote",
        checklist_seed=(
            ChecklistItem(
                label="Information gathering (WSTG-INFO)",
                hint="Fingerprint server/framework, map the app, find entry points, leaked info via search engines and metafiles.",
            ),
            ChecklistItem(
                label="Configuration & deployment (WSTG-CONF)",
                hint="TLS config, allowed HTTP methods, security headers, exposed admin interfaces, old/backup files, cloud storage.",
            ),
            ChecklistItem(
                label="Identity management (WSTG-IDNT)",
                hint="Role definitions, registration/provisioning, account enumeration, weak username policy.",
            ),
            ChecklistItem(
                label="Authentication (WSTG-ATHN)",
                hint="Credentials over TLS, default creds, lockout, bypass, password reset/change, MFA, remember-me.",
            ),
            ChecklistItem(
                label="Authorization (WSTG-ATHZ)",
                hint="Directory traversal, privilege escalation, insecure direct object references (IDOR), OAuth flaws.",
            ),
            ChecklistItem(
                label="Session management (WSTG-SESS)",
                hint="Cookie attributes, session fixation, CSRF, logout/timeout, session puzzling, JWT handling.",
            ),
            ChecklistItem(
                label="Input validation (WSTG-INPV)",
                hint="Reflected/stored XSS, SQL and other injection, SSTI, SSRF, host/header injection, HTTP smuggling.",
            ),
            ChecklistItem(
                label="Error handling (WSTG-ERRH)",
                hint="Verbose errors, stack traces and error codes that leak internal detail.",
            ),
            ChecklistItem(
                label="Weak cryptography (WSTG-CRYP)",
                hint="Weak TLS, padding oracle, sensitive data sent in clear, weak/rolled-your-own encryption.",
            ),
            ChecklistItem(
                label="Business logic (WSTG-BUSL)",
                hint="Logic bypasses, request forgery/tampering, malicious file upload, process-timing and workflow abuse.",
            ),
            ChecklistItem(
                label="Client-side (WSTG-CLNT)",
                hint="DOM XSS, JS/CSS injection, clickjacking, CORS misconfig, postMessage, WebSockets, open redirect.",
            ),
            ChecklistItem(
                label="API testing (WSTG-APIT)",
                hint="REST and GraphQL specifics: auth, object-level authorization, rate limits, mass assignment.",
            ),
        ),
    ),
)

_SERVICE_BY_KEY: dict[str, Service] = {s.key: s for s in _SERVICES}

# The internal-network target convention, documented once: the runner accepts
# only url|code targets, so a connector engagement passes the connector's
# reachable address as a "url" target and states the in-scope CIDR/range in the
# instruction. No new target kind and no runner change.
INTERNAL_NETWORK_TARGET_NOTE = (
    "internal_network uses target_kind='url' for the connector's reachable "
    "address; the CIDR/range to test is stated in the instruction."
)


# --------------------------------------------------------------------------- #
# Packages
# --------------------------------------------------------------------------- #

_PACKAGES: tuple[Package, ...] = (
    Package(
        key="check",
        label="Check",
        description="A security health check with a plain-English fix list.",
        service_keys=("health_check",),
    ),
    Package(
        key="test",
        label="Test",
        description="Website & app, API and external infrastructure penetration tests.",
        service_keys=("web_app_pentest", "api_pentest", "external_infra"),
    ),
    Package(
        key="deep_test",
        label="Deep test",
        description=(
            "Everything in Test, plus a white-box code review and a cloud/Kubernetes review."
        ),
        service_keys=(
            "web_app_pentest",
            "api_pentest",
            "external_infra",
            "whitebox_code_review",
            "cloud_k8s_review",
        ),
    ),
)

_PACKAGE_BY_KEY: dict[str, Package] = {p.key: p for p in _PACKAGES}


# --------------------------------------------------------------------------- #
# Public accessors
# --------------------------------------------------------------------------- #


def packages() -> tuple[Package, ...]:
    return _PACKAGES


def package(key: str) -> Package | None:
    return _PACKAGE_BY_KEY.get(key)


def all_services() -> tuple[Service, ...]:
    return _SERVICES


def service(key: str) -> Service | None:
    return _SERVICE_BY_KEY.get(key)


def engagement_services() -> list[Service]:
    """Every service a pentest (engagement) exposes: the whole catalog, always.

    Engagements are no longer gated by a package tier -- a client's pentest gets
    every check available. Packages survive only as sales/pricing labels.
    """
    return list(_SERVICES)


def services_for_package(key: str) -> list[Service]:
    pkg = _PACKAGE_BY_KEY.get(key)
    if pkg is None:
        return []
    return [_SERVICE_BY_KEY[k] for k in pkg.service_keys if k in _SERVICE_BY_KEY]


def catalog_payload() -> dict[str, Any]:
    """The whole catalog as plain JSON for the frontend."""
    return {
        "packages": [p.to_dict() for p in _PACKAGES],
        "services": [s.to_dict() for s in _SERVICES],
    }


def seed_checklist(service_key: str) -> list[dict[str, Any]]:
    """A fresh checklist for a ``checklist`` service, seeded from the catalog."""
    svc = _SERVICE_BY_KEY.get(service_key)
    if svc is None or svc.kind != "checklist":
        return []
    return [
        {"label": item.label, "hint": item.hint, "status": "not_checked", "note": ""}
        for item in svc.checklist_seed
    ]


__all__ = [
    "INTERNAL_NETWORK_TARGET_NOTE",
    "SCAN_MODES",
    "ChecklistItem",
    "Delivery",
    "Package",
    "ScanConfig",
    "Service",
    "all_services",
    "catalog_payload",
    "engagement_services",
    "package",
    "packages",
    "seed_checklist",
    "service",
    "services_for_package",
]
