import type { Vulnerability } from "@/types/issues";
import {
  parseRunJson,
  parseVulnerabilitiesJson,
  type ParsedRunSummary,
} from "@/lib/local-run-parser";

/**
 * Data seam for the local viewer: fetches against the local Python server's
 * JSON endpoints (same origin, relative URLs), producing the in-memory
 * `LoadedRun` shape the UI renders plus a `finished` flag driving live polling.
 *
 * The server serves a live in-progress run and a finished one identically; the
 * only signal is `run.finished`.
 */

/** A transcript agent as emitted by GET /api/transcript (already parsed). */
export interface TranscriptAgent {
  id: string;
  name: string;
  parent_id: string | null;
  status: string;
  created_at: string;
  updated_at: string;
}

/** Chat/tool event data as emitted by GET /api/transcript. */
export interface TranscriptEvent {
  id: string;
  type: "chat" | "tool";
  agent_id: string;
  timestamp: string;
  version: number;
  data: Record<string, unknown>;
}

export interface Transcript {
  agents: TranscriptAgent[];
  events: TranscriptEvent[];
  approval_history?: ApprovalHistoryEntry[];
}

export interface ApprovalHistoryEntry {
  agent_id: string;
  content: string;
  timestamp: string;
  summary?: string;
}

export interface PendingApproval {
  approval_id: string;
  agent_id: string;
  agent_name: string;
  reason: string | null;
  summary: string;
  expires_at: string;
}

export interface ApprovalState {
  pending: PendingApproval[];
  can_decide: boolean;
  on_timeout?: string;
}

export async function fetchApprovals(runName?: string | null): Promise<ApprovalState> {
  return await getJson("/api/approvals" + runQuery(runName)) as ApprovalState;
}

export async function decideApproval(approvalId: string, approved: boolean, runName?: string | null) {
  return postJson("/api/approvals/decide", { approval_id: approvalId, approved, run: runName });
}

/**
 * One MCP connection's non-secret status, as persisted to run.json by the
 * engine under `mcp_connection_status` and surfaced verbatim by GET /api/run.
 * Only name / provider / tool_count / dead ride here; never config, url, or
 * token. `dead` means the connection's live session gave up reconnecting.
 */
export interface McpConnectionStatus {
  name: string;
  provider: string | null;
  toolCount: number;
  dead: boolean;
}

/**
 * Read the MCP connection roster out of a raw run record. Tolerates the field
 * being absent (older runs, or a run with no MCP) and any malformed entry,
 * yielding an empty list rather than throwing.
 */
export function parseMcpConnectionStatus(raw: Record<string, unknown>): McpConnectionStatus[] {
  const list = raw?.mcp_connection_status;
  if (!Array.isArray(list)) return [];
  return list.flatMap((entry) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) return [];
    const record = entry as Record<string, unknown>;
    const name = typeof record.name === "string" ? record.name.trim() : "";
    if (!name) return [];
    const provider = typeof record.provider === "string" && record.provider.trim() ? record.provider.trim() : null;
    const toolCount = typeof record.tool_count === "number" ? record.tool_count : 0;
    const dead = record.dead === true;
    return [{ name, provider, toolCount, dead }];
  });
}

export interface LoadedRun {
  summary: ParsedRunSummary;
  /** Whole raw run record (for llm_usage, targets_info details, etc.). */
  raw: Record<string, unknown>;
  finished: boolean;
  vulnerabilities: Vulnerability[];
  reportMarkdown: string | null;
  transcript: Transcript;
}

async function getJson(path: string): Promise<unknown> {
  const res = await fetch(path, { cache: "no-store" });
  if (!res.ok) throw new Error(`${path} responded ${res.status}`);
  return res.json();
}

/** Build a ``?run=<name>`` suffix for run-scoped data endpoints. */
function runQuery(runName?: string | null): string {
  return runName ? `?run=${encodeURIComponent(runName)}` : "";
}

export async function fetchRunSummary(runName?: string | null): Promise<{
  summary: ParsedRunSummary;
  raw: Record<string, unknown>;
  finished: boolean;
}> {
  const raw = (await getJson("/api/run" + runQuery(runName))) as Record<string, unknown>;
  // parseRunJson tolerates extra keys and takes raw TEXT.
  const summary = parseRunJson(JSON.stringify(raw));
  const finished = raw.finished === true;
  return { summary, raw, finished };
}

export async function fetchVulnerabilities(
  runId: string | null,
  runName?: string | null
): Promise<Vulnerability[]> {
  const arr = await getJson("/api/vulnerabilities" + runQuery(runName));
  return parseVulnerabilitiesJson(JSON.stringify(arr), runId);
}

export async function fetchReportMarkdown(runName?: string | null): Promise<string | null> {
  const obj = (await getJson("/api/report" + runQuery(runName))) as { markdown?: string };
  return obj?.markdown ?? null;
}

export async function fetchTranscript(runName?: string | null): Promise<Transcript> {
  const obj = (await getJson("/api/transcript" + runQuery(runName))) as Partial<Transcript>;
  return {
    agents: Array.isArray(obj?.agents) ? obj.agents : [],
    events: Array.isArray(obj?.events) ? obj.events : [],
    approval_history: Array.isArray(obj?.approval_history) ? obj.approval_history : [],
  };
}

/** One-shot fetch of every endpoint (used on mount and on final settle). */
export async function fetchAll(runName?: string | null): Promise<LoadedRun> {
  const { summary, raw, finished } = await fetchRunSummary(runName);
  const [vulnerabilities, reportMarkdown, transcript] = await Promise.all([
    fetchVulnerabilities(summary.runId, runName).catch(() => [] as Vulnerability[]),
    fetchReportMarkdown(runName).catch(() => null),
    fetchTranscript(runName).catch(() => ({ agents: [], events: [] }) as Transcript),
  ]);
  return { summary, raw, finished, vulnerabilities, reportMarkdown, transcript };
}

// ---------------------------------------------------------------------------
// Run history + email auth + report send
//
// These endpoints back the "Your runs" sidebar section. Auth and report-send
// responses carry a meaningful JSON body on non-2xx statuses (an ``error``
// code), so they read the body regardless of status rather than throwing.
// ---------------------------------------------------------------------------

export interface RunSeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface RunListEntry {
  name: string;
  target: string | null;
  scan_mode: string | null;
  status: string | null;
  start_time: string | null;
  end_time: string | null;
  finished: boolean;
  severity_counts: RunSeverityCounts;
}

export interface RunsPayload {
  locked: boolean;
  count: number;
  runs: RunListEntry[];
}

export interface AuthStatus {
  verified: boolean;
  email: string | null;
}

export type OtpStartResult = { ok: true } | { ok: false; error: string };
export type OtpVerifyResult =
  | { verified: true; email: string }
  | { verified: false; error: string };
export type SendReportResult =
  | { ok: true; password: string; filename: string }
  | { ok: false; error: string };

async function postJson(
  path: string,
  body: Record<string, unknown>
): Promise<{ ok: boolean; status: number; data: Record<string, unknown> }> {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    cache: "no-store",
  });
  let data: Record<string, unknown> = {};
  try {
    const parsed = await res.json();
    if (parsed && typeof parsed === "object") data = parsed as Record<string, unknown>;
  } catch {
    /* empty or non-JSON body */
  }
  return { ok: res.ok, status: res.status, data };
}

export async function fetchRuns(): Promise<RunsPayload> {
  const obj = (await getJson("/api/runs")) as Partial<RunsPayload>;
  return {
    locked: obj?.locked ?? true,
    count: typeof obj?.count === "number" ? obj.count : 0,
    runs: Array.isArray(obj?.runs) ? (obj.runs as RunListEntry[]) : [],
  };
}

export interface Capabilities {
  can_steer: boolean;
}

export type SteerResult = { ok: true; resumeRequested?: boolean } | { ok: false; error: string };

/** GET /api/capabilities. can_steer is true only inside a live in-TUI scan. */
export async function fetchCapabilities(): Promise<Capabilities> {
  const obj = (await getJson("/api/capabilities")) as Partial<Capabilities>;
  return { can_steer: obj?.can_steer === true };
}

/** POST /api/agents/steer. Sends a steering instruction to a running agent. */
export async function steerAgent(
  agentId: string,
  message: string,
  runName: string | null
): Promise<SteerResult> {
  const { ok, data } = await postJson("/api/agents/steer", {
    agent_id: agentId,
    message,
    ...(runName ? { run: runName } : {}),
  });
  if (ok && data.ok === true) return { ok: true, resumeRequested: data.resumeRequested === true };
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export interface ManagerFindingState {
  /** `requested`: left for Tendril to pick up. `sent`: Tendril put it in the project manager's chat. */
  status: "requested" | "sent";
  requested_at: number | null;
  sent_at: number | null;
  project: string | null;
}

/** GET /api/findings/manager: where each finding handed to the Tendril manager stands, by finding id. */
export async function fetchManagerStates(runName?: string | null): Promise<Record<string, ManagerFindingState>> {
  const obj = (await getJson("/api/findings/manager" + runQuery(runName))) as {
    findings?: Record<string, ManagerFindingState>;
  };
  return obj.findings ?? {};
}

/** POST /api/findings/manager: hand a finding to the Tendril manager (Tendril picks it up and sends it). */
export async function sendFindingToManager(
  findingId: string,
  title: string,
  message: string,
  runName: string | null
): Promise<{ ok: true; status: "requested" | "sent" } | { ok: false; error: string }> {
  const { ok, data } = await postJson("/api/findings/manager", {
    finding_id: findingId,
    title,
    message,
    ...(runName ? { run: runName } : {}),
  });
  if (ok && data.ok === true) return { ok: true, status: data.status === "sent" ? "sent" : "requested" };
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export interface DeeperOptions {
  /** What to focus on; blank asks for a general "search deeper". */
  message?: string;
  mode?: "quick" | "standard" | "deep";
  /** Dollars. */
  budget?: number;
  /** Minutes. */
  minutes?: number;
  /** Off by default: actually breach and extract data for every finding, not just prove it. */
  aggressive?: boolean;
}

/** POST /api/run/resume: resume a finished run to search deeper, with an optional focus, depth and caps. */
export async function requestDeeperResume(
  runName: string | null,
  options: DeeperOptions
): Promise<{ ok: true } | { ok: false; error: string }> {
  const { ok, data } = await postJson("/api/run/resume", { run: runName, ...options });
  if (ok && data.ok === true) return { ok: true };
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export type SubmitFeedbackResult = { ok: true } | { ok: false; error: string };

/**
 * POST /api/feedback. Sends a feedback message plus a work email (no
 * verification) to the local server, which relays it to Strix.
 */
export async function submitFeedback(
  message: string,
  email: string
): Promise<SubmitFeedbackResult> {
  const { ok, data } = await postJson("/api/feedback", { message, email });
  if (ok && data.ok === true) return { ok: true };
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export async function fetchAuthStatus(): Promise<AuthStatus> {
  const obj = (await getJson("/api/auth/status")) as Partial<AuthStatus>;
  return { verified: obj?.verified === true, email: obj?.email ?? null };
}

export async function otpStart(email: string): Promise<OtpStartResult> {
  const { ok, data } = await postJson("/api/auth/otp/start", { email });
  if (ok && data.ok === true) return { ok: true };
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export async function otpVerify(email: string, code: string): Promise<OtpVerifyResult> {
  const { ok, data } = await postJson("/api/auth/otp/verify", { email, code });
  if (ok && data.verified === true) {
    return { verified: true, email: String(data.email ?? email) };
  }
  return { verified: false, error: String(data.error ?? "invalid_code") };
}

export async function forgetAuth(): Promise<void> {
  await postJson("/api/auth/forget", {});
}

// ---------------------------------------------------------------------------
// Pentest-as-a-service: catalog, clients, engagements, ad-hoc runs
// ---------------------------------------------------------------------------

export type ServiceKind = "strix_scan" | "checklist" | "manual_tracker";

/** How a service is delivered: in a container, via a drop box, or on-site. */
export type Delivery = "remote" | "connector" | "onsite";

export interface ServiceScan {
  target_kind: "url" | "code";
  mode: string;
  instruction: string;
  skills: string[];
}

export interface CatalogService {
  key: string;
  label: string;
  description: string;
  kind: ServiceKind;
  /** Grouping label for the pentest board ("Application", "Wireless", ...). */
  stage?: string;
  /** remote (default, omitted by the API), connector (drop box) or onsite. */
  delivery?: Delivery;
  /** Operator setup notes for a connector/on-site service. */
  setup?: string;
  /** What the operator collects on-site to feed back in. */
  collect?: string[];
  /** The operator must attest real-world authorization before this can start. */
  requiresAuth?: boolean;
  scan?: ServiceScan;
  checklist_seed?: { label: string; hint: string }[];
}

export interface CatalogPackage {
  key: string;
  label: string;
  description: string;
  service_keys: string[];
}

export interface Catalog {
  packages: CatalogPackage[];
  services: CatalogService[];
}

export interface Client {
  id: string;
  name: string;
  createdAt: number;
  /** Own infrastructure: pentests skip the signed-contract requirement. */
  internal?: boolean;
  engagementCount?: number;
  activeEngagement?: { id: string; name: string } | null;
  openFindings?: RunSeverityCounts;
  running?: number;
  lastActivity?: number | null;
}

export interface AgreementFile {
  filename: string;
  size: number;
  sha256: string;
  uploadedAt: number;
}

export interface Agreement {
  excludedHosts: string[];
  techniqueRestrictions: string;
  dataHandling: string;
  testingWindow?: { start: number; end: number };
  updatedAt?: number;
}

export interface ScanRun {
  service_key: string;
  job_id: string;
  run_name: string | null;
  started_at: number;
  retest?: boolean;
  state?: string | null;
  target_kind?: string;
  target_value?: string;
  /** Set on "ask" runs. */
  title?: string;
  instruction?: string;
  /** Unix seconds: a scan queued to launch at this time, not yet started. */
  scheduledFor?: number;
  contractVersion?: number;
}

export interface ChecklistItem {
  label: string;
  hint?: string;
  status: "not_checked" | "pass" | "fail" | "n_a";
  note: string;
}

export interface HardeningItem {
  id: string;
  description: string;
  findingId: string | null;
  status: "not_started" | "in_progress" | "done" | "client_declined";
  note: string;
}

export interface Engagement {
  id: string;
  clientId: string;
  name?: string;
  reviews?: Record<string, { reviewedAt: number; note?: string } | undefined>;
  /** A label only: "pentest" today, or a legacy "check" | "test" | "deep_test". */
  package: string;
  createdAt: number;
  status: string;
  roe: Agreement | null;
  roeHistory?: { roe: Agreement | null; replacedAt: number }[];
  scanRuns: ScanRun[];
  checklists: Record<string, ChecklistItem[]>;
  hardeningItems: HardeningItem[];
  retestDone: boolean;
  /** The built-in Juice Shop demo pentest: scans carry the demo flag and may
   * reach the practice target. demoTarget is the pre-filled target URL. */
  demo?: boolean;
  demoTarget?: string;
}

export type ContractStatus = "draft" | "sent" | "signed" | "expired";

export interface ContractParty {
  name: string;
  role: string;
  email: string;
  phone: string;
}

export interface ContractScope {
  domains: string[];
  urls: string[];
  ipRanges: string[];
  apps: string[];
  apis: string[];
}

export interface Contract {
  id: string;
  groupId: string;
  version: number;
  clientId: string;
  status: ContractStatus;
  createdAt: number;
  updatedAt: number;
  signedAt: number | null;
  client: {
    legalName: string;
    companyNumber: string;
    address: string;
    signatoryName: string;
    signatoryRole: string;
    signatoryEmail: string;
  };
  business: { name: string; address: string; contact: string; contactEmail: string };
  inScope: ContractScope;
  outOfScope: { systems: string[]; actions: string[] };
  thirdParties: {
    name: string;
    service: string;
    permissionNeeded: boolean;
    permissionObtained: boolean;
  }[];
  testTypes: string[];
  schedule: {
    start?: number;
    end?: number;
    hoursStart?: string;
    hoursEnd?: string;
    timezone?: string;
  };
  testAccounts: { label: string; role: string }[];
  emergencyContacts: { client: ContractParty; us: ContractParty };
  aiProviders: string[];
  commercials: {
    price: string;
    paymentTerms: string;
    deliverables: string[];
    retestIncluded: boolean;
  };
  notes: string;
}

/** What the form sends: any subset of a contract's editable fields. */
export type ContractInput = Record<string, unknown>;

export interface ClientDetail {
  client: Client;
  agreement: Agreement | null;
  agreementFile?: AgreementFile | null;
  contracts: Contract[];
  engagements: Engagement[];
  runs: ScanRun[];
}

export interface EngagementDetail {
  engagement: Engagement;
  client: Client | null;
  services: CatalogService[];
}

type ApiResult<T> = { ok: true; data: T } | { ok: false; error: string };

async function okPost<T>(path: string, body: Record<string, unknown>): Promise<ApiResult<T>> {
  const { ok, data } = await postJson(path, body);
  if (ok) return { ok: true, data: data as T };
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export async function fetchCatalog(): Promise<Catalog> {
  const obj = (await getJson("/api/catalog")) as Partial<Catalog>;
  return {
    packages: Array.isArray(obj?.packages) ? obj.packages : [],
    services: Array.isArray(obj?.services) ? obj.services : [],
  };
}

export async function fetchClients(): Promise<Client[]> {
  const obj = (await getJson("/api/clients")) as { clients?: Client[] };
  return Array.isArray(obj?.clients) ? obj.clients : [];
}

export async function fetchClient(id: string): Promise<ClientDetail> {
  return (await getJson(`/api/clients/${encodeURIComponent(id)}`)) as ClientDetail;
}

export async function createClient(name: string): Promise<ApiResult<{ client: Client }>> {
  return okPost("/api/clients", { name });
}

/** Mark a client as your own infrastructure (pentests skip the signed-contract gate). */
export async function setClientInternal(
  clientId: string,
  internal: boolean
): Promise<ApiResult<{ internal: boolean }>> {
  return okPost(`/api/clients/${encodeURIComponent(clientId)}/internal`, { internal });
}

/** Create (or reuse) the built-in Juice Shop demo client + black-box pentest. */
export async function setupDemo(): Promise<
  ApiResult<{ clientId: string; engagementId: string; target: string }>
> {
  return okPost("/api/demo/setup", {});
}

export async function saveAgreement(
  clientId: string,
  agreement: Partial<Agreement>
): Promise<ApiResult<{ agreement: Agreement }>> {
  return okPost(`/api/clients/${encodeURIComponent(clientId)}/agreement`, agreement);
}

export async function clearAgreement(clientId: string): Promise<ApiResult<unknown>> {
  return okPost(`/api/clients/${encodeURIComponent(clientId)}/agreement`, { clear: true });
}

/** Create a pentest for a client. It exposes every service; no package picks a subset. */
export async function createEngagement(
  clientId: string,
  name: string
): Promise<ApiResult<{ engagement: Engagement }>> {
  return okPost(`/api/clients/${encodeURIComponent(clientId)}/engagements`, { name });
}

export function agreementFileUrl(clientId: string): string {
  return `/api/clients/${encodeURIComponent(clientId)}/agreement/file`;
}

export async function uploadAgreementFile(
  clientId: string,
  file: File
): Promise<ApiResult<{ agreementFile: AgreementFile }>> {
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(new Error("Could not read that file."));
    reader.readAsDataURL(file);
  });
  return okPost(agreementFileUrl(clientId), {
    filename: file.name,
    contentBase64: dataUrl.slice(dataUrl.indexOf(",") + 1),
  });
}

// --- Contracts ------------------------------------------------------------ //

function contractsBase(clientId: string): string {
  return `/api/clients/${encodeURIComponent(clientId)}/contracts`;
}

export async function createContract(
  clientId: string,
  body: ContractInput
): Promise<ApiResult<{ contract: Contract }>> {
  return okPost(contractsBase(clientId), body);
}

export async function updateContractDraft(
  clientId: string,
  contractId: string,
  body: ContractInput
): Promise<ApiResult<{ contract: Contract }>> {
  return okPost(`${contractsBase(clientId)}/${encodeURIComponent(contractId)}`, body);
}

export async function newContractVersion(
  clientId: string,
  contractId: string,
  body: ContractInput
): Promise<ApiResult<{ contract: Contract }>> {
  return okPost(`${contractsBase(clientId)}/${encodeURIComponent(contractId)}/version`, body);
}

export async function setContractStatus(
  clientId: string,
  contractId: string,
  status: ContractStatus
): Promise<ApiResult<{ contract: Contract }>> {
  return okPost(`${contractsBase(clientId)}/${encodeURIComponent(contractId)}/status`, { status });
}

export function contractDraftPdfUrl(clientId: string, contractId: string): string {
  return `${contractsBase(clientId)}/${encodeURIComponent(contractId)}/draft.pdf`;
}

export function contractSignedPdfUrl(clientId: string, contractId: string): string {
  return `${contractsBase(clientId)}/${encodeURIComponent(contractId)}/signed.pdf`;
}

export async function uploadSignedContract(
  clientId: string,
  contractId: string,
  file: File
): Promise<ApiResult<{ contract: Contract }>> {
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(new Error("Could not read that file."));
    reader.readAsDataURL(file);
  });
  return okPost(`${contractsBase(clientId)}/${encodeURIComponent(contractId)}/signed-file`, {
    contentBase64: dataUrl.slice(dataUrl.indexOf(",") + 1),
  });
}

/** A finding with the scan it came from. Ids repeat between runs; `key` does not. */
export type PentestFinding = Vulnerability & {
  key: string;
  runName: string;
  serviceKey: string;
  jobId: string;
};

export async function fetchPentestFindings(engagementId: string): Promise<PentestFinding[]> {
  const obj = (await getJson(`/api/engagements/${encodeURIComponent(engagementId)}/findings`)) as {
    findings?: Record<string, unknown>[];
  };
  return (obj.findings ?? []).flatMap((raw) => {
    const [parsed] = parseVulnerabilitiesJson(JSON.stringify([raw]), null);
    if (!parsed) return [];
    const runName = String(raw.runName ?? "");
    return [
      {
        ...parsed,
        runName,
        serviceKey: String(raw.serviceKey ?? ""),
        jobId: String(raw.jobId ?? ""),
        key: String(raw.key ?? `${runName}:${parsed.id}`),
      },
    ];
  });
}

export async function reviewService(
  engagementId: string,
  body: { service_key: string; reviewed: boolean; note?: string }
): Promise<ApiResult<{ engagement: Engagement }>> {
  return okPost(`/api/engagements/${encodeURIComponent(engagementId)}/services/review`, body);
}

/** How a tested surface closed, turned into a tick/cross/warning in the UI. */
export type CoverageVerdict = "pass" | "fail" | "na" | "followup";

/** One coverage entry: a surface the agent assessed and how it closed. */
export interface CoverageEntry {
  surface: string;
  riskArea: string;
  outcome: string;
  outcomeLabel: string;
  verdict: CoverageVerdict;
  evidence: string;
  recordedBy: string;
  runName: string;
  serviceKey: string | null;
  key: string;
}

export interface PentestCoverage {
  entries: CoverageEntry[];
  counts: Record<string, number>;
}

export async function fetchPentestCoverage(engagementId: string): Promise<PentestCoverage> {
  const obj = (await getJson(
    `/api/engagements/${encodeURIComponent(engagementId)}/coverage`
  )) as Partial<PentestCoverage>;
  return { entries: obj.entries ?? [], counts: obj.counts ?? {} };
}

export type AuditKind = "tool" | "message" | "approval" | "operator";

export interface AuditEntry {
  id: string;
  ts: string;
  kind: AuditKind;
  actor: string;
  summary: string;
  detail?: unknown;
  runName?: string | null;
  serviceKey?: string | null;
}

export interface AuditPage {
  entries: AuditEntry[];
  total: number;
  page: number;
  pageSize: number;
  chainValid?: boolean;
}

function auditQuery(filters: { kind: string; q: string }, page?: number, pageSize?: number): string {
  const params = new URLSearchParams();
  if (page) params.set("page", String(page));
  if (pageSize) params.set("page_size", String(pageSize));
  if (filters.kind) params.set("kind", filters.kind);
  if (filters.q) params.set("q", filters.q);
  return params.toString();
}

export async function fetchAudit(
  engagementId: string,
  filters: { kind: string; q: string },
  page: number,
  pageSize: number
): Promise<AuditPage> {
  return (await getJson(
    `/api/engagements/${encodeURIComponent(engagementId)}/audit?${auditQuery(filters, page, pageSize)}`
  )) as AuditPage;
}

export function auditCsvUrl(engagementId: string, filters: { kind: string; q: string }): string {
  return `/api/engagements/${encodeURIComponent(engagementId)}/audit.csv?${auditQuery(filters)}`;
}

/** Re-apply the client's current agreement to an engagement (old snapshot kept in roeHistory). */
export async function refreshEngagementRoe(
  engagementId: string
): Promise<ApiResult<{ engagement: Engagement }>> {
  return okPost(`/api/engagements/${encodeURIComponent(engagementId)}/roe`, {});
}

export async function fetchEngagement(id: string): Promise<EngagementDetail> {
  return (await getJson(`/api/engagements/${encodeURIComponent(id)}`)) as EngagementDetail;
}

export async function startService(
  engagementId: string,
  body: Record<string, unknown>
): Promise<ApiResult<{ engagement: Engagement }>> {
  return okPost(`/api/engagements/${encodeURIComponent(engagementId)}/services/start`, body);
}

export async function runRetest(
  engagementId: string,
  body: Record<string, unknown>
): Promise<ApiResult<{ engagement: Engagement }>> {
  return okPost(`/api/engagements/${encodeURIComponent(engagementId)}/retest`, body);
}

export async function updateChecklistItem(
  engagementId: string,
  body: Record<string, unknown>
): Promise<ApiResult<{ engagement: Engagement }>> {
  return okPost(`/api/engagements/${encodeURIComponent(engagementId)}/checklist`, body);
}

export async function saveHardeningItem(
  engagementId: string,
  body: Record<string, unknown>
): Promise<ApiResult<{ engagement: Engagement }>> {
  return okPost(`/api/engagements/${encodeURIComponent(engagementId)}/hardening`, body);
}

export interface AdhocResult {
  job_id: string;
  run_name: string | null;
  clientId: string | null;
}

export async function startAdhocScan(
  body: Record<string, unknown>
): Promise<ApiResult<AdhocResult>> {
  return okPost("/api/scans/adhoc", body);
}

// ---------------------------------------------------------------------------
// Tool registry: run one allow-listed tool inside a pentest, and list past runs
// ---------------------------------------------------------------------------

export interface ToolOption {
  label: string;
  choices: string[];
  default: string;
}

export interface ToolPreset {
  key: string;
  label: string;
  description: string;
  /** Option name → chosen value. */
  options: Record<string, string>;
}

export interface ToolSpec {
  key: string;
  label: string;
  description: string;
  binary: string;
  /** False when the binary isn't installed in this environment. */
  available: boolean;
  delivery: Delivery;
  needsRoot: boolean;
  targetKinds: string[];
  needsInterface: boolean;
  services: string[];
  options: Record<string, ToolOption>;
  presets: ToolPreset[];
}

export interface ToolRun {
  runId: string;
  tool: string;
  label: string;
  target: string | null;
  preset: string | null;
  options: Record<string, string>;
  argv: string[];
  exitCode: number | null;
  timedOut: boolean;
  truncated: boolean;
  durationMs: number;
  ranAt: number;
  actor: string;
  outputFile?: string;
  output?: string;
}

export interface ToolRunResult {
  runId: string;
  argv: string[];
  exitCode: number | null;
  output: string;
  truncated: boolean;
  timedOut: boolean;
  stored: string;
}

export async function fetchTools(engagementId: string): Promise<ToolSpec[]> {
  const obj = (await getJson(`/api/engagements/${encodeURIComponent(engagementId)}/tools`)) as {
    tools?: ToolSpec[];
  };
  return Array.isArray(obj?.tools) ? obj.tools : [];
}

export async function fetchToolRuns(engagementId: string): Promise<ToolRun[]> {
  const obj = (await getJson(
    `/api/engagements/${encodeURIComponent(engagementId)}/tools/runs`
  )) as { runs?: ToolRun[] };
  return Array.isArray(obj?.runs) ? obj.runs : [];
}

export async function runTool(
  engagementId: string,
  body: {
    tool: string;
    target?: string;
    preset?: string;
    options?: Record<string, string>;
    interface?: string;
    confirmedAuthorized?: boolean;
    timeout?: number;
  }
): Promise<ApiResult<ToolRunResult>> {
  return okPost(`/api/engagements/${encodeURIComponent(engagementId)}/tools/run`, body);
}

/** No job ids means every scan in the pentest. */
export function engagementReportUrl(
  engagementId: string,
  jobIds: string[] = [],
  includeFixes = true
): string {
  const params = new URLSearchParams();
  for (const id of jobIds) params.append("job", id);
  if (!includeFixes) params.set("hardening", "0");
  const query = params.toString();
  return `/api/engagements/${encodeURIComponent(engagementId)}/report.pdf${query ? `?${query}` : ""}`;
}

// ---------------------------------------------------------------------------
// Global settings: Strix model/provider config + report branding
// ---------------------------------------------------------------------------

export interface ModelConfig {
  route?: "chatgpt" | "anthropic" | "custom";
  model?: string;
  baseUrl?: string;
  chatCompletions?: boolean;
  inputCostPerMtok?: number;
  outputCostPerMtok?: number;
  cachedInputCostPerMtok?: number;
  hasKey: boolean;
}

export interface Branding {
  brandName: string;
  preparedBy: string;
  contactEmail: string;
  contactPhone: string;
  hasLogo: boolean;
  hasPassword: boolean;
}

export async function fetchModelConfig(): Promise<ModelConfig> {
  return (await getJson("/api/settings/model")) as ModelConfig;
}

export async function saveModelConfig(
  body: Record<string, unknown>
): Promise<ApiResult<ModelConfig>> {
  return okPost("/api/settings/model", body);
}

export async function fetchBranding(): Promise<Branding> {
  return (await getJson("/api/settings/branding")) as Branding;
}

export async function saveBranding(
  body: Record<string, unknown>
): Promise<ApiResult<Branding>> {
  return okPost("/api/settings/branding", body);
}

export async function fetchReportPublicKey(): Promise<string> {
  const obj = (await getJson("/api/reports/public-key")) as { publicKey?: string };
  return obj.publicKey ?? "";
}

export async function verifyReport(
  body: Record<string, unknown>
): Promise<ApiResult<{ valid: boolean }>> {
  return okPost("/api/reports/verify", body);
}

export async function sendReport(runName?: string | null): Promise<SendReportResult> {
  const { ok, data } = await postJson("/api/report/send", runName ? { run: runName } : {});
  if (ok && data.ok === true) {
    return {
      ok: true,
      password: String(data.password ?? ""),
      filename: String(data.filename ?? "strix-report.pdf"),
    };
  }
  return { ok: false, error: String(data.error ?? "unavailable") };
}
