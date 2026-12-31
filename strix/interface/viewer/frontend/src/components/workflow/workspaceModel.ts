import type {
  CatalogService,
  ChecklistItem,
  Engagement,
  ScanRun,
} from "@/data/serverSource";

/**
 * Pure derivation of the client dashboard's board from one pentest
 * (engagement) and the service catalog: which stage each service sits in, its
 * runs, its status pill and which run its "View report" link opens.
 */

export type ItemStatus =
  | "not_started"
  | "queued"
  | "running"
  | "in_progress"
  | "done"
  | "failed"
  | "stopped";

export const STATUS_LABEL: Record<ItemStatus, string> = {
  not_started: "Not started",
  queued: "Queued",
  running: "Running",
  in_progress: "In progress",
  done: "Done",
  failed: "Failed",
  stopped: "Stopped",
};

export interface BoardRow {
  service: CatalogService;
  /** Newest first. */
  runs: ScanRun[];
  latest: ScanRun | null;
  /** The newest finished run with a run name: what "View report" opens. */
  reportRun: ScanRun | null;
  checklist: ChecklistItem[] | null;
  status: ItemStatus;
}

export interface Stage {
  label: string;
  rows: BoardRow[];
}

/** Display order for the catalog's stage labels; unknown stages follow in catalog order. */
export const STAGE_ORDER = ["Recon & hygiene", "Application", "Infrastructure", "Cloud", "Code"];
export const HARDENING_STAGE = "Hardening";

export function runStatus(run: ScanRun): ItemStatus {
  switch (run.state) {
    case "done":
      return "done";
    case "failed":
      return "failed";
    case "stopped":
      return "stopped";
    case "running":
      return "running";
    default:
      return "queued";
  }
}

export function isActive(status: ItemStatus): boolean {
  return status === "queued" || status === "running";
}

function checklistStatus(items: ChecklistItem[]): ItemStatus {
  if (items.length === 0) return "not_started";
  const checked = items.filter((i) => i.status !== "not_checked").length;
  if (checked === 0) return "not_started";
  return checked === items.length ? "done" : "in_progress";
}

export function buildRow(service: CatalogService, engagement: Engagement): BoardRow {
  const runs = engagement.scanRuns
    .filter((r) => r.service_key === service.key)
    .sort((a, b) => b.started_at - a.started_at);
  const latest = runs[0] ?? null;
  const reportRun = runs.find((r) => r.state === "done" && !!r.run_name) ?? null;
  const checklist = service.kind === "checklist" ? engagement.checklists[service.key] ?? [] : null;
  const status = checklist ? checklistStatus(checklist) : latest ? runStatus(latest) : "not_started";
  return { service, runs, latest, reportRun, checklist, status };
}

export function buildStages(services: CatalogService[], engagement: Engagement): Stage[] {
  const byStage = new Map<string, BoardRow[]>();
  for (const svc of services) {
    if (svc.kind === "manual_tracker") continue; // the hardening stage is rendered on its own
    const label = svc.stage || "Other";
    const rows = byStage.get(label) ?? [];
    rows.push(buildRow(svc, engagement));
    byStage.set(label, rows);
  }
  const known = STAGE_ORDER.filter((l) => byStage.has(l));
  const rest = [...byStage.keys()].filter((l) => !STAGE_ORDER.includes(l));
  return [...known, ...rest].map((label) => ({ label, rows: byStage.get(label)! }));
}

export interface BoardTotals {
  total: number;
  done: number;
  active: number;
  failed: number;
}

export function boardTotals(stages: Stage[], engagement: Engagement): BoardTotals {
  const rows = stages.flatMap((s) => s.rows);
  const hardening = engagement.hardeningItems;
  const hardeningDone =
    hardening.length > 0 &&
    hardening.every((h) => h.status === "done" || h.status === "client_declined");
  return {
    total: rows.length + 1,
    done: rows.filter((r) => r.status === "done").length + (hardeningDone ? 1 : 0),
    active: rows.filter((r) => isActive(r.status)).length,
    failed: rows.filter((r) => r.status === "failed").length,
  };
}

/** The newest engagement is the client's active pentest. */
export function activeEngagement<T extends { createdAt: number }>(list: T[]): T | null {
  return [...list].sort((a, b) => b.createdAt - a.createdAt)[0] ?? null;
}

export function pentestLabel(e: Engagement): string {
  const legacy: Record<string, string> = { check: "Check", test: "Test", deep_test: "Deep test" };
  const opened = new Date(e.createdAt * 1000).toLocaleDateString(undefined, {
    day: "numeric",
    month: "short",
    year: "numeric",
  });
  return legacy[e.package] ? `Pentest (${legacy[e.package]}) · ${opened}` : `Pentest · ${opened}`;
}
