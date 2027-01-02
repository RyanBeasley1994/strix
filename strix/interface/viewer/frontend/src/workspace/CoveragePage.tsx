import { useMemo, useState } from "react";
import { Check, X, Minus, AlertTriangle } from "lucide-react";
import { fetchPentestCoverage, type CoverageEntry, type CoverageVerdict, type PentestCoverage } from "@/data/serverSource";
import { useData } from "./useData";
import { href } from "./router";
import { Empty, ErrorNote, Loading, Modal, usePaged, PageHeader, Panel, SearchInput } from "./ui";
import { cn } from "@/lib/utils";

// Verdicts map the agent's coverage outcome to a tick / cross / warning so the
// operator sees, at a glance, what was tested and how each attempt closed.
const VERDICT: Record<CoverageVerdict, { label: string; icon: typeof Check; cls: string }> = {
  fail: { label: "Vulnerable", icon: X, cls: "text-rose-400" },
  pass: { label: "Tested — safe", icon: Check, cls: "text-emerald-400" },
  followup: { label: "Needs follow-up", icon: AlertTriangle, cls: "text-amber-400" },
  na: { label: "Not applicable", icon: Minus, cls: "text-faint" },
};

const FILTERS: { key: CoverageVerdict | "all"; label: string }[] = [
  { key: "all", label: "All" },
  { key: "fail", label: "Vulnerable" },
  { key: "pass", label: "Safe" },
  { key: "followup", label: "Follow-up" },
  { key: "na", label: "N/A" },
];

export function CoveragePage({ clientId, engagementId }: { clientId: string; engagementId: string }) {
  const { data, error, loading } = useData<PentestCoverage>(
    () => fetchPentestCoverage(engagementId),
    [engagementId]
  );
  const [verdict, setVerdict] = useState<CoverageVerdict | "all">("all");
  const [q, setQ] = useState("");

  const entries = data?.entries ?? [];

  const byVerdict = useMemo(() => {
    const c: Record<string, number> = { all: entries.length, fail: 0, pass: 0, followup: 0, na: 0 };
    for (const e of entries) c[e.verdict] = (c[e.verdict] ?? 0) + 1;
    return c;
  }, [entries]);

  const filtered = useMemo(() => {
    return entries
      .filter((e) => verdict === "all" || e.verdict === verdict)
      .filter(
        (e) =>
          !q.trim() ||
          `${e.surface} ${e.riskArea} ${e.evidence} ${e.serviceKey ?? ""}`
            .toLowerCase()
            .includes(q.toLowerCase())
      );
  }, [entries, verdict, q]);

  const { visible, pager } = usePaged(filtered);

  if (loading && !data) return <Loading />;
  if (error && !data)
    return (
      <div>
        <PageHeader title="Coverage" />
        <ErrorNote message={error} />
      </div>
    );

  return (
    <div>
      <PageHeader
        title="Coverage"
        sub="Every surface the agents assessed and how each attempt closed — the negative space behind the findings."
        back={{ href: href("clients", clientId, "p", engagementId, "overview"), label: "Overview" }}
      />

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="flex flex-wrap gap-1.5">
          {FILTERS.map((f) => (
            <button
              key={f.key}
              aria-pressed={verdict === f.key}
              onClick={() => setVerdict(f.key)}
              className={cn(
                "rounded-full px-3 py-1 text-xs sm:text-sm transition-colors",
                verdict === f.key
                  ? "bg-raised font-medium text-ink"
                  : "text-muted hover:bg-raised/60 hover:text-ink"
              )}
            >
              {f.label} <span className="text-faint tabular-nums">{byVerdict[f.key] ?? 0}</span>
            </button>
          ))}
        </div>
        <div className="w-full sm:ml-auto sm:w-auto">
          <SearchInput value={q} onChange={setQ} label="Search coverage" />
        </div>
      </div>

      <Panel flush>
        {filtered.length === 0 ? (
          <Empty title="No coverage recorded">
            {entries.length === 0
              ? "As scans run, each surface an agent tests is recorded here with its result."
              : "No entries match this filter."}
          </Empty>
        ) : (
          <ul className="divide-y divide-line">
            {visible.map((e) => (
              <CoverageRow key={e.key} entry={e} />
            ))}
          </ul>
        )}
        {pager}
      </Panel>
    </div>
  );
}

function CoverageRow({ entry }: { entry: CoverageEntry }) {
  const [open, setOpen] = useState(false);
  const v = VERDICT[entry.verdict] ?? VERDICT.na;
  const Icon = v.icon;
  return (
    <li>
      <button
        onClick={() => setOpen(true)}
        className="flex w-full items-start gap-4 px-3 py-3 sm:px-5 text-left hover:bg-raised/40"
      >
        <span className={cn("mt-0.5 flex-shrink-0", v.cls)} title={v.label}>
          <Icon className="h-4 w-4" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-medium text-ink">
            {entry.riskArea || "Assessment"}
            <span className="font-normal text-muted"> · {entry.surface || "—"}</span>
          </p>
          <p className="mt-0.5 truncate text-xs text-faint">
            {entry.outcomeLabel}
            {entry.serviceKey ? ` · ${entry.serviceKey}` : ""}
          </p>
        </div>
        <span className={cn("hidden text-xs sm:block", v.cls)}>{v.label}</span>
      </button>
      {open && (
        <Modal wide title={entry.riskArea || "Coverage entry"} onClose={() => setOpen(false)}>
          <div className="space-y-4 text-sm leading-6">
            <span className={cn("inline-flex items-center gap-1.5 text-xs font-medium", v.cls)}>
              <Icon className="h-4 w-4" aria-hidden="true" /> {v.label} · {entry.outcomeLabel}
            </span>
            <Block label="Surface">{entry.surface || "—"}</Block>
            {entry.evidence && <Block label="What was checked">{entry.evidence}</Block>}
            <p className="text-xs text-faint">
              Recorded by {entry.recordedBy || "an agent"}
              {entry.runName ? ` in ${entry.runName}` : ""}.
            </p>
          </div>
        </Modal>
      )}
    </li>
  );
}

function Block({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <p className="mb-1 text-xs font-medium uppercase tracking-wide text-faint">{label}</p>
      <p className="whitespace-pre-wrap text-muted">{children}</p>
    </div>
  );
}
