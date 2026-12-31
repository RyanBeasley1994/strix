import { useMemo, useState } from "react";
import { fetchPentestFindings, type PentestFinding } from "@/data/serverSource";
import type { VulnerabilitySeverity } from "@/types/issues";
import { useData } from "./useData";
import { href } from "./router";
import {
  Empty,
  ErrorNote,
  Loading,
  Modal,
  Sections,
  usePaged,
  PageHeader,
  Panel,
  SearchInput,
  SeverityTag,
  SEVERITIES,
} from "./ui";
import { cn } from "@/lib/utils";

const RANK: Record<VulnerabilitySeverity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export function FindingsPage({ clientId, engagementId }: { clientId: string; engagementId: string }) {
  const { data, error, loading } = useData<PentestFinding[]>(
    () => fetchPentestFindings(engagementId),
    [engagementId]
  );
  const [sev, setSev] = useState<VulnerabilitySeverity | "all">("all");
  const [q, setQ] = useState("");

  const filtered = useMemo(() => {
    const list = (data ?? [])
      .filter((f) => sev === "all" || f.severity === sev)
      .filter(
        (f) =>
          !q.trim() || `${f.title} ${f.description} ${f.serviceKey}`.toLowerCase().includes(q.toLowerCase())
      );
    return list.sort((a, b) => RANK[a.severity] - RANK[b.severity]);
  }, [data, sev, q]);

  const counts = useMemo(() => {
    const c: Record<string, number> = { all: data?.length ?? 0 };
    for (const s of SEVERITIES) c[s] = (data ?? []).filter((f) => f.severity === s).length;
    return c;
  }, [data]);

  const { visible, pager } = usePaged(filtered);
  if (loading && !data) return <Loading />;
  if (error && !data)
    return (
      <div>
        <PageHeader title="Findings" />
        <ErrorNote message={error} />
      </div>
    );

  return (
    <div>
      <PageHeader
        title="Findings"
        sub="Every finding from every scan in this pentest."
        back={{ href: href("clients", clientId, "p", engagementId, "overview"), label: "Overview" }}
      />

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="flex flex-wrap gap-1.5">
          <SevChip label="All" active={sev === "all"} onClick={() => setSev("all")} count={counts.all} />
          {SEVERITIES.map((s) => (
            <SevChip key={s} label={s} active={sev === s} onClick={() => setSev(s)} count={counts[s]} />
          ))}
        </div>
        <div className="w-full sm:ml-auto sm:w-auto">
          <SearchInput value={q} onChange={setQ} label="Search findings" />
        </div>
      </div>

      <Panel flush>
        {filtered.length === 0 ? (
          <Empty title="No findings">
            {(data?.length ?? 0) === 0
              ? "Run a scan from the Tests page; anything it finds lands here."
              : "No findings match this filter."}
          </Empty>
        ) : (
          <ul className="divide-y divide-line">
            {visible.map((f) => (
              <FindingRow key={f.key} finding={f} />
            ))}
          </ul>
        )}
        {pager}
      </Panel>
    </div>
  );
}

function SevChip({
  label,
  active,
  onClick,
  count,
}: {
  label: string;
  active: boolean;
  onClick: () => void;
  count: number;
}) {
  return (
    <button
      aria-pressed={active}
      onClick={onClick}
      className={cn(
        "rounded-full px-1.5 sm:px-3 py-1 text-xs sm:text-sm capitalize transition-colors",
        active ? "bg-raised font-medium text-ink" : "text-muted hover:bg-raised/60 hover:text-ink"
      )}
    >
      {label} <span className="text-faint tabular-nums">{count}</span>
    </button>
  );
}

function FindingRow({ finding }: { finding: PentestFinding }) {
  const [open, setOpen] = useState(false);
  return (
    <li>
      <button
        onClick={() => setOpen(true)}
        className="flex w-full items-start gap-4 px-3 py-3 sm:px-5 text-left hover:bg-raised/40"
      >
        <span className="mt-0.5">
          <SeverityTag severity={finding.severity} />
        </span>
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-medium text-ink">{finding.title}</p>
          <p className="mt-0.5 truncate text-xs text-faint">
            {finding.serviceKey || "scan"}
            {finding.target ? ` · ${finding.target}` : ""}
            {finding.cwe?.length ? ` · ${finding.cwe[0]}` : ""}
          </p>
        </div>
        <span className="hidden text-xs text-faint sm:block">Details</span>
      </button>
      {open && (
        <Modal wide title={finding.title} onClose={() => setOpen(false)}>
          <FindingDetail finding={finding} />
        </Modal>
      )}
    </li>
  );
}

function FindingDetail({ finding }: { finding: PentestFinding }) {
  const [active, setActive] = useState(0);
  const technical = finding.technical_analysis || finding.evidence;
  const labels = [
    "Overview",
    ...(technical ? ["Evidence"] : []),
    ...(finding.remediation_steps ? ["Remediation"] : []),
  ];
  return (
    <div className="text-sm leading-6">
      <SeverityTag severity={finding.severity} />
      {labels.length > 1 && <Sections labels={labels} active={active} onChange={setActive} />}
      {active === 0 && (
        <div className="mt-3 space-y-4">
          {finding.target && <Block label="Target">{finding.target}</Block>}
          {finding.description && <Block label="Description">{finding.description}</Block>}
          {finding.impact && <Block label="Impact">{finding.impact}</Block>}
          {finding.endpoint && (
            <Block label="Endpoint">
              {finding.method ? `${finding.method} ` : ""}
              {finding.endpoint}
            </Block>
          )}
        </div>
      )}
      {labels[active] === "Evidence" && (
        <div className="space-y-4">
          {finding.technical_analysis && (
            <Block label="Technical analysis">{finding.technical_analysis}</Block>
          )}
          {finding.evidence && <Pre label="Evidence">{finding.evidence}</Pre>}
        </div>
      )}
      {labels[active] === "Remediation" && <Block label="Remediation">{finding.remediation_steps}</Block>}
    </div>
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

function Pre({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <p className="mb-1 text-xs font-medium uppercase tracking-wide text-faint">{label}</p>
      <pre className="max-h-64 overflow-auto rounded-lg border border-line bg-canvas px-3 py-2 text-xs leading-5 text-muted">
        {children}
      </pre>
    </div>
  );
}
