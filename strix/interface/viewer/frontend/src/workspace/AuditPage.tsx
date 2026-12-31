import { useState } from "react";
import { Download, ShieldCheck, ShieldAlert } from "lucide-react";
import {
  auditCsvUrl,
  fetchAudit,
  type AuditEntry,
  type AuditPage as AuditPageData,
} from "@/data/serverSource";
import { useData } from "./useData";
import { href } from "./router";
import {
  Button,
  Empty,
  ErrorNote,
  Loading,
  Modal,
  Pager,
  PageHeader,
  Panel,
  Pill,
  SearchInput,
  Select,
} from "./ui";

const KINDS = [
  { value: "", label: "All activity" },
  { value: "tool", label: "Tool runs" },
  { value: "operator", label: "Operator actions" },
  { value: "message", label: "Messages" },
  { value: "approval", label: "Approvals" },
];

const PAGE_SIZE = 6;

const KIND_PILL: Record<string, string> = {
  tool: "running",
  operator: "in_progress",
  message: "done",
  approval: "done",
};

export function AuditPage({ clientId, engagementId }: { clientId: string; engagementId: string }) {
  const [kind, setKind] = useState("");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);

  const { data, error, loading } = useData<AuditPageData>(
    () => fetchAudit(engagementId, { kind, q }, page, PAGE_SIZE),
    [engagementId, kind, q, page]
  );

  const setFilter = (next: () => void) => {
    setPage(1);
    next();
  };

  return (
    <div>
      <PageHeader
        title="Audit log"
        sub="Every scan, tool run, approval and operator action in this pentest, in order."
        back={{ href: href("clients", clientId, "p", engagementId, "overview"), label: "Overview" }}
        actions={
          <a href={auditCsvUrl(engagementId, { kind, q })} target="_blank" rel="noopener noreferrer">
            <Button>
              <Download className="h-4 w-4" />
              Export CSV
            </Button>
          </a>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="w-48">
          <Select value={kind} onChange={(e) => setFilter(() => setKind(e.target.value))}>
            {KINDS.map((k) => (
              <option key={k.value} value={k.value}>
                {k.label}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex flex-wrap items-center sm:ml-auto gap-3">
          {data && <ChainBadge valid={data.chainValid !== false} />}
          <SearchInput value={q} onChange={(v) => setFilter(() => setQ(v))} label="Search the log" />
        </div>
      </div>

      {error && !data ? (
        <ErrorNote message={error} />
      ) : loading && !data ? (
        <Loading />
      ) : !data || data.entries.length === 0 ? (
        <Panel>
          <Empty title="Nothing logged yet">Activity in this pentest is recorded here as it happens.</Empty>
        </Panel>
      ) : (
        <Panel flush>
          <ul className="divide-y divide-line">
            {data.entries.map((e) => (
              <AuditRow key={e.id} entry={e} />
            ))}
          </ul>
          <Pager page={data.page} pageSize={data.pageSize} total={data.total} onPage={setPage} />
        </Panel>
      )}
    </div>
  );
}

function ChainBadge({ valid }: { valid: boolean }) {
  return valid ? (
    <span className="inline-flex items-center gap-1.5 text-xs text-emerald-300">
      <ShieldCheck className="h-3.5 w-3.5" />
      Tamper-evident
    </span>
  ) : (
    <span className="inline-flex items-center gap-1.5 text-xs text-red-300">
      <ShieldAlert className="h-3.5 w-3.5" />
      Chain broken
    </span>
  );
}

function AuditRow({ entry }: { entry: AuditEntry }) {
  const [open, setOpen] = useState(false);
  const hasDetail = entry.detail != null && Object.keys(entry.detail as object).length > 0;
  return (
    <li className="px-5 py-3">
      <button
        onClick={() => hasDetail && setOpen(!open)}
        className={`flex w-full items-start gap-3 text-left ${hasDetail ? "" : "cursor-default"}`}
      >
        <Pill status={KIND_PILL[entry.kind] ?? "queued"}>{entry.kind}</Pill>
        <div className="min-w-0 flex-1">
          <p className="text-sm text-ink">{entry.summary}</p>
          <p className="mt-0.5 text-xs text-faint">
            {fmtTime(entry.ts)} · {entry.actor}
            {entry.serviceKey ? ` · ${entry.serviceKey}` : ""}
          </p>
        </div>
        {hasDetail && <span className="text-xs text-faint">{open ? "Hide" : "Detail"}</span>}
      </button>
      {open && hasDetail && (
        <Modal wide title="Activity details" sub={entry.summary} onClose={() => setOpen(false)}>
          <pre className="mt-2 overflow-auto rounded-lg border border-line bg-canvas px-3 py-2 text-xs leading-5 text-muted">
            {JSON.stringify(entry.detail, null, 2)}
          </pre>
        </Modal>
      )}
    </li>
  );
}

function fmtTime(ts: string): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
}
