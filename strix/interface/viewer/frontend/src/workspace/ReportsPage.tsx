import { useMemo, useState } from "react";
import { Download } from "lucide-react";
import {
  engagementReportUrl,
  fetchEngagement,
  type EngagementDetail,
  type ScanRun,
} from "@/data/serverSource";
import { useData } from "./useData";
import { href } from "./router";
import { Button, Checkbox, Empty, ErrorNote, Loading, usePaged, PageHeader, Panel } from "./ui";

export function ReportsPage({ clientId, engagementId }: { clientId: string; engagementId: string }) {
  const { data, error, loading } = useData<EngagementDetail>(
    () => fetchEngagement(engagementId),
    [engagementId]
  );
  const scans = useMemo(() => data?.engagement.scanRuns ?? [], [data]);
  const [selected, setSelected] = useState<Set<string> | null>(null);
  const [includeFixes, setIncludeFixes] = useState(true);

  const { visible, pager } = usePaged(scans);
  if (loading && !data) return <Loading />;
  if (error && !data)
    return (
      <div>
        <PageHeader title="Reports" />
        <ErrorNote message={error} />
      </div>
    );
  if (!data) return null;

  // null = "everything" (default); a Set = an explicit selection.
  const chosen = selected ?? new Set(scans.map((s) => s.job_id));
  const toggle = (jobId: string) => {
    const next = new Set(chosen);
    if (next.has(jobId)) next.delete(jobId);
    else next.add(jobId);
    setSelected(next);
  };
  const allSelected = chosen.size === scans.length;
  const jobIds = allSelected ? [] : [...chosen]; // empty = whole pentest
  const url = engagementReportUrl(engagementId, jobIds, includeFixes);
  const canDownload = scans.length === 0 || chosen.size > 0;

  return (
    <div>
      <PageHeader
        title="Reports"
        sub="One signed PDF for the whole pentest, or just the scans you pick."
        back={{ href: href("clients", clientId, "p", engagementId, "overview"), label: "Overview" }}
        actions={
          <a href={canDownload ? url : undefined} target="_blank" rel="noopener noreferrer">
            <Button variant="primary" disabled={!canDownload}>
              <Download className="h-4 w-4" />
              {allSelected || scans.length === 0 ? "Download full report" : `Download (${chosen.size})`}
            </Button>
          </a>
        }
      />

      <div className="mb-4">
        <Checkbox checked={includeFixes} onChange={setIncludeFixes}>
          Include the Fixes &amp; retests section.
        </Checkbox>
      </div>

      <Panel title="Scans in this report" flush>
        {scans.length === 0 ? (
          <Empty title="No scans yet">Run a test, then export its report here.</Empty>
        ) : (
          <ul className="divide-y divide-line">
            <li className="flex items-center justify-between px-5 py-2.5">
              <span className="text-xs text-faint">
                {chosen.size} of {scans.length} selected
              </span>
              <button
                className="text-xs text-act-ink hover:underline"
                onClick={() => setSelected(allSelected ? new Set() : null)}
              >
                {allSelected ? "Select none" : "Select all"}
              </button>
            </li>
            {visible.map((s) => (
              <ScanRow
                key={s.job_id}
                scan={s}
                checked={chosen.has(s.job_id)}
                onToggle={() => toggle(s.job_id)}
              />
            ))}
          </ul>
        )}
        {pager}
      </Panel>
    </div>
  );
}

function ScanRow({ scan, checked, onToggle }: { scan: ScanRun; checked: boolean; onToggle: () => void }) {
  return (
    <li className="px-5 py-3">
      <Checkbox checked={checked} onChange={onToggle}>
        <span className="text-sm text-ink">{scan.title || scan.service_key}</span>
        <span className="ml-2 text-xs text-faint">
          {scan.target_value ?? ""}
          {scan.state ? ` · ${scan.state}` : ""}
        </span>
      </Checkbox>
    </li>
  );
}
