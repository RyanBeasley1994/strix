import { useState } from "react";
import { fetchEngagement, type EngagementDetail, type ScanRun } from "@/data/serverSource";
import { useData } from "./useData";
import { href } from "./router";
import { Button, Empty, ErrorNote, Loading, PageHeader, Panel, Pill, Sections, usePaged } from "./ui";

const LIVE = (s: ScanRun) => s.state && s.state !== "done" && s.state !== "failed" && s.state !== "stopped";

export function AgentsPage({
  clientId,
  engagementId,
  onOpenRun,
}: {
  clientId: string;
  engagementId: string;
  onOpenRun?: (name: string) => void;
}) {
  const { data, error, loading, reload } = useData<EngagementDetail>(
    () => fetchEngagement(engagementId),
    [engagementId]
  );

  const [tab, setTab] = useState<number | null>(null);
  if (loading && !data) return <Loading />;
  if (error && !data)
    return (
      <div>
        <PageHeader title="Live agents" />
        <ErrorNote message={error} />
      </div>
    );
  if (!data) return null;

  const runs = [...(data.engagement.scanRuns ?? [])].reverse();
  const live = runs.filter(LIVE);
  const past = runs.filter((r) => !LIVE(r));

  return (
    <div>
      <PageHeader
        title="Live agents"
        sub="Review current and finished runs for this pentest."
        back={{ href: href("clients", clientId, "p", engagementId, "overview"), label: "Overview" }}
        actions={<Button onClick={reload}>Refresh</Button>}
      />

      <Sections
        labels={[`Running (${live.length})`, `Finished (${past.length})`]}
        active={tab ?? (live.length ? 0 : 1)}
        onChange={setTab}
      />
      {(tab ?? (live.length ? 0 : 1)) === 0 ? (
        <RunList key="live" runs={live} empty="No agents running" onOpenRun={onOpenRun} />
      ) : (
        <RunList key="past" runs={past} empty="No finished runs" onOpenRun={onOpenRun} />
      )}
    </div>
  );
}

function RunList({
  runs,
  empty,
  onOpenRun,
}: {
  runs: ScanRun[];
  empty: string;
  onOpenRun?: (name: string) => void;
}) {
  const { visible, pager } = usePaged(runs);
  return (
    <Panel flush>
      {visible.length ? (
        <ul className="divide-y divide-line">
          {visible.map((run) => (
            <RunRow key={run.job_id} run={run} onOpenRun={onOpenRun} />
          ))}
        </ul>
      ) : (
        <Empty title={empty} />
      )}
      {pager}
    </Panel>
  );
}

function RunRow({ run, onOpenRun }: { run: ScanRun; onOpenRun?: (name: string) => void }) {
  const state = run.state ?? "queued";
  const pill = state === "done" ? "done" : state === "failed" || state === "stopped" ? "failed" : "running";
  return (
    <li className="flex items-center gap-3 px-5 py-3">
      <div className="min-w-0 flex-1">
        <p className="truncate text-sm text-ink">{run.title || run.service_key}</p>
        <p className="mt-0.5 truncate text-xs text-faint">{run.target_value ?? run.job_id}</p>
      </div>
      <Pill status={pill}>{state}</Pill>
      {run.run_name && onOpenRun && <Button onClick={() => onOpenRun(run.run_name!)}>Open</Button>}
    </li>
  );
}
