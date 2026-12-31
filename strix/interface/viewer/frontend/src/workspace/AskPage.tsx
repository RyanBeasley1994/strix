import { useState } from "react";
import {
  fetchEngagement,
  startAdhocScan,
  type AdhocResult,
  type EngagementDetail,
} from "@/data/serverSource";
import { useData } from "./useData";
import { href } from "./router";
import {
  Button,
  Checkbox,
  ErrorNote,
  Field,
  Loading,
  Modal,
  usePaged,
  SearchInput,
  Empty,
  PageHeader,
  Panel,
  Pill,
  Select,
  TextArea,
  TextInput,
} from "./ui";

const MODES = [
  { value: "quick", label: "Quick" },
  { value: "standard", label: "Standard" },
  { value: "deep", label: "Deep" },
];

export function AskPage({
  clientId,
  engagementId,
  onOpenRun,
}: {
  clientId: string;
  engagementId: string;
  onOpenRun?: (name: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const { data, error, loading, reload } = useData<EngagementDetail>(
    () => fetchEngagement(engagementId),
    [engagementId]
  );
  const [kind, setKind] = useState("url");
  const [target, setTarget] = useState("");
  const [instruction, setInstruction] = useState("");
  const [mode, setMode] = useState("standard");
  const [owner, setOwner] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [started, setStarted] = useState<AdhocResult | null>(null);

  const ready = target.trim() && instruction.trim() && owner;

  const ask = async () => {
    setBusy(true);
    setErr(null);
    setStarted(null);
    const res = await startAdhocScan({
      engagement_id: engagementId,
      target_kind: kind,
      target: target.trim(),
      instruction: instruction.trim(),
      mode,
      confirmedOwner: owner,
      clientId,
    });
    setBusy(false);
    if (res.ok) {
      setStarted(res.data);
      setOpen(false);
      setQuery("");
      resetPage();
      setInstruction("");
      reload();
    } else setErr(res.error);
  };

  const askRuns = (data?.engagement.scanRuns ?? []).filter((r) => r.service_key === "ask").reverse();

  const filtered = askRuns.filter((r) =>
    [r.title, r.instruction, r.target_value].join(" ").toLowerCase().includes(query.trim().toLowerCase())
  );
  const { visible, pager, resetPage } = usePaged(filtered);
  return (
    <div>
      <PageHeader
        title="Ask the agent"
        sub="Review tasks and their status for this pentest."
        actions={
          <Button variant="primary" onClick={() => setOpen(true)}>
            New task
          </Button>
        }
        back={{ href: href("clients", clientId, "p", engagementId, "overview"), label: "Overview" }}
      />

      {started && (
        <div className="mb-4 flex items-center gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          Task started.
          {started.run_name && onOpenRun && (
            <button onClick={() => onOpenRun(started.run_name!)} className="font-medium underline">
              Open live view
            </button>
          )}
        </div>
      )}
      {open && (
        <Modal
          title="New task"
          sub="This task runs as a scan within the client’s scope."
          onClose={() => setOpen(false)}
        >
          <div className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-[160px_1fr]">
              <Field label="Target kind">
                <Select value={kind} onChange={(e) => setKind(e.target.value)}>
                  <option value="url">URL</option>
                  <option value="code">Code</option>
                </Select>
              </Field>
              <Field label="Target">
                <TextInput
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder={kind === "code" ? "/path/to/repo" : "https://app.client.com"}
                />
              </Field>
            </div>
            <Field label="What should the agent try?">
              <TextArea
                rows={3}
                value={instruction}
                onChange={(e) => setInstruction(e.target.value)}
                placeholder="Check the password reset flow for account takeover."
              />
            </Field>
            <Field label="Depth">
              <Select value={mode} onChange={(e) => setMode(e.target.value)}>
                {MODES.map((m) => (
                  <option key={m.value} value={m.value}>
                    {m.label}
                  </option>
                ))}
              </Select>
            </Field>
            <Checkbox checked={owner} onChange={setOwner}>
              I confirm this target is in scope for this client.
            </Checkbox>
            {err && <ErrorNote message={err} />}
            <Button variant="primary" onClick={() => void ask()} disabled={!ready || busy}>
              {busy ? "Starting…" : "Run task"}
            </Button>
          </div>
        </Modal>
      )}

      <Panel
        title={`Recent tasks (${filtered.length})`}
        flush
        action={
          askRuns.length > 0 && (
            <SearchInput
              label="Search tasks"
              value={query}
              onChange={(value) => {
                resetPage();
                setQuery(value);
              }}
            />
          )
        }
      >
        {error ? (
          <ErrorNote message={error} />
        ) : loading && !data ? (
          <Loading />
        ) : !visible.length ? (
          <Empty title={askRuns.length ? "No matching tasks" : "No tasks yet"} />
        ) : (
          <ul className="divide-y divide-line">
            {visible.map((r) => (
              <li key={r.job_id} className="flex items-center gap-3 px-5 py-3">
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm text-ink">{r.title || r.instruction || "Task"}</p>
                  <p className="mt-0.5 truncate text-xs text-faint">{r.target_value}</p>
                </div>
                {r.state && <Pill status={pillFor(r.state)}>{r.state}</Pill>}
                {r.run_name && onOpenRun && (
                  <button
                    onClick={() => onOpenRun(r.run_name!)}
                    className="text-xs text-act-ink hover:underline"
                  >
                    Open
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        {pager}
      </Panel>
    </div>
  );
}

function pillFor(state: string): string {
  if (state === "done") return "done";
  if (state === "failed" || state === "stopped") return "failed";
  return "running";
}
