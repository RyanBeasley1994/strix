import { useMemo, useState } from "react";
import {
  fetchToolRuns,
  fetchTools,
  runTool,
  startAdhocScan,
  type ToolRun,
  type ToolRunResult,
  type ToolSpec,
} from "@/data/serverSource";
import { useData } from "./useData";
import { AccountsField, accountsPayload, type TestAccount } from "./AccountsField";
import {
  Button,
  Checkbox,
  ErrorNote,
  Field,
  Loading,
  Modal,
  Empty,
  usePaged,
  SearchInput,
  PageHeader,
  Panel,
  Pill,
  Select,
  TextArea,
  TextInput,
} from "./ui";

export function ToolsPage({
  engagementId,
  onOpenRun,
}: {
  engagementId: string;
  onOpenRun?: (name: string) => void;
}) {
  const { data: tools, error, loading } = useData<ToolSpec[]>(() => fetchTools(engagementId), [engagementId]);
  const [open, setOpen] = useState(false);
  const [agentOpen, setAgentOpen] = useState(false);
  const runs = useData<ToolRun[]>(() => fetchToolRuns(engagementId), [engagementId]);

  if (loading && !tools) return <Loading />;
  if (error && !tools)
    return (
      <div>
        <PageHeader title="Tools" />
        <ErrorNote message={error} />
      </div>
    );
  if (!tools) return null;

  return (
    <div>
      <PageHeader
        title="Tools"
        sub="Run an agent that uses any tool it needs, or run one tool yourself. Everything is scope-checked and logged."
        actions={
          <>
            <Button variant="primary" onClick={() => setAgentOpen(true)}>
              Run an agent
            </Button>
            <Button onClick={() => setOpen(true)} disabled={!tools.length}>
              Run one tool
            </Button>
          </>
        }
      />

      <AgentRunner
        open={agentOpen}
        onClose={() => setAgentOpen(false)}
        engagementId={engagementId}
        onOpenRun={onOpenRun}
      />
      <div className="mb-4 flex flex-wrap items-center gap-2 text-sm text-muted">
        <Pill status="done">{tools.filter((t) => t.available).length} installed</Pill>
        {tools.some((t) => !t.available) && (
          <span>{tools.filter((t) => !t.available).length} unavailable on this machine</span>
        )}
      </div>
      <ToolRunner
        open={open}
        onClose={() => setOpen(false)}
        engagementId={engagementId}
        tools={tools}
        onRan={runs.reload}
      />
      {runs.error ? (
        <ErrorNote message={runs.error} />
      ) : runs.loading && !runs.data ? (
        <Loading />
      ) : (
        <RecentRuns runs={runs.data ?? []} />
      )}
    </div>
  );
}

const AGENT_MODES = [
  { value: "quick", label: "Quick" },
  { value: "standard", label: "Standard" },
  { value: "deep", label: "Deep (most thorough, most exploitation)" },
];

function AgentRunner({
  open,
  onClose,
  engagementId,
  onOpenRun,
}: {
  open: boolean;
  onClose: () => void;
  engagementId: string;
  onOpenRun?: (name: string) => void;
}) {
  const [kind, setKind] = useState("url");
  const [target, setTarget] = useState("");
  const [instruction, setInstruction] = useState("");
  const [mode, setMode] = useState("standard");
  const [owner, setOwner] = useState(false);
  const [accounts, setAccounts] = useState<TestAccount[]>([]);
  const [schedule, setSchedule] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [queued, setQueued] = useState<string | null>(null);

  if (!open) return null;

  const ready = target.trim() && instruction.trim() && owner;

  const run = async () => {
    setBusy(true);
    setErr(null);
    setQueued(null);
    const res = await startAdhocScan({
      engagement_id: engagementId,
      target_kind: kind,
      target: target.trim(),
      instruction: instruction.trim(),
      mode,
      confirmedOwner: owner,
      accounts: accountsPayload(accounts),
      scheduledFor: scheduleEpoch(schedule),
    });
    setBusy(false);
    if (!res.ok) {
      setErr(res.error);
      return;
    }
    if (res.data.run_name && onOpenRun) {
      onOpenRun(res.data.run_name);
      onClose();
      return;
    }
    setQueued(res.data.job_id);
  };

  return (
    <Modal
      title="Run an agent"
      sub="A Strix agent that plans, spawns sub-agents and uses whatever tools it needs — recon through exploitation — against an in-scope target. It runs as a scan in this pentest."
      onClose={onClose}
      wide
    >
      <div className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-[150px_1fr]">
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
        <Field label="What should the agent do?" hint="Describe the goal; it decides which tools and sub-agents to use.">
          <TextArea
            rows={4}
            value={instruction}
            onChange={(e) => setInstruction(e.target.value)}
            placeholder="Find and exploit any way to take over an account, then prove impact."
          />
        </Field>
        <Field label="Depth">
          <Select value={mode} onChange={(e) => setMode(e.target.value)}>
            {AGENT_MODES.map((m) => (
              <option key={m.value} value={m.value}>
                {m.label}
              </option>
            ))}
          </Select>
        </Field>
        {kind === "url" && <AccountsField accounts={accounts} onChange={setAccounts} />}
        <Field label="Schedule for later" hint="Optional. Leave blank to run now.">
          <TextInput type="datetime-local" value={schedule} onChange={(e) => setSchedule(e.target.value)} />
        </Field>
        <Checkbox checked={owner} onChange={setOwner}>
          I confirm this target is in scope for this client and I&rsquo;m authorised to test it.
        </Checkbox>
        {err && <ErrorNote message={err} />}
        {queued && (
          <p className="text-sm text-emerald-300">
            Agent queued (job {queued}). It will appear under Live agents once it starts.
          </p>
        )}
        <div className="flex justify-end gap-2 pt-1">
          <Button onClick={onClose}>Close</Button>
          <Button variant="primary" onClick={() => void run()} disabled={!ready || busy}>
            {busy ? "Starting…" : schedule ? "Schedule agent" : "Start agent"}
          </Button>
        </div>
      </div>
    </Modal>
  );
}

/** A datetime-local string to unix seconds, or undefined when blank/invalid. */
function scheduleEpoch(value: string): number | undefined {
  if (!value) return undefined;
  const ms = new Date(value).getTime();
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : undefined;
}

function ToolRunner({
  open,
  onClose,
  engagementId,
  tools,
  onRan,
}: {
  engagementId: string;
  open: boolean;
  onClose: () => void;
  tools: ToolSpec[];
  onRan: () => void;
}) {
  const [key, setKey] = useState(tools.find((t) => t.available)?.key ?? tools[0]?.key ?? "");
  const tool = useMemo(() => tools.find((t) => t.key === key), [tools, key]);
  const [target, setTarget] = useState("");
  const [iface, setIface] = useState("");
  const [preset, setPreset] = useState("");
  const [options, setOptions] = useState<Record<string, string>>({});
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [result, setResult] = useState<ToolRunResult | null>(null);

  const selectTool = (k: string) => {
    setKey(k);
    setTarget("");
    setIface("");
    setPreset("");
    setOptions({});
    setAuthorized(false);
    setErr(null);
    setResult(null);
  };

  if (!tool)
    return (
      <Panel title="Tools">
        <p className="text-sm text-muted">No tools available.</p>
      </Panel>
    );

  const needsTarget = tool.targetKinds.length > 0;
  const needsAuth = tool.delivery !== "remote" || tool.needsRoot;
  const ready =
    tool.available &&
    (!needsTarget || target.trim()) &&
    (!tool.needsInterface || iface.trim()) &&
    (!needsAuth || authorized);

  const run = async () => {
    setBusy(true);
    setErr(null);
    setResult(null);
    const res = await runTool(engagementId, {
      tool: tool.key,
      target: needsTarget ? target.trim() : undefined,
      interface: tool.needsInterface ? iface.trim() : undefined,
      preset: preset || undefined,
      options: preset ? undefined : options,
      confirmedAuthorized: needsAuth ? authorized : undefined,
    });
    setBusy(false);
    if (res.ok) {
      setResult(res.data);
      onRan();
    } else setErr(res.error);
  };

  return !open ? null : (
    <Modal wide title="Run a tool" onClose={onClose}>
      <div className="space-y-4">
        <Field label="Tool">
          <Select value={key} onChange={(e) => selectTool(e.target.value)}>
            {tools.map((t) => (
              <option key={t.key} value={t.key} disabled={!t.available}>
                {t.label}
                {t.available ? "" : " — not installed"}
              </option>
            ))}
          </Select>
        </Field>

        <p className="text-sm text-muted">{tool.description}</p>

        {!tool.available && (
          <ErrorNote
            message={
              `"${tool.binary}" isn't installed on this machine, so it won't run here. ` +
              (tool.delivery !== "remote" || tool.needsRoot
                ? "This is an on-site tool: it only runs on the operator's on-site Linux box with root and the right hardware."
                : "It's installed in the deployed scan environment.")
            }
          />
        )}

        {needsTarget && (
          <Field label="Target" hint={`Allowed: ${tool.targetKinds.join(", ")}`}>
            <TextInput
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="host, IP, CIDR or URL"
            />
          </Field>
        )}

        {tool.needsInterface && (
          <Field label="Interface">
            <TextInput value={iface} onChange={(e) => setIface(e.target.value)} placeholder="wlan0" />
          </Field>
        )}

        {tool.presets.length > 0 && (
          <Field label="Preset" hint="A named set of options. Clears the manual options below.">
            <Select
              value={preset}
              onChange={(e) => {
                setPreset(e.target.value);
                setOptions({});
              }}
            >
              <option value="">Manual options</option>
              {tool.presets.map((p) => (
                <option key={p.key} value={p.key}>
                  {p.label}
                </option>
              ))}
            </Select>
          </Field>
        )}

        {!preset &&
          Object.entries(tool.options).map(([name, opt]) => (
            <Field key={name} label={opt.label}>
              <Select
                value={options[name] ?? opt.default}
                onChange={(e) => setOptions((o) => ({ ...o, [name]: e.target.value }))}
              >
                {opt.choices.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </Select>
            </Field>
          ))}

        {needsAuth && (
          <Checkbox checked={authorized} onChange={setAuthorized}>
            I attest I have the client&rsquo;s authorization to run this against their systems.
          </Checkbox>
        )}

        {err && <ErrorNote message={err} />}

        <Button variant="primary" onClick={() => void run()} disabled={!ready || busy}>
          {busy ? "Running…" : "Run tool"}
        </Button>

        {result && <ResultBlock result={result} />}
      </div>
    </Modal>
  );
}

function ResultBlock({ result }: { result: ToolRunResult }) {
  return (
    <div className="rounded-lg border border-line bg-canvas">
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2 text-xs text-muted">
        <span>exit {result.exitCode ?? "—"}</span>
        {result.timedOut && <Pill status="failed">timed out</Pill>}
        {result.truncated && <Pill status="in_progress">truncated</Pill>}
      </div>
      <pre className="max-h-80 overflow-auto px-3 py-2.5 text-xs leading-5 text-ink">
        {result.output || "(no output)"}
      </pre>
    </div>
  );
}

function RecentRuns({ runs }: { runs: ToolRun[] }) {
  const [selected, setSelected] = useState<ToolRun | null>(null);
  const [query, setQuery] = useState("");
  const filtered = runs
    .filter((r) => [r.label, r.target].join(" ").toLowerCase().includes(query.trim().toLowerCase()))
    .reverse();
  const { visible, pager, resetPage } = usePaged(filtered, 5);
  return (
    <Panel
      title={`Run history (${filtered.length})`}
      flush
      action={
        runs.length > 0 && (
          <SearchInput
            label="Search run history"
            value={query}
            onChange={(value) => {
              resetPage();
              setQuery(value);
            }}
          />
        )
      }
    >
      {!visible.length ? (
        <Empty title={runs.length ? "No matching runs" : "No tool runs yet"} />
      ) : (
        <ul className="divide-y divide-line">
          {visible.map((r) => (
            <li key={r.runId}>
              <button
                type="button"
                className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-raised"
                onClick={() => setSelected(r)}
              >
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium">{r.label}</span>
                  <span className="block truncate text-xs text-faint">{r.target || r.runId}</span>
                </span>
                {r.timedOut ? (
                  <Pill status="failed">Timed out</Pill>
                ) : (
                  <span className="text-xs tabular-nums text-muted">Exit {r.exitCode ?? "—"}</span>
                )}
                <span className="text-xs text-act-ink">Details</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {pager}
      {selected && (
        <Modal
          wide
          title={selected.label}
          sub={selected.target ?? selected.runId}
          onClose={() => setSelected(null)}
        >
          <p className="text-xs text-muted">
            Exit {selected.exitCode ?? "—"} {selected.timedOut && " · Timed out"}
          </p>
          <pre className="overflow-auto rounded-lg border border-line bg-canvas p-4 text-xs leading-5 text-muted">
            {"$ " + selected.argv.join(" ") + "\n\n" + (selected.output ?? "(output stored on disk)")}
          </pre>
        </Modal>
      )}
    </Panel>
  );
}
