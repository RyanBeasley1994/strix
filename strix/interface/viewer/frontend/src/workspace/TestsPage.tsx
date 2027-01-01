import { useMemo, useState } from "react";
import {
  engagementReportUrl,
  fetchEngagement,
  runRetest,
  startService,
  type CatalogService,
  type EngagementDetail,
  type ScanRun,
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
  PageHeader,
  Panel,
  Empty,
  usePaged,
  Pill,
  Select,
  TextInput,
} from "./ui";

const MODES = [
  { value: "quick", label: "Quick" },
  { value: "standard", label: "Standard" },
  { value: "deep", label: "Deep" },
];

const DELIVERY_LABEL: Record<string, string> = {
  connector: "Drop box",
  onsite: "On-site",
};

export function TestsPage({
  engagementId,
  onOpenRun,
}: {
  engagementId: string;
  onOpenRun?: (name: string) => void;
}) {
  const { data, error, loading, reload } = useData<EngagementDetail>(
    () => fetchEngagement(engagementId),
    [engagementId]
  );
  const [starting, setStarting] = useState<CatalogService | null>(null);

  const grouped = useMemo(() => groupByStage(data?.services ?? []), [data?.services]);

  const [stage, setStage] = useState("");
  const [selected, setSelected] = useState<CatalogService | null>(null);
  const services = stage
    ? (grouped.find(([name]) => name === stage)?.[1] ?? [])
    : grouped.flatMap(([, items]) => items);
  const { visible, pager, resetPage } = usePaged(services, 5);
  if (loading && !data) return <Loading />;
  if (error && !data)
    return (
      <div>
        <PageHeader title="Tests" />
        <ErrorNote message={error} />
      </div>
    );
  if (!data) return null;

  const runsFor = (key: string) => (data.engagement.scanRuns ?? []).filter((r) => r.service_key === key);

  return (
    <div>
      <PageHeader title="Tests" sub="Review test details and previous runs by stage." />
      {data.engagement.demo && (
        <div className="mb-4 rounded-lg border border-line bg-raised/40 p-3 text-xs text-muted">
          Demo pentest against OWASP Juice Shop (black-box, no source). Start the target on your
          stack with{" "}
          <code className="rounded bg-raised px-1">
            ./scripts/compose.sh --profile demo up -d juice-shop
          </code>
          , then run any test; the agent reaches it at http://juice-shop:3000.
        </div>
      )}
      <Panel
        flush
        title={`Tests (${services.length})`}
        action={
          <Select
            aria-label="Filter by stage"
            value={stage}
            className="sm:max-w-64"
            onChange={(event) => {
              resetPage();
              setStage(event.target.value);
            }}
          >
            <option value="">All stages</option>
            {grouped.map(([name, items]) => (
              <option key={name} value={name}>
                {name} ({items.length})
              </option>
            ))}
          </Select>
        }
      >
        {!visible.length ? (
          <Empty title="No tests available" />
        ) : (
          <ul className="divide-y divide-line">
            {visible.map((service) => {
              const latest = runsFor(service.key).at(-1);
              const live =
                latest && latest.run_name && !["done", "failed", "stopped"].includes(latest.state ?? "");
              return (
                <li key={service.key}>
                  <button
                    type="button"
                    className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-raised"
                    onClick={() =>
                      live && onOpenRun ? onOpenRun(latest!.run_name!) : setSelected(service)
                    }
                  >
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-medium">{service.label}</span>
                      <span className="block truncate text-xs text-faint">
                        {service.stage ?? "Other"}
                        {service.requiresAuth && " · Authorization required"}
                      </span>
                    </span>
                    {latest && <RunState run={latest} />}
                    <span className="text-xs text-act-ink">{live ? "Watch live" : "Details"}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
        {pager}
      </Panel>
      {selected && !starting && (
        <Modal wide title={selected.label} sub={selected.stage} onClose={() => setSelected(null)}>
          <ServiceRow
            service={selected}
            runs={runsFor(selected.key)}
            engagementId={engagementId}
            onStart={() => setStarting(selected)}
            onReload={reload}
            onOpenRun={onOpenRun}
          />
        </Modal>
      )}

      {starting && (
        <StartModal
          service={starting}
          engagementId={engagementId}
          defaultTarget={data.engagement.demoTarget ?? ""}
          onClose={() => setStarting(null)}
          onStarted={() => {
            setStarting(null);
            setSelected(null);
            void reload();
          }}
        />
      )}
    </div>
  );
}

function ServiceRow({
  service,
  runs,
  engagementId,
  onStart,
  onReload,
  onOpenRun,
}: {
  service: CatalogService;
  runs: ScanRun[];
  engagementId: string;
  onStart: () => void;
  onReload: () => void;
  onOpenRun?: (name: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const latest = runs[runs.length - 1];
  const jobIds = runs.map((r) => r.job_id);
  const delivery =
    service.delivery && service.delivery !== "remote" ? DELIVERY_LABEL[service.delivery] : null;

  const retest = async () => {
    setBusy(true);
    const res = await runRetest(engagementId, { service_key: service.key });
    setBusy(false);
    if (res.ok) onReload();
  };

  return (
    <div>
      <div className="flex flex-col gap-4">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            {delivery && <Pill status="muted">{delivery}</Pill>}
            {service.requiresAuth && <Pill status="in_progress">Authorization required</Pill>}
            {latest && <RunState run={latest} />}
          </div>
          <p className="mt-1 text-sm text-muted">{service.description}</p>
          {service.setup && <p className="mt-1.5 text-xs text-faint">{service.setup}</p>}
          {runs.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-faint">
              {runs
                .slice(-3)
                .reverse()
                .map((r) => (
                  <button
                    key={r.job_id}
                    className="hover:text-ink"
                    onClick={() => r.run_name && onOpenRun?.(r.run_name)}
                    title={r.run_name ?? undefined}
                  >
                    {r.target_value ?? r.job_id} ·{" "}
                    {r.scheduledFor && !r.run_name && !r.state
                      ? `scheduled ${new Date(r.scheduledFor * 1000).toLocaleString()}`
                      : (r.state ?? "queued")}
                  </button>
                ))}
            </div>
          )}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-4">
          <Button variant="primary" onClick={onStart}>
            {runs.length ? "Run again" : "Start"}
          </Button>
          {runs.length > 0 && (
            <div className="flex gap-2">
              <button
                onClick={() => void retest()}
                disabled={busy}
                className="text-xs text-faint hover:text-ink disabled:opacity-50"
              >
                Retest
              </button>
              <a
                href={engagementReportUrl(engagementId, jobIds)}
                className="text-xs text-act-ink hover:underline"
              >
                Report
              </a>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function RunState({ run }: { run: ScanRun }) {
  const s = run.state ?? "queued";
  const done = s === "done";
  const failed = s === "failed" || s === "stopped";
  return <Pill status={done ? "done" : failed ? "failed" : "running"}>{s}</Pill>;
}

function StartModal({
  service,
  engagementId,
  defaultTarget = "",
  onClose,
  onStarted,
}: {
  service: CatalogService;
  engagementId: string;
  defaultTarget?: string;
  onClose: () => void;
  onStarted: () => void;
}) {
  const kind = service.scan?.target_kind ?? "url";
  const [target, setTarget] = useState(kind === "url" ? defaultTarget : "");
  const [mode, setMode] = useState(service.scan?.mode ?? "standard");
  const [owner, setOwner] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [accounts, setAccounts] = useState<TestAccount[]>([]);
  const [schedule, setSchedule] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const ready = target.trim() && owner && (!service.requiresAuth || authorized);

  const submit = async () => {
    setBusy(true);
    setErr(null);
    const res = await startService(engagementId, {
      service_key: service.key,
      target: target.trim(),
      mode,
      confirmedOwner: owner,
      confirmedAuthorized: service.requiresAuth ? authorized : undefined,
      accounts: accountsPayload(accounts),
      scheduledFor: toEpoch(schedule),
    });
    setBusy(false);
    if (res.ok) onStarted();
    else setErr(res.error);
  };

  return (
    <Modal title={`Start: ${service.label}`} onClose={onClose}>
      <div className="space-y-4">
        <Field label={kind === "code" ? "Target (path or identifier)" : "Target URL"}>
          <TextInput
            autoFocus
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder={kind === "code" ? "/path/to/repo or app id" : "https://app.client.com"}
          />
        </Field>
        {service.scan && (
          <Field label="Depth">
            <Select value={mode} onChange={(e) => setMode(e.target.value)}>
              {MODES.map((m) => (
                <option key={m.value} value={m.value}>
                  {m.label}
                </option>
              ))}
            </Select>
          </Field>
        )}
        {service.setup && (
          <p className="rounded-lg border border-line bg-raised/40 p-3 text-xs text-muted">{service.setup}</p>
        )}
        {kind === "url" && <AccountsField accounts={accounts} onChange={setAccounts} />}
        <Field label="Schedule for later" hint="Optional. Leave blank to run now. The scan waits until this time, then launches.">
          <TextInput type="datetime-local" value={schedule} onChange={(e) => setSchedule(e.target.value)} />
        </Field>
        <Checkbox checked={owner} onChange={setOwner}>
          I confirm this target belongs to the client, and testing it is in scope.
        </Checkbox>
        {service.requiresAuth && (
          <Checkbox checked={authorized} onChange={setAuthorized}>
            I attest I have the client&rsquo;s real-world authorization for this on-site / connector activity.
          </Checkbox>
        )}
        {err && <ErrorNote message={err} />}
        <div className="flex justify-end gap-2 pt-1">
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={() => void submit()} disabled={!ready || busy}>
            {busy ? "Starting…" : schedule ? "Schedule test" : "Start test"}
          </Button>
        </div>
      </div>
    </Modal>
  );
}

/** A datetime-local string to unix seconds, or undefined when blank/invalid. */
function toEpoch(value: string): number | undefined {
  if (!value) return undefined;
  const ms = new Date(value).getTime();
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : undefined;
}

function groupByStage(services: CatalogService[]): [string, CatalogService[]][] {
  const order: string[] = [];
  const map = new Map<string, CatalogService[]>();
  for (const s of services) {
    const stage = s.stage ?? "Other";
    if (!map.has(stage)) {
      map.set(stage, []);
      order.push(stage);
    }
    map.get(stage)!.push(s);
  }
  return order.map((stage) => [stage, map.get(stage)!]);
}
