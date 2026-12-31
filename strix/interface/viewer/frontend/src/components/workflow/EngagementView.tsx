import { useCallback, useEffect, useState } from "react";
import { ArrowLeft, Download, ExternalLink, Play, Plus, RefreshCw } from "lucide-react";
import {
  engagementReportUrl,
  fetchEngagement,
  runRetest,
  saveHardeningItem,
  startService,
  updateChecklistItem,
  type CatalogService,
  type ChecklistItem,
  type Engagement,
  type EngagementDetail,
  type HardeningItem,
  type ScanRun,
} from "@/data/serverSource";
import {
  CapsRow,
  Card,
  ErrorNote,
  Field,
  GhostButton,
  PrimaryButton,
  SectionTitle,
  Select,
  StatusBadge,
  TargetPicker,
  TextArea,
  TextInput,
  parseNum,
} from "./common";

export function EngagementView({
  engagementId,
  onBack,
  onOpenRun,
}: {
  engagementId: string;
  onBack: () => void;
  onOpenRun: (name: string) => void;
}) {
  const [detail, setDetail] = useState<EngagementDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setDetail(await fetchEngagement(engagementId));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load engagement.");
    }
  }, [engagementId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const applyEngagement = (engagement: Engagement) =>
    setDetail((prev) => (prev ? { ...prev, engagement } : prev));

  if (!detail) {
    return (
      <div className="space-y-4">
        <BackLink onBack={onBack} />
        <ErrorNote message={error} />
        {!error && <p className="text-sm text-[#888]">Loading…</p>}
      </div>
    );
  }

  const { engagement, client, services } = detail;

  return (
    <div className="space-y-6">
      <BackLink onBack={onBack} />
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-semibold capitalize text-white">
          {client?.name ?? "Client"} — {engagement.package.replace("_", " ")}
        </h1>
        <a
          href={engagementReportUrl(engagement.id)}
          download
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#2a2a2a] px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-white/5"
        >
          <Download className="h-3.5 w-3.5" /> Download report
        </a>
        <GhostButton onClick={() => void refresh()}>
          <span className="inline-flex items-center gap-1.5">
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </span>
        </GhostButton>
      </div>

      <ErrorNote message={error} />
      <AgreementSummary engagement={engagement} />

      {services.map((svc) =>
        svc.kind === "strix_scan" ? (
          <ScanServiceCard
            key={svc.key}
            service={svc}
            engagement={engagement}
            onOpenRun={onOpenRun}
            onChanged={applyEngagement}
            onError={setError}
          />
        ) : svc.kind === "checklist" ? (
          <ChecklistCard
            key={svc.key}
            service={svc}
            engagement={engagement}
            onChanged={applyEngagement}
            onError={setError}
          />
        ) : null
      )}

      <HardeningCard engagement={engagement} onChanged={applyEngagement} onError={setError} />
    </div>
  );
}

function BackLink({ onBack }: { onBack: () => void }) {
  return (
    <button
      onClick={onBack}
      className="inline-flex cursor-pointer items-center gap-1.5 text-sm text-[#888] transition-colors hover:text-white"
    >
      <ArrowLeft className="h-4 w-4" /> Back
    </button>
  );
}

function AgreementSummary({ engagement }: { engagement: Engagement }) {
  const roe = engagement.roe;
  return (
    <Card>
      <SectionTitle sub="Snapshot taken when this engagement was created. Edit it on the client page.">
        Rules of engagement
      </SectionTitle>
      {!roe ? (
        <p className="text-sm text-[#888]">No agreement was set for this client.</p>
      ) : (
        <dl className="space-y-2 text-sm">
          <Row label="Excluded hosts">
            {roe.excludedHosts.length ? roe.excludedHosts.join(", ") : "—"}
          </Row>
          <Row label="Technique restrictions">{roe.techniqueRestrictions || "—"}</Row>
          <Row label="Data handling">{roe.dataHandling || "—"}</Row>
          <Row label="Testing window">
            {roe.testingWindow
              ? `${new Date(roe.testingWindow.start * 1000).toLocaleString()} → ${new Date(
                  roe.testingWindow.end * 1000
                ).toLocaleString()}`
              : "—"}
          </Row>
        </dl>
      )}
    </Card>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex gap-3">
      <dt className="w-44 flex-shrink-0 text-[#777]">{label}</dt>
      <dd className="min-w-0 flex-1 break-words text-[#ddd]">{children}</dd>
    </div>
  );
}

function ScanServiceCard({
  service,
  engagement,
  onOpenRun,
  onChanged,
  onError,
}: {
  service: CatalogService;
  engagement: Engagement;
  onOpenRun: (name: string) => void;
  onChanged: (e: Engagement) => void;
  onError: (m: string | null) => void;
}) {
  const scan = service.scan!;
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState(scan.mode);
  const [budget, setBudget] = useState("");
  const [minutes, setMinutes] = useState("");
  const [owner, setOwner] = useState(false);
  const [busy, setBusy] = useState(false);

  const runs = engagement.scanRuns.filter((r) => r.service_key === service.key);
  const isUrl = scan.target_kind === "url";

  const launch = async (retest: boolean) => {
    if (!target.trim()) {
      onError("Enter a target first.");
      return;
    }
    if (isUrl && !owner) {
      onError("Confirm you are authorised to test this URL target.");
      return;
    }
    setBusy(true);
    onError(null);
    const body = {
      service_key: service.key,
      target: target.trim(),
      mode,
      budget: parseNum(budget),
      minutes: parseNum(minutes),
      confirmedOwner: owner,
    };
    const res = retest
      ? await runRetest(engagement.id, body)
      : await startService(engagement.id, body);
    setBusy(false);
    if (res.ok) onChanged(res.data.engagement);
    else onError(res.error);
  };

  return (
    <Card>
      <SectionTitle sub={service.description}>{service.label}</SectionTitle>
      <div className="space-y-3">
        <Field
          label={isUrl ? "Target URL" : "Source path"}
          hint={isUrl ? undefined : "Path to the client's checked-out source on this machine."}
        >
          <TargetPicker
            kind={scan.target_kind}
            value={target}
            onKind={() => undefined}
            onValue={setTarget}
            lockKind
          />
        </Field>
        <div className="grid grid-cols-3 gap-3">
          <Field label="Mode">
            <Select value={mode} onChange={(e) => setMode(e.target.value)}>
              <option value="quick">Quick</option>
              <option value="standard">Standard</option>
              <option value="deep">Deep</option>
            </Select>
          </Field>
          <div className="col-span-2">
            <CapsRow budget={budget} minutes={minutes} onBudget={setBudget} onMinutes={setMinutes} />
          </div>
        </div>
        {isUrl && (
          <label className="flex items-center gap-2 text-sm text-[#bbb]">
            <input
              type="checkbox"
              checked={owner}
              onChange={(e) => setOwner(e.target.checked)}
              className="h-4 w-4 accent-white"
            />
            I own, or am authorised to test, this target.
          </label>
        )}
        <div className="flex items-center gap-2">
          <PrimaryButton onClick={() => void launch(false)} disabled={busy}>
            <span className="inline-flex items-center gap-1.5">
              <Play className="h-4 w-4" /> Start scan
            </span>
          </PrimaryButton>
          {runs.length > 0 && (
            <GhostButton onClick={() => void launch(true)} disabled={busy}>
              Run retest
            </GhostButton>
          )}
        </div>
      </div>

      {runs.length > 0 && <ScanRunList runs={runs} onOpenRun={onOpenRun} />}
    </Card>
  );
}

function ScanRunList({ runs, onOpenRun }: { runs: ScanRun[]; onOpenRun: (name: string) => void }) {
  return (
    <div className="mt-4 space-y-1.5 border-t border-[#1d1d1d] pt-3">
      {runs.map((r) => (
        <div key={r.job_id} className="flex items-center gap-2 text-sm">
          <StatusBadge status={r.state ?? "queued"} />
          {r.retest && <span className="text-[11px] text-[#888]">retest</span>}
          <span className="min-w-0 flex-1 truncate font-mono text-xs text-[#888]">
            {r.target_value}
          </span>
          {r.run_name ? (
            <button
              onClick={() => onOpenRun(r.run_name!)}
              className="inline-flex flex-shrink-0 cursor-pointer items-center gap-1 text-xs font-semibold text-sky-400 hover:text-sky-300"
            >
              Open run <ExternalLink className="h-3 w-3" />
            </button>
          ) : (
            <span className="flex-shrink-0 text-xs text-[#666]">starting…</span>
          )}
        </div>
      ))}
    </div>
  );
}

function ChecklistCard({
  service,
  engagement,
  onChanged,
  onError,
}: {
  service: CatalogService;
  engagement: Engagement;
  onChanged: (e: Engagement) => void;
  onError: (m: string | null) => void;
}) {
  const items = engagement.checklists[service.key] ?? [];
  const update = async (index: number, patch: { status?: string; note?: string }) => {
    onError(null);
    const res = await updateChecklistItem(engagement.id, {
      service_key: service.key,
      index,
      ...patch,
    });
    if (res.ok) onChanged(res.data.engagement);
    else onError(res.error);
  };
  return (
    <Card>
      <SectionTitle sub={service.description}>{service.label}</SectionTitle>
      <div className="space-y-3">
        {items.map((item, i) => (
          <ChecklistRow key={i} item={item} onChange={(patch) => void update(i, patch)} />
        ))}
      </div>
    </Card>
  );
}

function ChecklistRow({
  item,
  onChange,
}: {
  item: ChecklistItem;
  onChange: (patch: { status?: string; note?: string }) => void;
}) {
  const [note, setNote] = useState(item.note);
  return (
    <div className="rounded-lg border border-[#1d1d1d] p-3">
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <p className="text-sm font-medium text-white">{item.label}</p>
          {item.hint && <p className="text-xs text-[#666]">{item.hint}</p>}
        </div>
        <Select
          value={item.status}
          onChange={(e) => onChange({ status: e.target.value })}
          className="w-32 flex-shrink-0"
        >
          <option value="not_checked">Not checked</option>
          <option value="pass">Pass</option>
          <option value="fail">Fail</option>
          <option value="n_a">N/A</option>
        </Select>
      </div>
      <TextArea
        rows={2}
        value={note}
        onChange={(e) => setNote(e.target.value)}
        onBlur={() => note !== item.note && onChange({ note })}
        placeholder="Notes on what was found…"
        className="mt-2"
      />
    </div>
  );
}

function HardeningCard({
  engagement,
  onChanged,
  onError,
}: {
  engagement: Engagement;
  onChanged: (e: Engagement) => void;
  onError: (m: string | null) => void;
}) {
  const [desc, setDesc] = useState("");
  const [findingId, setFindingId] = useState("");
  const [busy, setBusy] = useState(false);

  const add = async () => {
    if (!desc.trim()) return;
    setBusy(true);
    onError(null);
    const res = await saveHardeningItem(engagement.id, {
      op: "add",
      description: desc.trim(),
      findingId: findingId.trim() || null,
    });
    setBusy(false);
    if (res.ok) {
      setDesc("");
      setFindingId("");
      onChanged(res.data.engagement);
    } else {
      onError(res.error);
    }
  };

  const update = async (id: string, patch: Record<string, unknown>) => {
    onError(null);
    const res = await saveHardeningItem(engagement.id, { op: "update", id, ...patch });
    if (res.ok) onChanged(res.data.engagement);
    else onError(res.error);
  };

  return (
    <Card>
      <SectionTitle sub="Track each fix found during testing. Link it to a finding id where it maps to one.">
        Website hardening
      </SectionTitle>
      <div className="space-y-3">
        {engagement.hardeningItems.map((item) => (
          <HardeningRow key={item.id} item={item} onUpdate={(patch) => void update(item.id, patch)} />
        ))}
        <div className="rounded-lg border border-dashed border-[#2a2a2a] p-3">
          <div className="grid gap-2 sm:grid-cols-[1fr_180px]">
            <TextInput
              value={desc}
              onChange={(e) => setDesc(e.target.value)}
              placeholder="Add a security header (CSP) via Cloudflare"
            />
            <TextInput
              value={findingId}
              onChange={(e) => setFindingId(e.target.value)}
              placeholder="Finding id (optional)"
              className="font-mono"
            />
          </div>
          <div className="mt-2">
            <GhostButton onClick={() => void add()} disabled={busy || !desc.trim()}>
              <span className="inline-flex items-center gap-1.5">
                <Plus className="h-3.5 w-3.5" /> Add fix
              </span>
            </GhostButton>
          </div>
        </div>
      </div>
    </Card>
  );
}

function HardeningRow({
  item,
  onUpdate,
}: {
  item: HardeningItem;
  onUpdate: (patch: Record<string, unknown>) => void;
}) {
  const [note, setNote] = useState(item.note);
  return (
    <div className="rounded-lg border border-[#1d1d1d] p-3">
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <p className="text-sm font-medium text-white">{item.description}</p>
          {item.findingId && (
            <p className="font-mono text-xs text-[#666]">finding {item.findingId}</p>
          )}
        </div>
        <Select
          value={item.status}
          onChange={(e) => onUpdate({ status: e.target.value })}
          className="w-40 flex-shrink-0"
        >
          <option value="not_started">Not started</option>
          <option value="in_progress">In progress</option>
          <option value="done">Done</option>
          <option value="client_declined">Client declined</option>
        </Select>
      </div>
      <TextArea
        rows={2}
        value={note}
        onChange={(e) => setNote(e.target.value)}
        onBlur={() => note !== item.note && onUpdate({ note })}
        placeholder="Notes…"
        className="mt-2"
      />
    </div>
  );
}
