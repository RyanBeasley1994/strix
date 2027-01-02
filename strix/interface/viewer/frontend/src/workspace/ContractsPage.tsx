import { useState } from "react";
import {
  contractDraftPdfUrl,
  contractSignedPdfUrl,
  createContract,
  fetchClient,
  newContractVersion,
  setClientInternal,
  setContractStatus,
  updateContractDraft,
  uploadSignedContract,
  type ClientDetail,
  type Contract,
  type ContractInput,
  type ContractStatus,
} from "@/data/serverSource";
import { useData } from "./useData";
import { href } from "./router";
import {
  Button,
  Checkbox,
  ErrorNote,
  Field,
  Loading,
  PageHeader,
  Panel,
  Pill,
  Sections,
  TextArea,
  TextInput,
} from "./ui";

const STATUS_PILL: Record<ContractStatus, string> = {
  draft: "in_progress",
  sent: "queued",
  signed: "done",
  expired: "failed",
};

export function ContractsPage({ clientId, engagementId }: { clientId: string; engagementId: string }) {
  const { data, error, loading, reload } = useData<ClientDetail>(
    () => fetchClient(clientId),
    [clientId]
  );
  const [editing, setEditing] = useState<Contract | "new" | null>(null);

  if (loading && !data) return <Loading />;
  if (error && !data)
    return (
      <div>
        <PageHeader title="Contracts & scope" />
        <ErrorNote message={error} />
      </div>
    );
  if (!data) return null;

  if (editing) {
    return (
      <ContractEditor
        clientId={clientId}
        engagementId={engagementId}
        contract={editing === "new" ? null : editing}
        clientName={data.client.name}
        onDone={() => {
          setEditing(null);
          reload();
        }}
        onCancel={() => setEditing(null)}
      />
    );
  }

  return (
    <ContractList
      clientId={clientId}
      engagementId={engagementId}
      contracts={data.contracts ?? []}
      internal={data.client.internal === true}
      onNew={() => setEditing("new")}
      onEdit={(c) => setEditing(c)}
      onChanged={reload}
    />
  );
}

function InternalToggle({
  clientId,
  internal,
  onChanged,
}: {
  clientId: string;
  internal: boolean;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const toggle = async (next: boolean) => {
    setBusy(true);
    setErr(null);
    const res = await setClientInternal(clientId, next);
    setBusy(false);
    if (res.ok) onChanged();
    else setErr(res.error);
  };

  return (
    <Panel>
      <Checkbox checked={internal} onChange={(v) => !busy && void toggle(v)}>
        Internal client — our own infrastructure (no client contract required)
      </Checkbox>
      <p className="mt-1.5 pl-6 text-xs text-faint">
        Turn on only for targets you own or are authorised to test. Scans then run without a signed
        contract, but scope and the other testing rules still apply, and the change is audited.
      </p>
      {err && <ErrorNote message={err} />}
    </Panel>
  );
}

function ContractList({
  clientId,
  engagementId,
  contracts,
  internal,
  onNew,
  onEdit,
  onChanged,
}: {
  clientId: string;
  engagementId: string;
  contracts: Contract[];
  internal: boolean;
  onNew: () => void;
  onEdit: (c: Contract) => void;
  onChanged: () => void;
}) {
  const hasSigned = contracts.some((c) => c.status === "signed");
  return (
    <div>
      <PageHeader
        title="Contracts & scope"
        sub="A signed contract authorises testing. Scans only run under a signed, in-date contract, within its scope."
        back={{ href: href("clients", clientId, "p", engagementId, "overview"), label: "Overview" }}
        actions={<Button variant="primary" onClick={onNew}>New contract</Button>}
      />

      <InternalToggle clientId={clientId} internal={internal} onChanged={onChanged} />

      {internal ? (
        <div className="mb-4 rounded-xl border border-sky-400/20 bg-sky-400/5 px-4 py-3 text-sm text-sky-200">
          Internal client (your own infrastructure). Scans run without a signed contract; scope and the
          other testing rules still apply.
        </div>
      ) : (
        !hasSigned && (
          <div className="mb-4 rounded-xl border border-amber-400/20 bg-amber-400/5 px-4 py-3 text-sm text-amber-200">
            No signed contract yet. Client scans are blocked until a contract is signed and uploaded.
          </div>
        )
      )}

      {contracts.length === 0 ? (
        <Panel>
          <p className="text-sm text-muted">
            No contract yet. Create one with the client, download the draft PDF for them to sign, then
            upload the signed copy.
          </p>
        </Panel>
      ) : (
        <div className="space-y-3">
          {contracts.map((c) => (
            <ContractRow
              key={c.id}
              clientId={clientId}
              contract={c}
              onEdit={() => onEdit(c)}
              onChanged={onChanged}
            />
          ))}
        </div>
      )}
    </div>
  );
}

function ContractRow({
  clientId,
  contract,
  onEdit,
  onChanged,
}: {
  clientId: string;
  contract: Contract;
  onEdit: () => void;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const status = async (s: ContractStatus) => {
    setBusy(true);
    setErr(null);
    const res = await setContractStatus(clientId, contract.id, s);
    setBusy(false);
    if (res.ok) onChanged();
    else setErr(res.error);
  };

  const version = async () => {
    setBusy(true);
    setErr(null);
    const res = await newContractVersion(clientId, contract.id, contractToInput(contract));
    setBusy(false);
    if (res.ok) onChanged();
    else setErr(res.error);
  };

  const upload = async (file: File | undefined) => {
    if (!file) return;
    setBusy(true);
    setErr(null);
    const res = await uploadSignedContract(clientId, contract.id, file);
    setBusy(false);
    if (res.ok) onChanged();
    else setErr(res.error);
  };

  const inScopeCount = Object.values(contract.inScope).reduce((n, l) => n + l.length, 0);

  return (
    <Panel>
      <div className="flex flex-wrap items-center gap-3">
        <span className="font-medium text-ink">Version {contract.version}</span>
        <Pill status={STATUS_PILL[contract.status]}>{contract.status}</Pill>
        <span className="text-sm text-muted">
          {contract.client.legalName || "Unnamed client"} · {inScopeCount} in-scope{" "}
          {inScopeCount === 1 ? "entry" : "entries"}
        </span>
      </div>

      {err && <div className="mt-2"><ErrorNote message={err} /></div>}

      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-line pt-3">
        <a href={contractDraftPdfUrl(clientId, contract.id)} target="_blank" rel="noreferrer">
          <Button>Draft PDF</Button>
        </a>
        {contract.status === "signed" && (
          <a href={contractSignedPdfUrl(clientId, contract.id)} target="_blank" rel="noreferrer">
            <Button>Signed PDF</Button>
          </a>
        )}
        {contract.status === "draft" && (
          <Button onClick={onEdit} disabled={busy}>
            Edit
          </Button>
        )}
        {(contract.status === "draft" || contract.status === "sent") && (
          <label className="inline-block">
            <span className="sr-only">Upload signed PDF</span>
            <input
              type="file"
              accept=".pdf"
              disabled={busy}
              onChange={(e) => void upload(e.target.files?.[0])}
              className="block max-w-[14rem] text-sm text-muted file:mr-3 file:cursor-pointer file:rounded-lg file:border file:border-line-strong file:bg-raised file:px-3 file:py-1.5 file:text-sm file:font-medium file:text-ink hover:file:border-faint"
            />
          </label>
        )}
        {contract.status === "draft" && (
          <Button onClick={() => void status("sent")} disabled={busy}>
            Mark sent
          </Button>
        )}
        <Button onClick={() => void version()} disabled={busy}>
          New version
        </Button>
        {contract.status !== "expired" && (
          <button
            onClick={() => void status("expired")}
            disabled={busy}
            className="text-sm text-faint hover:text-red-300"
          >
            Expire
          </button>
        )}
      </div>
    </Panel>
  );
}

const SECTIONS = ["Client", "Scope", "Schedule", "Commercials", "Accounts & AI"];

function ContractEditor({
  clientId,
  engagementId,
  contract,
  clientName,
  onDone,
  onCancel,
}: {
  clientId: string;
  engagementId: string;
  contract: Contract | null;
  clientName: string;
  onDone: () => void;
  onCancel: () => void;
}) {
  const [active, setActive] = useState(0);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const c = contract?.client;
  const s = contract?.schedule;
  const com = contract?.commercials;

  // Client
  const [legalName, setLegalName] = useState(c?.legalName ?? clientName ?? "");
  const [companyNumber, setCompanyNumber] = useState(c?.companyNumber ?? "");
  const [address, setAddress] = useState(c?.address ?? "");
  const [sigName, setSigName] = useState(c?.signatoryName ?? "");
  const [sigRole, setSigRole] = useState(c?.signatoryRole ?? "");
  const [sigEmail, setSigEmail] = useState(c?.signatoryEmail ?? "");
  // Scope
  const [domains, setDomains] = useState(lines(contract?.inScope.domains));
  const [urls, setUrls] = useState(lines(contract?.inScope.urls));
  const [ipRanges, setIpRanges] = useState(lines(contract?.inScope.ipRanges));
  const [apps, setApps] = useState(lines(contract?.inScope.apps));
  const [apis, setApis] = useState(lines(contract?.inScope.apis));
  const [outSystems, setOutSystems] = useState(lines(contract?.outOfScope.systems));
  const [outActions, setOutActions] = useState(lines(contract?.outOfScope.actions));
  // Schedule
  const [start, setStart] = useState(toInput(s?.start));
  const [end, setEnd] = useState(toInput(s?.end));
  const [hoursStart, setHoursStart] = useState(s?.hoursStart ?? "");
  const [hoursEnd, setHoursEnd] = useState(s?.hoursEnd ?? "");
  const [timezone, setTimezone] = useState(s?.timezone ?? "Europe/London");
  const [testTypes, setTestTypes] = useState(lines(contract?.testTypes));
  // Commercials
  const [price, setPrice] = useState(com?.price ?? "");
  const [paymentTerms, setPaymentTerms] = useState(com?.paymentTerms ?? "");
  const [deliverables, setDeliverables] = useState(lines(com?.deliverables));
  const [retest, setRetest] = useState(com?.retestIncluded ?? false);
  // Accounts & AI
  const [accounts, setAccounts] = useState(
    (contract?.testAccounts ?? [])
      .map((a) => (a.role ? `${a.label} | ${a.role}` : a.label))
      .join("\n")
  );
  const [aiProviders, setAiProviders] = useState(
    lines(contract?.aiProviders) || "OpenRouter"
  );

  const save = async () => {
    setBusy(true);
    setErr(null);
    const body: ContractInput = {
      client: {
        legalName: legalName.trim(),
        companyNumber: companyNumber.trim(),
        address: address.trim(),
        signatoryName: sigName.trim(),
        signatoryRole: sigRole.trim(),
        signatoryEmail: sigEmail.trim(),
      },
      inScope: {
        domains: list(domains),
        urls: list(urls),
        ipRanges: list(ipRanges),
        apps: list(apps),
        apis: list(apis),
      },
      outOfScope: { systems: list(outSystems), actions: list(outActions) },
      testTypes: list(testTypes),
      schedule: {
        start: fromInput(start),
        end: fromInput(end),
        hoursStart: hoursStart || undefined,
        hoursEnd: hoursEnd || undefined,
        timezone: timezone.trim() || undefined,
      },
      testAccounts: list(accounts).map((line) => {
        const [label, role] = line.split("|");
        return { label: (label ?? "").trim(), role: (role ?? "").trim() };
      }),
      aiProviders: list(aiProviders),
      commercials: {
        price: price.trim(),
        paymentTerms: paymentTerms.trim(),
        deliverables: list(deliverables),
        retestIncluded: retest,
      },
    };
    const res = contract
      ? await updateContractDraft(clientId, contract.id, body)
      : await createContract(clientId, body);
    setBusy(false);
    if (res.ok) onDone();
    else setErr(res.error);
  };

  return (
    <div>
      <PageHeader
        title={contract ? `Edit contract (v${contract.version})` : "New contract"}
        sub="Fill this in with the client. Credentials are never stored or printed; supply test-account passwords at scan time."
        back={{ href: href("clients", clientId, "p", engagementId, "contracts"), label: "Contracts" }}
      />
      <Sections labels={SECTIONS} active={active} onChange={setActive} />
      <Panel>
        <div className="space-y-4">
          {active === 0 && (
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Client legal name">
                <TextInput value={legalName} onChange={(e) => setLegalName(e.target.value)} />
              </Field>
              <Field label="Company number">
                <TextInput value={companyNumber} onChange={(e) => setCompanyNumber(e.target.value)} />
              </Field>
              <div className="sm:col-span-2">
                <Field label="Registered address">
                  <TextArea rows={2} value={address} onChange={(e) => setAddress(e.target.value)} />
                </Field>
              </div>
              <Field label="Signatory name">
                <TextInput value={sigName} onChange={(e) => setSigName(e.target.value)} />
              </Field>
              <Field label="Signatory role">
                <TextInput value={sigRole} onChange={(e) => setSigRole(e.target.value)} />
              </Field>
              <Field label="Signatory email">
                <TextInput value={sigEmail} onChange={(e) => setSigEmail(e.target.value)} />
              </Field>
            </div>
          )}
          {active === 1 && (
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Domains" hint="One per line. These bound every scan.">
                <TextArea rows={3} value={domains} onChange={(e) => setDomains(e.target.value)} placeholder={"acme.test\napp.acme.test"} />
              </Field>
              <Field label="URLs" hint="One per line.">
                <TextArea rows={3} value={urls} onChange={(e) => setUrls(e.target.value)} placeholder={"https://app.acme.test"} />
              </Field>
              <Field label="IP ranges" hint="One CIDR or address per line.">
                <TextArea rows={2} value={ipRanges} onChange={(e) => setIpRanges(e.target.value)} placeholder={"203.0.113.0/24"} />
              </Field>
              <Field label="Applications / APIs" hint="Named apps or APIs, one per line.">
                <TextArea rows={2} value={apps} onChange={(e) => setApps(e.target.value)} />
              </Field>
              <Field label="APIs" hint="One per line.">
                <TextArea rows={2} value={apis} onChange={(e) => setApis(e.target.value)} />
              </Field>
              <Field label="Out of scope — systems" hint="Excluded hosts, one per line.">
                <TextArea rows={2} value={outSystems} onChange={(e) => setOutSystems(e.target.value)} />
              </Field>
              <Field label="Out of scope — actions" hint="Excluded actions, one per line.">
                <TextArea rows={2} value={outActions} onChange={(e) => setOutActions(e.target.value)} placeholder={"denial of service"} />
              </Field>
            </div>
          )}
          {active === 2 && (
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Testing window start" hint="Scans outside the window are blocked.">
                <TextInput type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
              </Field>
              <Field label="Testing window end">
                <TextInput type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
              </Field>
              <Field label="Testing hours start" hint="24-hour, e.g. 09:00. Blank means any hour.">
                <TextInput type="time" value={hoursStart} onChange={(e) => setHoursStart(e.target.value)} />
              </Field>
              <Field label="Testing hours end">
                <TextInput type="time" value={hoursEnd} onChange={(e) => setHoursEnd(e.target.value)} />
              </Field>
              <Field label="Timezone" hint="IANA name, e.g. Europe/London.">
                <TextInput value={timezone} onChange={(e) => setTimezone(e.target.value)} />
              </Field>
              <Field label="Test types" hint="One per line, e.g. Web app, API, External network.">
                <TextArea rows={3} value={testTypes} onChange={(e) => setTestTypes(e.target.value)} />
              </Field>
            </div>
          )}
          {active === 3 && (
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Price">
                <TextInput value={price} onChange={(e) => setPrice(e.target.value)} placeholder="£3,000" />
              </Field>
              <Field label="Payment terms">
                <TextInput value={paymentTerms} onChange={(e) => setPaymentTerms(e.target.value)} placeholder="30 days from invoice" />
              </Field>
              <div className="sm:col-span-2">
                <Field label="Deliverables" hint="One per line.">
                  <TextArea rows={3} value={deliverables} onChange={(e) => setDeliverables(e.target.value)} placeholder={"Technical report\nPlain-English summary"} />
                </Field>
              </div>
              <div className="sm:col-span-2">
                <Checkbox checked={retest} onChange={setRetest}>
                  Retest of fixed findings included
                </Checkbox>
              </div>
            </div>
          )}
          {active === 4 && (
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <Field
                  label="Test accounts"
                  hint="One per line as 'label | role'. Passwords are never stored; supply them at scan time."
                >
                  <TextArea rows={3} value={accounts} onChange={(e) => setAccounts(e.target.value)} placeholder={"admin | administrator\nuser | standard user"} />
                </Field>
              </div>
              <div className="sm:col-span-2">
                <Field label="AI providers processing client data" hint="One per line.">
                  <TextArea rows={2} value={aiProviders} onChange={(e) => setAiProviders(e.target.value)} />
                </Field>
              </div>
            </div>
          )}

          {err && <ErrorNote message={err} />}
          <div className="flex flex-wrap items-center gap-3 border-t border-line pt-4">
            <Button variant="primary" onClick={() => void save()} disabled={busy}>
              {busy ? "Saving…" : contract ? "Save draft" : "Create contract"}
            </Button>
            <button onClick={onCancel} disabled={busy} className="text-sm text-faint hover:text-ink">
              Cancel
            </button>
          </div>
        </div>
      </Panel>
    </div>
  );
}

function lines(value: string[] | undefined): string {
  return (value ?? []).join("\n");
}

function list(value: string): string[] {
  return value
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
}

function contractToInput(contract: Contract): ContractInput {
  const { id, groupId, version, clientId, status, createdAt, updatedAt, signedAt, ...rest } = contract;
  void id;
  void groupId;
  void version;
  void clientId;
  void status;
  void createdAt;
  void updatedAt;
  void signedAt;
  return rest as ContractInput;
}

function toInput(sec: number | undefined): string {
  if (!sec) return "";
  const d = new Date(sec * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function fromInput(value: string): number | undefined {
  if (!value) return undefined;
  const ms = new Date(value).getTime();
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : undefined;
}
