import { useState } from "react";
import {
  agreementFileUrl,
  clearAgreement,
  fetchClient,
  refreshEngagementRoe,
  saveAgreement,
  uploadAgreementFile,
  type Agreement,
  type ClientDetail,
} from "@/data/serverSource";
import { useData } from "./useData";
import { href } from "./router";
import {
  Button,
  ErrorNote,
  Field,
  Loading,
  Modal,
  Sections,
  PageHeader,
  Panel,
  Pill,
  TextArea,
  TextInput,
} from "./ui";

export function ScopePage({ clientId, engagementId }: { clientId: string; engagementId: string }) {
  const { data, error, loading, reload } = useData<ClientDetail>(() => fetchClient(clientId), [clientId]);
  if (loading && !data) return <Loading />;
  if (error && !data)
    return (
      <div>
        <PageHeader title="Scope & agreement" />
        <ErrorNote message={error} />
      </div>
    );
  if (!data) return null;
  return (
    <ScopeForm
      clientId={clientId}
      engagementId={engagementId}
      agreement={data.agreement}
      hasFile={!!data.agreementFile}
      fileName={data.agreementFile?.filename ?? null}
      onChanged={reload}
    />
  );
}

function ScopeForm({
  clientId,
  engagementId,
  agreement,
  hasFile,
  fileName,
  onChanged,
}: {
  clientId: string;
  engagementId: string;
  agreement: Agreement | null;
  hasFile: boolean;
  fileName: string | null;
  onChanged: () => void;
}) {
  const [excluded, setExcluded] = useState((agreement?.excludedHosts ?? []).join("\n"));
  const [technique, setTechnique] = useState(agreement?.techniqueRestrictions ?? "");
  const [dataHandling, setDataHandling] = useState(agreement?.dataHandling ?? "");
  const [start, setStart] = useState(toInput(agreement?.testingWindow?.start));
  const [end, setEnd] = useState(toInput(agreement?.testingWindow?.end));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [active, setActive] = useState(0);
  const [confirming, setConfirming] = useState(false);
  const [saved, setSaved] = useState(false);

  const save = async () => {
    setBusy(true);
    setErr(null);
    setSaved(false);
    const body: Partial<Agreement> = {
      excludedHosts: excluded
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean),
      techniqueRestrictions: technique.trim(),
      dataHandling: dataHandling.trim(),
    };
    const s = fromInput(start);
    const e = fromInput(end);
    if (s && e) body.testingWindow = { start: s, end: e };
    const res = await saveAgreement(clientId, body);
    if (res.ok) await refreshEngagementRoe(engagementId);
    setBusy(false);
    if (res.ok) {
      setSaved(true);
      onChanged();
    } else setErr(res.error);
  };

  const clear = async () => {
    setBusy(true);
    const result = await clearAgreement(clientId);
    setConfirming(false);
    setSaved(false);
    if (!result.ok) {
      setBusy(false);
      setErr(result.error);
      return;
    }
    setErr(null);
    setBusy(false);
    setExcluded("");
    setTechnique("");
    setDataHandling("");
    setStart("");
    setEnd("");
    onChanged();
  };

  return (
    <div>
      <PageHeader
        title="Scope & agreement"
        sub="These rules apply across this client’s pentests."
        back={{ href: href("clients", clientId, "p", engagementId, "overview"), label: "Overview" }}
        actions={agreement ? <Pill status="done">Set</Pill> : <Pill status="in_progress">Not set</Pill>}
      />

      <Sections labels={["Rules", "Data", "Schedule", "Agreement"]} active={active} onChange={setActive} />
      {active !== 3 && (
        <Panel>
          <div className="space-y-4" onChange={() => setSaved(false)}>
            {active === 0 && (
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label="Excluded hosts" hint="Enter one excluded host or range per line.">
                  <TextArea
                    rows={3}
                    value={excluded}
                    onChange={(e) => setExcluded(e.target.value)}
                    placeholder={"legacy.client.com\n10.0.0.0/8"}
                  />
                </Field>
                <Field label="Technique restrictions" hint="List any techniques the client prohibits.">
                  <TextArea rows={3} value={technique} onChange={(e) => setTechnique(e.target.value)} />
                </Field>
              </div>
            )}
            {active === 1 && (
              <Field label="Data handling" hint="How findings and any captured data are stored and shared.">
                <TextArea rows={3} value={dataHandling} onChange={(e) => setDataHandling(e.target.value)} />
              </Field>
            )}
            {active === 2 && (
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label="Testing window start" hint="Optional. Scans outside the window are blocked.">
                  <TextInput type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
                </Field>
                <Field label="Testing window end">
                  <TextInput type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
                </Field>
              </div>
            )}
            {err && <ErrorNote message={err} />}
            <div className="flex flex-wrap items-center gap-3 border-t border-line pt-4">
              <Button variant="primary" onClick={() => void save()} disabled={busy}>
                {busy ? "Saving…" : "Save scope"}
              </Button>
              {agreement && (
                <button
                  onClick={() => setConfirming(true)}
                  disabled={busy}
                  className="text-sm text-faint hover:text-red-300"
                >
                  Clear scope
                </button>
              )}
              {saved && (
                <span role="status" className="text-sm text-emerald-300">
                  Scope saved.
                </span>
              )}
            </div>
          </div>
        </Panel>
      )}
      {confirming && (
        <Modal
          title="Clear client scope?"
          onClose={() => setConfirming(false)}
          footer={
            <>
              <Button onClick={() => setConfirming(false)}>Cancel</Button>
              <Button className="text-red-300" disabled={busy} onClick={() => void clear()}>
                Clear scope
              </Button>
            </>
          }
        >
          <p className="text-sm text-muted">
            This removes the saved rules and testing window for this client across pentests.
          </p>
        </Modal>
      )}
      {active === 3 && (
        <SignedAgreement clientId={clientId} hasFile={hasFile} fileName={fileName} onChanged={onChanged} />
      )}
    </div>
  );
}

function SignedAgreement({
  clientId,
  hasFile,
  fileName,
  onChanged,
}: {
  clientId: string;
  hasFile: boolean;
  fileName: string | null;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const upload = async (file: File | undefined) => {
    if (!file) return;
    setBusy(true);
    setErr(null);
    const res = await uploadAgreementFile(clientId, file);
    setBusy(false);
    if (res.ok) onChanged();
    else setErr(res.error);
  };

  return (
    <Panel title="Signed agreement">
      <div className="space-y-3">
        {hasFile ? (
          <p className="text-sm text-muted">
            On file:{" "}
            <a href={agreementFileUrl(clientId)} className="text-act-ink hover:underline">
              {fileName ?? "download"}
            </a>
          </p>
        ) : (
          <p className="text-sm text-faint">No signed agreement uploaded yet.</p>
        )}
        {err && <ErrorNote message={err} />}
        <label className="inline-block">
          <span className="sr-only">Upload signed agreement</span>
          <input
            type="file"
            accept=".pdf,.png,.jpg,.jpeg"
            disabled={busy}
            onChange={(e) => void upload(e.target.files?.[0])}
            className="block text-sm text-muted file:mr-3 file:cursor-pointer file:rounded-lg file:border file:border-line-strong file:bg-raised file:px-3.5 file:py-2 file:text-sm file:font-medium file:text-ink hover:file:border-faint"
          />
        </label>
      </div>
    </Panel>
  );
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
