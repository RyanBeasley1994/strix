import { useEffect, useState } from "react";
import {
  clearAgreement,
  saveAgreement,
  type Agreement,
} from "@/data/serverSource";
import {
  Card,
  ErrorNote,
  Field,
  GhostButton,
  PrimaryButton,
  SectionTitle,
  TextArea,
  TextInput,
} from "./common";

/** Convert a datetime-local string to unix seconds, or 0 if empty/invalid. */
function toUnix(value: string): number {
  if (!value) return 0;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : 0;
}

/** Unix seconds to a datetime-local input value, or "". */
function toLocalInput(seconds: number | undefined): string {
  if (!seconds) return "";
  const d = new Date(seconds * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function AgreementEditor({
  clientId,
  agreement,
  onSaved,
}: {
  clientId: string;
  agreement: Agreement | null;
  onSaved: () => void;
}) {
  const [hosts, setHosts] = useState("");
  const [techniques, setTechniques] = useState("");
  const [dataHandling, setDataHandling] = useState("");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedNote, setSavedNote] = useState(false);

  useEffect(() => {
    setHosts((agreement?.excludedHosts ?? []).join("\n"));
    setTechniques(agreement?.techniqueRestrictions ?? "");
    setDataHandling(agreement?.dataHandling ?? "");
    setStart(toLocalInput(agreement?.testingWindow?.start));
    setEnd(toLocalInput(agreement?.testingWindow?.end));
  }, [agreement]);

  const save = async () => {
    setBusy(true);
    setError(null);
    setSavedNote(false);
    const body: Partial<Agreement> = {
      excludedHosts: hosts
        .split("\n")
        .map((h) => h.trim())
        .filter(Boolean),
      techniqueRestrictions: techniques,
      dataHandling,
    };
    const s = toUnix(start);
    const e = toUnix(end);
    if (s || e) body.testingWindow = { start: s, end: e };
    const res = await saveAgreement(clientId, body);
    setBusy(false);
    if (res.ok) {
      setSavedNote(true);
      onSaved();
    } else {
      setError(res.error);
    }
  };

  const clear = async () => {
    setBusy(true);
    setError(null);
    const res = await clearAgreement(clientId);
    setBusy(false);
    if (res.ok) onSaved();
    else setError(res.error);
  };

  return (
    <Card>
      <SectionTitle sub="Binding rules of engagement. A scan outside the testing window or touching an excluded host is blocked before it starts.">
        Agreement
      </SectionTitle>
      <div className="space-y-4">
        <Field label="Excluded hosts" hint="One per line. Any target matching one of these is blocked.">
          <TextArea
            rows={3}
            value={hosts}
            onChange={(e) => setHosts(e.target.value)}
            placeholder={"admin.client.com\npayments.client.com"}
            className="font-mono"
          />
        </Field>
        <Field label="Technique restrictions" hint="Free text; added to the agent's prompt as a contractual limit.">
          <TextArea
            rows={2}
            value={techniques}
            onChange={(e) => setTechniques(e.target.value)}
            placeholder="No denial-of-service. No social engineering."
          />
        </Field>
        <Field label="Data handling" hint="How findings and extracted data must be handled.">
          <TextArea
            rows={2}
            value={dataHandling}
            onChange={(e) => setDataHandling(e.target.value)}
            placeholder="Redact customer PII in reports. Delete extracted data after the engagement."
          />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Testing window start">
            <TextInput type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
          </Field>
          <Field label="Testing window end">
            <TextInput type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
          </Field>
        </div>
        <ErrorNote message={error} />
        <div className="flex items-center gap-2">
          <PrimaryButton onClick={() => void save()} disabled={busy}>
            Save agreement
          </PrimaryButton>
          {agreement && (
            <GhostButton onClick={() => void clear()} disabled={busy}>
              Clear
            </GhostButton>
          )}
          {savedNote && <span className="text-xs text-emerald-400">Saved.</span>}
        </div>
      </div>
    </Card>
  );
}
