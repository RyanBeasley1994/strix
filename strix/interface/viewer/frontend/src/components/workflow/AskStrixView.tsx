import { useEffect, useState } from "react";
import { Button, ErrorNote, Field, Select, TextArea, Modal, Panel, PageHeader } from "@/workspace/ui";
import { fetchClients, fetchRuns, startAdhocScan, type Client } from "@/data/serverSource";
import { CapsRow, TargetPicker, parseNum } from "./common";

/**
 * Free-form launcher: an escape hatch alongside the structured engagement flow.
 * Type any instruction against any target and it runs. Optionally scope it to a
 * client, which snapshots that client's agreement into the job so RoE still
 * applies and records the run in the client's history.
 */
export function AskStrixView({ onOpenRun }: { onOpenRun: (name: string) => void }) {
  const [optionsOpen, setOptionsOpen] = useState(false);
  const [clients, setClients] = useState<Client[]>([]);
  const [clientId, setClientId] = useState("");
  const [kind, setKind] = useState<"url" | "code">("url");
  const [target, setTarget] = useState("");
  const [instruction, setInstruction] = useState("");
  const [mode, setMode] = useState("standard");
  const [budget, setBudget] = useState("");
  const [minutes, setMinutes] = useState("");
  const [owner, setOwner] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<{ jobId: string; stalled: boolean } | null>(null);

  useEffect(() => {
    fetchClients()
      .then(setClients)
      .catch(() => undefined);
  }, []);

  const submit = async () => {
    if (!target.trim()) {
      setError("Enter a target first.");
      return;
    }
    if (kind === "url" && !owner) {
      setError("Confirm you are authorised to test this URL target.");
      return;
    }
    setBusy(true);
    setError(null);
    setPending(null);
    const before = new Set(((await fetchRuns().catch(() => null))?.runs ?? []).map((r) => r.name));
    const res = await startAdhocScan({
      target_kind: kind,
      target: target.trim(),
      instruction: instruction.trim(),
      mode,
      budget: parseNum(budget),
      minutes: parseNum(minutes),
      confirmedOwner: owner,
      clientId: clientId || undefined,
    });
    setBusy(false);
    if (!res.ok) {
      setError(res.error);
      return;
    }
    if (res.data.run_name) {
      onOpenRun(res.data.run_name);
      return;
    }
    // Queued but not started yet: wait for the scan runner to pick it up, then
    // open its live view. If nothing is processing jobs (e.g. this preview has
    // no runner), the poll times out and we say so plainly.
    setPending({ jobId: res.data.job_id, stalled: false });
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 1500));
      const runs = (await fetchRuns().catch(() => null))?.runs ?? [];
      const fresh = runs.find((r) => !before.has(r.name));
      if (fresh) {
        onOpenRun(fresh.name);
        return;
      }
    }
    setPending({ jobId: res.data.job_id, stalled: true });
  };

  return (
    <div>
      <PageHeader title="Ask" sub="A standalone task, optionally linked to a client." />
      <Panel title="New run" action={<Button onClick={() => setOptionsOpen(true)}>Run settings</Button>}>
        <div className="space-y-4">
          <Field label="Target">
            <TargetPicker kind={kind} value={target} onKind={setKind} onValue={setTarget} />
          </Field>
          <Field label="Instruction" hint="Optional. Leave blank for a standard scan.">
            <TextArea
              rows={3}
              value={instruction}
              onChange={(e) => setInstruction(e.target.value)}
              placeholder="Describe the task…"
            />
          </Field>
          {optionsOpen && (
            <Modal
              title="Run settings"
              onClose={() => setOptionsOpen(false)}
              footer={<Button onClick={() => setOptionsOpen(false)}>Done</Button>}
            >
              <div className="grid gap-3 sm:grid-cols-3">
                <Field label="Mode">
                  <Select value={mode} onChange={(e) => setMode(e.target.value)}>
                    <option value="quick">Quick</option>
                    <option value="standard">Standard</option>
                    <option value="deep">Deep</option>
                  </Select>
                </Field>
                <div className="sm:col-span-2">
                  <CapsRow budget={budget} minutes={minutes} onBudget={setBudget} onMinutes={setMinutes} />
                </div>
              </div>
            </Modal>
          )}
          <button
            type="button"
            className="block text-left text-xs text-act-ink"
            onClick={() => setOptionsOpen(true)}
          >
            {mode.charAt(0).toUpperCase() + mode.slice(1)} · {budget ? "$" + budget : "Default budget"} ·{" "}
            {minutes ? minutes + " min" : "Default duration"}
          </button>
          <Field label="Run this for" hint="Select a client to apply their agreement.">
            <Select value={clientId} onChange={(e) => setClientId(e.target.value)}>
              <option value="">No client (unscoped)</option>
              {clients.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </Select>
          </Field>
          {kind === "url" && (
            <label className="flex items-center gap-2 text-sm text-muted">
              <input
                type="checkbox"
                checked={owner}
                onChange={(e) => setOwner(e.target.checked)}
                className="h-4 w-4 accent-act"
              />
              I own, or am authorised to test, this target.
            </label>
          )}
          <ErrorNote message={error} />
          <Button variant="primary" onClick={() => void submit()} disabled={busy}>
            {busy ? "Starting…" : "Run"}
          </Button>
          {pending && (
            <p className="text-sm text-[#888]">
              {pending.stalled
                ? `Queued (job ${pending.jobId}), but nothing has started it. The scan runner isn't processing jobs here (the preview has no runner); it will start once a runner picks it up.`
                : `Scan queued (job ${pending.jobId}). Opening its live view as soon as it starts…`}
            </p>
          )}
        </div>
      </Panel>
    </div>
  );
}
