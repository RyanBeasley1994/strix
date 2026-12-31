import { useState } from "react";
import { Plus } from "lucide-react";
import {
  fetchEngagement,
  saveHardeningItem,
  type EngagementDetail,
  type HardeningItem,
} from "@/data/serverSource";
import { useData } from "./useData";
import { href } from "./router";
import {
  Button,
  Empty,
  ErrorNote,
  Field,
  Loading,
  Modal,
  usePaged,
  PageHeader,
  Panel,
  Select,
  TextArea,
  TextInput,
} from "./ui";

const STATUSES: { value: HardeningItem["status"]; label: string }[] = [
  { value: "not_started", label: "Not started" },
  { value: "in_progress", label: "In progress" },
  { value: "done", label: "Done" },
  { value: "client_declined", label: "Client declined" },
];

const STATUS_CLASS: Record<HardeningItem["status"], string> = {
  not_started: "text-faint",
  in_progress: "text-amber-200",
  done: "text-emerald-300",
  client_declined: "text-muted",
};

export function FixesPage({ clientId, engagementId }: { clientId: string; engagementId: string }) {
  const { data, error, loading, reload } = useData<EngagementDetail>(
    () => fetchEngagement(engagementId),
    [engagementId]
  );
  const [adding, setAdding] = useState(false);

  const { visible, pager } = usePaged(data?.engagement.hardeningItems ?? []);
  if (loading && !data) return <Loading />;
  if (error && !data)
    return (
      <div>
        <PageHeader title="Fixes & retests" />
        <ErrorNote message={error} />
      </div>
    );
  if (!data) return null;

  const items = data.engagement.hardeningItems ?? [];

  return (
    <div>
      <PageHeader
        title="Fixes & retests"
        sub="Track remediation of this pentest's findings through to a retest."
        back={{ href: href("clients", clientId, "p", engagementId, "overview"), label: "Overview" }}
        actions={
          <Button variant="primary" onClick={() => setAdding(true)}>
            <Plus className="h-4 w-4" />
            Add fix
          </Button>
        }
      />

      {adding && (
        <AddFix
          engagementId={engagementId}
          onDone={() => {
            setAdding(false);
            reload();
          }}
          onCancel={() => setAdding(false)}
        />
      )}

      <Panel flush>
        {items.length === 0 ? (
          <Empty title="No fixes tracked yet">
            Add a remediation item for a finding, then move it to Done and retest from the Tests page.
          </Empty>
        ) : (
          <ul className="divide-y divide-line">
            {visible.map((item) => (
              <FixRow key={item.id} item={item} engagementId={engagementId} onChanged={reload} />
            ))}
          </ul>
        )}
        {pager}
      </Panel>
    </div>
  );
}

function AddFix({
  engagementId,
  onDone,
  onCancel,
}: {
  engagementId: string;
  onDone: () => void;
  onCancel: () => void;
}) {
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const add = async () => {
    setBusy(true);
    setErr(null);
    const res = await saveHardeningItem(engagementId, {
      op: "add",
      description: description.trim(),
      status: "not_started",
    });
    setBusy(false);
    if (res.ok) onDone();
    else setErr(res.error);
  };

  return (
    <Modal title="Add a fix" onClose={onCancel}>
      <div className="space-y-4">
        <Field label="What needs fixing">
          <TextInput
            autoFocus
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Patch outdated TLS config on the login host"
          />
        </Field>
        {err && <ErrorNote message={err} />}
        <div className="flex justify-end gap-2">
          <Button onClick={onCancel}>Cancel</Button>
          <Button variant="primary" onClick={() => void add()} disabled={!description.trim() || busy}>
            {busy ? "Adding…" : "Add"}
          </Button>
        </div>
      </div>
    </Modal>
  );
}

function FixRow({
  item,
  engagementId,
  onChanged,
}: {
  item: HardeningItem;
  engagementId: string;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState(item.note ?? "");
  const [editingNote, setEditingNote] = useState(false);

  const setStatus = async (status: string) => {
    setBusy(true);
    await saveHardeningItem(engagementId, { op: "update", id: item.id, status });
    setBusy(false);
    onChanged();
  };

  const saveNote = async () => {
    setBusy(true);
    await saveHardeningItem(engagementId, { op: "update", id: item.id, note: note.trim() });
    setBusy(false);
    setEditingNote(false);
    onChanged();
  };

  return (
    <li className="px-5 py-4">
      <div className="flex items-start gap-4">
        <div className="min-w-0 flex-1">
          <p className="text-sm text-ink">{item.description}</p>
          {item.note && !editingNote && <p className="mt-1 text-xs text-faint">{item.note}</p>}
          {editingNote && (
            <div className="mt-2 flex items-start gap-2">
              <TextArea rows={2} value={note} onChange={(e) => setNote(e.target.value)} className="text-sm" />
              <Button onClick={() => void saveNote()} disabled={busy}>
                Save
              </Button>
            </div>
          )}
          {!editingNote && (
            <button onClick={() => setEditingNote(true)} className="mt-1 text-xs text-faint hover:text-ink">
              {item.note ? "Edit note" : "Add note"}
            </button>
          )}
        </div>
        <div className="flex-shrink-0">
          <Select
            value={item.status}
            disabled={busy}
            onChange={(e) => void setStatus(e.target.value)}
            className={STATUS_CLASS[item.status]}
          >
            {STATUSES.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </Select>
        </div>
      </div>
    </li>
  );
}
