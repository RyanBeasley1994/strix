import { useState } from "react";
import { Building2, Plus } from "lucide-react";
import { createClient, fetchClients, setupDemo, type Client } from "@/data/serverSource";
import { useData } from "./useData";
import { go } from "./router";
import {
  Button,
  Empty,
  ErrorNote,
  Field,
  Loading,
  Modal,
  PageHeader,
  Panel,
  Pill,
  SearchInput,
  SeverityCounts,
  Table,
  TextInput,
  usePaged,
  type Column,
} from "./ui";

/** When a client last had activity, as a short relative label. */
function ago(seconds: number | null | undefined): string {
  if (!seconds) return "No activity";
  const d = Math.max(0, Date.now() / 1000 - seconds);
  if (d < 3600) return `${Math.max(1, Math.floor(d / 60))}m ago`;
  if (d < 86400) return `${Math.floor(d / 3600)}h ago`;
  if (d < 86400 * 30) return `${Math.floor(d / 86400)}d ago`;
  return new Date(seconds * 1000).toLocaleDateString();
}

export function ClientList() {
  const { data, error, loading, reload } = useData(fetchClients, []);
  const [query, setQuery] = useState("");
  const [adding, setAdding] = useState(false);

  const [demoBusy, setDemoBusy] = useState(false);

  const clients = data ?? [];
  const filtered = clients.filter((c) => c.name.toLowerCase().includes(query.trim().toLowerCase()));
  const { visible, pager } = usePaged(filtered, 7);

  const startDemo = async () => {
    setDemoBusy(true);
    const res = await setupDemo();
    setDemoBusy(false);
    if (res.ok) go("clients", res.data.clientId, "p", res.data.engagementId, "tests");
  };

  const columns: Column<Client>[] = [
    {
      label: "Client",
      render: (c) => (
        <span className="flex items-center gap-3">
          <span className="flex h-8 w-8 flex-shrink-0 items-center justify-center rounded-lg bg-raised text-faint">
            <Building2 className="h-4 w-4" aria-hidden="true" />
          </span>
          <span className="wrap-anywhere font-medium text-ink">
            {c.name}
            <span className="block text-xs text-muted md:hidden">
              {c.activeEngagement?.name} · {ago(c.lastActivity)}
              {c.running ? " · Running" : ""}
            </span>
          </span>
        </span>
      ),
    },
    {
      label: "Pentest",
      className: "hidden md:table-cell",
      render: (c) =>
        c.activeEngagement ? (
          <span className="text-ink">{c.activeEngagement.name}</span>
        ) : (
          <span className="text-faint">Not set up</span>
        ),
    },
    {
      label: "Open findings",
      render: (c) => <SeverityCounts counts={c.openFindings} />,
    },
    {
      label: "Running",
      className: "hidden sm:table-cell tabular-nums",
      render: (c) =>
        c.running ? (
          <Pill status="running">{c.running} running</Pill>
        ) : (
          <span className="text-faint">Idle</span>
        ),
    },
    {
      label: "Last activity",
      className: "hidden md:table-cell text-faint",
      render: (c) => ago(c.lastActivity),
    },
  ];

  return (
    <div className="mx-auto max-w-6xl px-4 py-5 sm:px-8 sm:py-7">
      <PageHeader
        title="Clients"
        sub="Review pentests, findings and recent activity by client."
        actions={
          <>
            <Button onClick={() => void startDemo()} disabled={demoBusy}>
              {demoBusy ? "Setting up…" : "Try a demo target"}
            </Button>
            <Button variant="primary" onClick={() => setAdding(true)}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              New client
            </Button>
          </>
        }
      />

      <ErrorNote message={error} />

      <Panel
        flush
        title={`All clients${clients.length ? ` (${clients.length})` : ""}`}
        action={
          clients.length > 0 && <SearchInput value={query} onChange={setQuery} label="Search clients" />
        }
      >
        {loading && clients.length === 0 ? (
          <Loading />
        ) : clients.length === 0 ? (
          <Empty
            title="No clients yet"
            action={
              <Button variant="primary" onClick={() => setAdding(true)}>
                <Plus className="h-4 w-4" aria-hidden="true" />
                Add your first client
              </Button>
            }
          >
            Add a client to set the scope and start their pentest.
          </Empty>
        ) : filtered.length === 0 ? (
          <Empty title="No matches">Nothing matches that search.</Empty>
        ) : (
          <>
            <Table
              columns={columns}
              rows={visible}
              rowKey={(c) => c.id}
              onOpen={(c) => go("clients", c.id)}
            />
            {pager}
          </>
        )}
      </Panel>

      {adding && (
        <NewClientModal
          onClose={() => setAdding(false)}
          onCreated={(id) => {
            setAdding(false);
            reload();
            go("clients", id);
          }}
        />
      )}
    </div>
  );
}

function NewClientModal({ onClose, onCreated }: { onClose: () => void; onCreated: (id: string) => void }) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    const trimmed = name.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    setError(null);
    const res = await createClient(trimmed);
    setBusy(false);
    if (res.ok) onCreated(res.data.client.id);
    else setError(res.error);
  };

  return (
    <Modal
      title="New client"
      sub="You will set the scope and create their pentest next."
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={() => void submit()} disabled={busy || !name.trim()}>
            Create client
          </Button>
        </>
      }
    >
      <ErrorNote message={error} />
      <Field label="Client name">
        <TextInput
          autoFocus
          value={name}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && void submit()}
          placeholder="Acme Ltd"
        />
      </Field>
    </Modal>
  );
}
