import { useState } from "react";
import { Plus } from "lucide-react";
import { createEngagement, fetchClient, type ClientDetail, type Engagement } from "@/data/serverSource";
import { useData } from "./useData";
import { go, href } from "./router";
import {
  Button,
  Empty,
  ErrorNote,
  Loading,
  Modal,
  Field,
  TextInput,
  SearchInput,
  usePaged,
  PageHeader,
  Panel,
  Pill,
} from "./ui";

export function ClientHome({ clientId }: { clientId: string }) {
  const { data, error, loading } = useData<ClientDetail>(() => fetchClient(clientId), [clientId]);
  const [creating, setCreating] = useState(false);

  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [query, setQuery] = useState("");
  const [failure, setFailure] = useState<string | null>(null);
  const pentests = [...(data?.engagements ?? [])].sort((a, b) => b.createdAt - a.createdAt);
  const { visible, pager } = usePaged(
    pentests.filter((p) => (p.name ?? "Pentest").toLowerCase().includes(query.trim().toLowerCase()))
  );

  if (loading && !data) return <Loading />;
  if (error && !data)
    return (
      <div className="mx-auto max-w-4xl px-4 py-5 sm:px-8 sm:py-7">
        <ErrorNote message={error} />
        <a href={href("clients")} className="mt-4 inline-block text-sm text-act-ink">
          All clients
        </a>
      </div>
    );
  if (!data) return null;

  const newPentest = async () => {
    if (creating) return;
    setCreating(true);
    setFailure(null);
    const res = await createEngagement(clientId, name.trim());
    setCreating(false);
    if (res.ok) go("clients", clientId, "p", res.data.engagement.id, "overview");
    else setFailure(res.error);
  };

  return (
    <div className="mx-auto max-w-4xl px-4 py-5 sm:px-8 sm:py-7">
      <PageHeader
        title={data.client.name}
        sub="Each pentest holds its own scans, tools, findings and reports."
        back={{ href: href("clients"), label: "All clients" }}
        actions={
          <Button variant="primary" onClick={() => setOpen(true)} disabled={creating}>
            <Plus className="h-4 w-4" />
            {creating ? "Creating…" : "New pentest"}
          </Button>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-2 text-sm text-muted">
        <Pill status={data.agreement ? "done" : "in_progress"}>
          {data.agreement ? "Scope set" : "Scope not set"}
        </Pill>
        {data.agreementFile ? "Signed agreement on file" : "No signed agreement uploaded"}
      </div>

      {open && (
        <Modal
          title="New pentest"
          sub={data.client.name}
          onClose={() => setOpen(false)}
          footer={
            <>
              <Button onClick={() => setOpen(false)}>Cancel</Button>
              <Button variant="primary" disabled={creating} onClick={() => void newPentest()}>
                {creating ? "Creating…" : "Create pentest"}
              </Button>
            </>
          }
        >
          <ErrorNote message={failure} />
          <Field label="Pentest name" hint="Leave blank to use the default name.">
            <TextInput
              autoFocus
              value={name}
              onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void newPentest()}
            />
          </Field>
        </Modal>
      )}
      <Panel
        title={`Pentests (${pentests.length})`}
        flush
        action={
          pentests.length > 0 && <SearchInput value={query} onChange={setQuery} label="Search pentests" />
        }
      >
        {pentests.length === 0 ? (
          <Empty
            title="No pentests yet"
            action={
              <Button variant="primary" onClick={() => setOpen(true)} disabled={creating}>
                Create the first pentest
              </Button>
            }
          >
            A pentest is the container for everything you do for this client: scans, tools, findings and
            reports.
          </Empty>
        ) : visible.length === 0 ? (
          <Empty title="No matching pentests" />
        ) : (
          <ul className="divide-y divide-line">
            {visible.map((p) => (
              <PentestRow key={p.id} clientId={clientId} pentest={p} />
            ))}
          </ul>
        )}
        {pager}
      </Panel>
    </div>
  );
}

function PentestRow({ clientId, pentest }: { clientId: string; pentest: Engagement }) {
  const scans = pentest.scanRuns?.length ?? 0;
  const running = (pentest.scanRuns ?? []).filter(
    (r) => r.state && r.state !== "done" && r.state !== "failed" && r.state !== "stopped"
  ).length;
  return (
    <li>
      <button
        onClick={() => go("clients", clientId, "p", pentest.id, "overview")}
        className="flex w-full items-center gap-4 px-4 py-3 text-left transition-colors hover:bg-raised/60"
      >
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="truncate text-sm font-medium text-ink">{pentest.name ?? "Pentest"}</span>
            {running > 0 && <Pill status="running">{running} running</Pill>}
          </div>
          <p className="mt-0.5 text-xs text-faint">
            {fmtDate(pentest.createdAt)} · {scans} {scans === 1 ? "scan" : "scans"}
          </p>
        </div>
        <span className="text-sm text-faint">Open →</span>
      </button>
    </li>
  );
}

function fmtDate(unixSeconds: number): string {
  if (!unixSeconds) return "";
  return new Date(unixSeconds * 1000).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}
