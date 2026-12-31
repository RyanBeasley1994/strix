import { useCallback, useEffect, useState } from "react";
import { ArrowLeft, Plus, Users, Building2 } from "lucide-react";
import {
  createClient,
  createEngagement,
  fetchClient,
  fetchClients,
  type Client,
  type ClientDetail,
} from "@/data/serverSource";
import {
  Card,
  ErrorNote,
  GhostButton,
  PrimaryButton,
  SectionTitle,
  TextInput,
} from "./common";
import { AgreementEditor } from "./AgreementEditor";
import { EngagementView } from "./EngagementView";

const PACKAGES: { key: string; label: string; blurb: string }[] = [
  { key: "check", label: "Check", blurb: "Security health check with a plain-English fix list." },
  { key: "test", label: "Test", blurb: "Website & app, API and external infrastructure pentests." },
  {
    key: "deep_test",
    label: "Deep test",
    blurb: "Everything in Test, plus white-box code review and a cloud/Kubernetes review.",
  },
];

export function ClientsView({ onOpenRun }: { onOpenRun: (name: string) => void }) {
  const [clients, setClients] = useState<Client[] | null>(null);
  const [selectedClient, setSelectedClient] = useState<string | null>(null);
  const [selectedEngagement, setSelectedEngagement] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setClients(await fetchClients());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load clients.");
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  if (selectedEngagement) {
    return (
      <EngagementView
        engagementId={selectedEngagement}
        onBack={() => setSelectedEngagement(null)}
        onOpenRun={onOpenRun}
      />
    );
  }

  if (selectedClient) {
    return (
      <ClientDetailView
        clientId={selectedClient}
        onBack={() => setSelectedClient(null)}
        onOpenEngagement={setSelectedEngagement}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2">
        <Users className="h-5 w-5 text-[#888]" aria-hidden="true" />
        <h1 className="text-2xl font-semibold text-white">Clients</h1>
      </div>
      <ErrorNote message={error} />
      <NewClientForm onCreated={refresh} onError={setError} />
      {clients === null ? (
        <p className="text-sm text-[#888]">Loading…</p>
      ) : clients.length === 0 ? (
        <Card>
          <p className="text-sm text-[#888]">
            No clients yet. Add one above to start an engagement.
          </p>
        </Card>
      ) : (
        <div className="space-y-2">
          {clients.map((c) => (
            <button
              key={c.id}
              onClick={() => setSelectedClient(c.id)}
              className="animate-card-in flex w-full cursor-pointer items-center gap-3 rounded-lg border border-[#222] bg-[rgba(255,255,255,0.02)] px-4 py-3 text-left transition-colors hover:border-[#444]"
            >
              <Building2 className="h-4 w-4 flex-shrink-0 text-[#888]" aria-hidden="true" />
              <span className="flex-1 truncate text-sm font-medium text-white">{c.name}</span>
              <span className="text-xs text-[#666]">
                {new Date(c.createdAt * 1000).toLocaleDateString()}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function NewClientForm({
  onCreated,
  onError,
}: {
  onCreated: () => void;
  onError: (m: string | null) => void;
}) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async () => {
    if (!name.trim()) return;
    setBusy(true);
    onError(null);
    const res = await createClient(name.trim());
    setBusy(false);
    if (res.ok) {
      setName("");
      onCreated();
    } else {
      onError(res.error);
    }
  };
  return (
    <Card>
      <SectionTitle>Add a client</SectionTitle>
      <div className="flex gap-2">
        <TextInput
          value={name}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && void submit()}
          placeholder="Client name"
        />
        <PrimaryButton onClick={() => void submit()} disabled={busy || !name.trim()}>
          <span className="inline-flex items-center gap-1.5">
            <Plus className="h-4 w-4" /> Add
          </span>
        </PrimaryButton>
      </div>
    </Card>
  );
}

function ClientDetailView({
  clientId,
  onBack,
  onOpenEngagement,
}: {
  clientId: string;
  onBack: () => void;
  onOpenEngagement: (id: string) => void;
}) {
  const [detail, setDetail] = useState<ClientDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setDetail(await fetchClient(clientId));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load client.");
    }
  }, [clientId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const startEngagement = async (pkg: string) => {
    setError(null);
    const res = await createEngagement(clientId, pkg);
    if (res.ok) onOpenEngagement(res.data.engagement.id);
    else setError(res.error);
  };

  return (
    <div className="space-y-6">
      <button
        onClick={onBack}
        className="inline-flex cursor-pointer items-center gap-1.5 text-sm text-[#888] transition-colors hover:text-white"
      >
        <ArrowLeft className="h-4 w-4" /> All clients
      </button>
      <h1 className="text-2xl font-semibold text-white">{detail?.client.name ?? "Client"}</h1>
      <ErrorNote message={error} />

      <AgreementEditor
        clientId={clientId}
        agreement={detail?.agreement ?? null}
        onSaved={refresh}
      />

      <Card>
        <SectionTitle sub="Pick a package to start a new engagement.">New engagement</SectionTitle>
        <div className="grid gap-3 sm:grid-cols-3">
          {PACKAGES.map((p) => (
            <button
              key={p.key}
              onClick={() => void startEngagement(p.key)}
              className="cursor-pointer rounded-lg border border-[#2a2a2a] p-4 text-left transition-colors hover:border-[#555] hover:bg-white/5"
            >
              <span className="block text-sm font-semibold text-white">{p.label}</span>
              <span className="mt-1 block text-xs text-[#888]">{p.blurb}</span>
            </button>
          ))}
        </div>
      </Card>

      <Card>
        <SectionTitle>Engagements</SectionTitle>
        {!detail || detail.engagements.length === 0 ? (
          <p className="text-sm text-[#888]">No engagements yet.</p>
        ) : (
          <div className="space-y-2">
            {detail.engagements.map((e) => (
              <button
                key={e.id}
                onClick={() => onOpenEngagement(e.id)}
                className="flex w-full cursor-pointer items-center gap-3 rounded-lg border border-[#222] px-4 py-3 text-left transition-colors hover:border-[#444]"
              >
                <span className="flex-1">
                  <span className="block text-sm font-medium capitalize text-white">
                    {e.package.replace("_", " ")}
                  </span>
                  <span className="block text-xs text-[#666]">
                    {e.scanRuns.length} scan{e.scanRuns.length === 1 ? "" : "s"} ·{" "}
                    {new Date(e.createdAt * 1000).toLocaleDateString()}
                  </span>
                </span>
                {e.retestDone && (
                  <span className="text-[11px] font-semibold text-emerald-400">retested</span>
                )}
              </button>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
