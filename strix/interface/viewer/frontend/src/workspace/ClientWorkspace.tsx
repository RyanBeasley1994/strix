import type { ReactNode } from "react";
import {
  Activity,
  ClipboardList,
  FileText,
  FlaskConical,
  Hammer,
  ListChecks,
  ShieldHalf,
  Network,
  ScrollText,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { fetchClient, fetchPentestFindings, type ClientDetail, type Engagement } from "@/data/serverSource";
import { severityCounts } from "@/lib/local-run-parser";
import { cn } from "@/lib/utils";
import { useData } from "./useData";
import { href } from "./router";
import { AgentsPage } from "./AgentsPage";
import { AskPage } from "./AskPage";
import { AuditPage } from "./AuditPage";
import { FindingsPage } from "./FindingsPage";
import { CoveragePage } from "./CoveragePage";
import { FixesPage } from "./FixesPage";
import { ReportsPage } from "./ReportsPage";
import { ContractsPage } from "./ContractsPage";
import { ScopePage } from "./ScopePage";
import { TestsPage } from "./TestsPage";
import { ToolsPage } from "./ToolsPage";
import {
  ErrorNote,
  Loading,
  PageHeader,
  Panel,
  Pill,
  MobileMenu,
  SEVERITIES,
  SEVERITY_FILL,
  buttonClass,
} from "./ui";

interface NavItem {
  page: string;
  label: string;
  icon: ReactNode;
}

const NAV_GROUPS: { heading: string; items: NavItem[] }[] = [
  {
    heading: "Pentest",
    items: [
      { page: "overview", label: "Overview", icon: <Activity className="h-4 w-4" /> },
      { page: "contracts", label: "Contracts & scope", icon: <ScrollText className="h-4 w-4" /> },
      { page: "scope", label: "Technique & data rules", icon: <ShieldCheck className="h-4 w-4" /> },
    ],
  },
  {
    heading: "Testing",
    items: [
      { page: "tests", label: "Tests", icon: <ListChecks className="h-4 w-4" /> },
      { page: "tools", label: "Tools", icon: <FlaskConical className="h-4 w-4" /> },
      { page: "ask", label: "Ask the agent", icon: <Sparkles className="h-4 w-4" /> },
      { page: "agents", label: "Live agents", icon: <Network className="h-4 w-4" /> },
    ],
  },
  {
    heading: "Results",
    items: [
      { page: "findings", label: "Findings", icon: <ClipboardList className="h-4 w-4" /> },
      { page: "coverage", label: "Coverage", icon: <ShieldHalf className="h-4 w-4" /> },
      { page: "fixes", label: "Fixes & retests", icon: <Hammer className="h-4 w-4" /> },
      { page: "reports", label: "Reports", icon: <FileText className="h-4 w-4" /> },
    ],
  },
  {
    heading: "Record",
    items: [{ page: "audit", label: "Audit log", icon: <ScrollText className="h-4 w-4" /> }],
  },
];

export function ClientWorkspace({
  clientId,
  engagementId,
  page,
  onOpenRun,
}: {
  clientId: string;
  engagementId: string;
  page: string;
  onOpenRun?: (name: string) => void;
}) {
  const { data, error, loading } = useData<ClientDetail>(
    () => fetchClient(clientId),
    [clientId, page === "overview"]
  );

  if (loading && !data) return <Loading />;
  if (error && !data) {
    return (
      <div className="mx-auto max-w-3xl px-4 py-5 sm:px-8 sm:py-7">
        <ErrorNote message={error} />
        <a href={href("clients")} className="mt-4 inline-block text-sm text-act-ink">
          All clients
        </a>
      </div>
    );
  }
  if (!data) return null;

  const engagement = data.engagements.find((e) => e.id === engagementId);
  if (!engagement) {
    return (
      <div className="mx-auto max-w-3xl px-4 py-5 sm:px-8 sm:py-7">
        <ErrorNote message="That pentest no longer exists." />
        <a href={href("clients", clientId)} className="mt-4 inline-block text-sm text-act-ink">
          Back to {data.client.name}
        </a>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen flex-col lg:flex-row">
      <ClientRail clientId={clientId} clientName={data.client.name} engagement={engagement} active={page} />
      <main className="min-w-0 flex-1">
        <div className="mx-auto max-w-5xl px-4 py-5 sm:px-8 sm:py-7">
          <PageBody page={page} detail={data} engagement={engagement} onOpenRun={onOpenRun} />
        </div>
      </main>
    </div>
  );
}

function ClientRail({
  clientId,
  clientName,
  engagement,
  active,
}: {
  clientId: string;
  clientName: string;
  engagement: Engagement;
  active: string;
}) {
  const link = (p: string) => href("clients", clientId, "p", engagement.id, p);
  const content = (
    <div className="flex flex-col lg:sticky lg:top-0 lg:h-dvh">
      <div className="border-b border-line px-5 py-4">
        <div className="flex items-center gap-2 text-xs text-faint">
          <a href={href("clients")} className="hover:text-ink">
            Clients
          </a>
          <span>/</span>
          <a href={href("clients", clientId)} className="truncate hover:text-ink" title={clientName}>
            {clientName}
          </a>
        </div>
        <p className="mt-1.5 truncate text-[15px] font-semibold text-ink" title={engagement.name}>
          {engagement.name ?? "Pentest"}
        </p>
      </div>
      <nav className="flex-1 overflow-y-auto px-3 py-4 scrollbar-thin">
        {NAV_GROUPS.map((group) => (
          <div key={group.heading} className="mb-3">
            <p className="px-3 pb-1.5 text-[11px] font-medium uppercase tracking-wide text-faint">
              {group.heading}
            </p>
            {group.items.map((item) => {
              const on = item.page === active;
              return (
                <a
                  key={item.page}
                  href={link(item.page)}
                  aria-current={on ? "page" : undefined}
                  className={cn(
                    "flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors",
                    on ? "bg-raised font-medium text-ink" : "text-muted hover:bg-raised/60 hover:text-ink"
                  )}
                >
                  <span className={on ? "text-act-ink" : "text-faint"}>{item.icon}</span>
                  {item.label}
                </a>
              );
            })}
          </div>
        ))}
      </nav>
    </div>
  );
  return (
    <>
      <MobileMenu title={[clientName, engagement.name].join(" / ")}>{content}</MobileMenu>
      <aside className="hidden w-60 shrink-0 border-r border-line bg-rail lg:block">{content}</aside>
    </>
  );
}

function PageBody({
  page,
  detail,
  engagement,
  onOpenRun,
}: {
  page: string;
  detail: ClientDetail;
  engagement: Engagement;
  onOpenRun?: (name: string) => void;
}) {
  const clientId = detail.client.id;
  const eid = engagement.id;
  switch (page) {
    case "overview":
      return <Overview detail={detail} engagement={engagement} />;
    case "contracts":
      return <ContractsPage clientId={clientId} engagementId={eid} />;
    case "scope":
      return <ScopePage clientId={clientId} engagementId={eid} />;
    case "tests":
      return <TestsPage engagementId={eid} onOpenRun={onOpenRun} />;
    case "tools":
      return <ToolsPage engagementId={eid} onOpenRun={onOpenRun} />;
    case "ask":
      return <AskPage clientId={clientId} engagementId={eid} onOpenRun={onOpenRun} />;
    case "agents":
      return <AgentsPage clientId={clientId} engagementId={eid} onOpenRun={onOpenRun} />;
    case "findings":
      return <FindingsPage clientId={clientId} engagementId={eid} />;
    case "coverage":
      return <CoveragePage clientId={clientId} engagementId={eid} />;
    case "fixes":
      return <FixesPage clientId={clientId} engagementId={eid} />;
    case "reports":
      return <ReportsPage clientId={clientId} engagementId={eid} />;
    case "audit":
      return <AuditPage clientId={clientId} engagementId={eid} />;
    default:
      return <Overview detail={detail} engagement={engagement} />;
  }
}

function Overview({ detail, engagement }: { detail: ClientDetail; engagement: Engagement }) {
  const findings = useData(() => fetchPentestFindings(engagement.id), [engagement.id]);
  const counts = severityCounts(findings.data ?? []);
  const runs = engagement.scanRuns ?? [];
  const running = runs.filter(
    (r) => r.state && r.state !== "done" && r.state !== "failed" && r.state !== "stopped"
  ).length;
  const done = runs.filter((r) => r.state === "done").length;
  const link = (p: string) => href("clients", detail.client.id, "p", engagement.id, p);

  return (
    <div>
      <PageHeader
        title={engagement.name ?? "Pentest"}
        sub={detail.client.name}
        actions={
          <>
            <a className={buttonClass("primary")} href={link("tests")}>
              Run a test
            </a>
            <a className={buttonClass()} href={link("reports")}>
              Reports
            </a>
          </>
        }
      />
      <div className="grid grid-cols-3 gap-2 sm:gap-4">
        <Stat label="Scans done">{done}</Stat>
        <Stat label="Running">
          {running ? <Pill status="running">{running}</Pill> : <span className="text-faint">None</span>}
        </Stat>
        <Stat label="Scope">
          {detail.agreement ? (
            <Pill status="done">Set</Pill>
          ) : (
            <span className="text-base text-amber-200">Not set</span>
          )}
        </Stat>
      </div>
      <div className="mt-6">
        <Panel
          title="Findings by severity"
          action={
            <a href={link("findings")} className="text-sm text-act-ink hover:underline">
              View all
            </a>
          }
        >
          {findings.error ? (
            <ErrorNote message={findings.error} />
          ) : !findings.data ? (
            <Loading />
          ) : (
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
              {SEVERITIES.map((level) => {
                const count = counts[level];
                return (
                  <div key={level}>
                    <div className="flex justify-between text-sm capitalize text-muted">
                      {level}
                      <strong className="tabular-nums text-ink">{count}</strong>
                    </div>
                    <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-raised">
                      <div
                        className={cn("h-full", SEVERITY_FILL[level])}
                        style={{ width: (100 * count) / (findings.data?.length || 1) + "%" }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}

function Stat({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="rounded-xl border border-line bg-panel p-3 sm:p-5">
      <p className="text-xs font-medium uppercase tracking-wide text-faint">{label}</p>
      <div className="mt-2 text-2xl font-semibold tabular-nums text-ink">{children}</div>
    </div>
  );
}
