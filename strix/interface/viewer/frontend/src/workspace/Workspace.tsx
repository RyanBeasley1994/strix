import { useEffect, type ReactNode } from "react";
import { Settings as SettingsIcon, Sparkles, Users } from "lucide-react";
import { AskStrixView } from "@/components/workflow/AskStrixView";
import { SettingsView } from "@/components/workflow/SettingsView";
import type { View } from "@/App";
import { cn } from "@/lib/utils";
import { ClientHome } from "./ClientHome";
import { ClientList } from "./ClientList";
import { ClientWorkspace } from "./ClientWorkspace";
import { MobileMenu } from "./ui";
import { useRoute } from "./router";

interface WorkspaceProps {
  view: View;
  onNav: (view: View) => void;
  brandName: string;
  brandHasLogo: boolean;
  logoSrc: string;
  onBrandingSaved: () => void;
  email: string | null;
  onForget: () => void;
  onOpenRun: (name: string) => void;
}

/**
 * The whole client-facing surface, with ONE sidebar. The top-level rail
 * (Clients / Ask / Settings) shows on the home screens; stepping into a client
 * replaces it with that client's own pentest rail. Mounted by App in place of
 * the legacy run-viewer shell for these views, so there is never a second rail.
 */
export function Workspace({
  view,
  onNav,
  brandName,
  brandHasLogo,
  logoSrc,
  onBrandingSaved,
  email,
  onForget,
  onOpenRun,
}: WorkspaceProps) {
  const parts = useRoute();
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [parts, view]);
  // #/clients/<id>/p/<engagementId>/<page> is a specific pentest: its own rail
  // takes over the whole surface. Everything else keeps the top-level rail.
  const atPentest = view === "clients" && parts[1] && parts[2] === "p" && !!parts[3];

  if (atPentest) {
    return (
      <div className="min-h-screen bg-canvas text-ink">
        <ClientWorkspace
          key={parts[1] + "/" + parts[3]}
          clientId={parts[1]}
          engagementId={parts[3]}
          page={parts[4] ?? "overview"}
          onOpenRun={onOpenRun}
        />
      </div>
    );
  }

  return (
    <div className="flex min-h-screen flex-col lg:flex-row bg-canvas text-ink">
      <TopRail
        view={view}
        onNav={onNav}
        brandName={brandName}
        brandHasLogo={brandHasLogo}
        logoSrc={logoSrc}
        email={email}
        onForget={onForget}
      />
      <main className="min-w-0 flex-1">
        {view === "ask" ? (
          <div className="mx-auto max-w-4xl px-4 py-5 sm:px-8 sm:py-7">
            <AskStrixView onOpenRun={onOpenRun} />
          </div>
        ) : view === "settings" ? (
          <div className="mx-auto max-w-3xl px-4 py-5 sm:px-8 sm:py-7">
            <SettingsView onBrandingSaved={onBrandingSaved} />
          </div>
        ) : parts[1] ? (
          <ClientHome key={parts[1]} clientId={parts[1]} />
        ) : (
          <ClientList />
        )}
      </main>
    </div>
  );
}

const TOP_NAV: { view: View; label: string; icon: ReactNode }[] = [
  { view: "clients", label: "Clients", icon: <Users className="h-4 w-4" /> },
  { view: "ask", label: "Ask", icon: <Sparkles className="h-4 w-4" /> },
  { view: "settings", label: "Settings", icon: <SettingsIcon className="h-4 w-4" /> },
];

function TopRail({
  view,
  onNav,
  brandName,
  brandHasLogo,
  logoSrc,
  email,
  onForget,
}: {
  view: View;
  onNav: (view: View) => void;
  brandName: string;
  brandHasLogo: boolean;
  logoSrc: string;
  email: string | null;
  onForget: () => void;
}) {
  const nav = (next: View) => {
    // Clicking Clients always returns to the list, never a stale client route.
    if (next === "clients") window.location.hash = "#/clients";
    onNav(next);
  };
  const content = (
    <div className="flex flex-col lg:sticky lg:top-0 lg:h-dvh">
      <div className="flex items-center gap-2.5 px-5 py-4">
        <span className="flex h-7 w-7 flex-shrink-0 items-center justify-center overflow-hidden rounded-lg bg-act text-xs font-bold text-canvas">
          {brandHasLogo ? (
            <img src={logoSrc} alt="" className="h-full w-full object-cover" />
          ) : (
            (brandName.trim()[0] ?? "S").toUpperCase()
          )}
        </span>
        <span className="min-w-0 flex-1 truncate text-[15px] font-semibold text-ink">{brandName}</span>
        <span className="rounded bg-raised px-1.5 py-0.5 text-[10px] font-medium text-faint">Local</span>
      </div>

      <nav className="flex-1 px-3 py-2">
        {TOP_NAV.map((item) => {
          const on = item.view === view;
          return (
            <button
              key={item.view}
              type="button"
              onClick={() => nav(item.view)}
              aria-current={on ? "page" : undefined}
              className={cn(
                "flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors",
                on ? "bg-raised font-medium text-ink" : "text-muted hover:bg-raised/60 hover:text-ink"
              )}
            >
              <span className={on ? "text-act-ink" : "text-faint"}>{item.icon}</span>
              {item.label}
            </button>
          );
        })}
      </nav>

      <div className="border-t border-line px-4 py-3">
        <div className="flex items-center gap-2.5">
          <span className="flex h-7 w-7 flex-shrink-0 items-center justify-center rounded-full bg-raised text-[11px] font-semibold text-muted">
            {(email?.[0] ?? "L").toUpperCase()}
          </span>
          <span className="min-w-0 flex-1 truncate text-xs text-muted">{email ?? "Local viewer"}</span>
          {email && (
            <button
              onClick={onForget}
              className="text-xs text-faint hover:text-ink"
              title="Forget this machine"
            >
              Sign out
            </button>
          )}
        </div>
      </div>
    </div>
  );
  return (
    <>
      <MobileMenu title={brandName}>{content}</MobileMenu>
      <aside className="hidden w-56 shrink-0 border-r border-line bg-rail lg:block">{content}</aside>
    </>
  );
}
