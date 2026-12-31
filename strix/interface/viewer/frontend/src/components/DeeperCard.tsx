import { useState } from "react";
import { CheckCircle, Loader2, Telescope } from "lucide-react";
import { requestDeeperResume, type DeeperOptions } from "@/data/serverSource";

const MODES: { id: "same" | "standard" | "deep"; label: string; hint: string }[] = [
  { id: "same", label: "Same depth", hint: "Keep the scan's own setting" },
  { id: "standard", label: "Standard", hint: "Balanced coverage" },
  { id: "deep", label: "Deep", hint: "Slowest, most thorough" },
];

/**
 * Resume a finished run and search deeper: an optional focus, a deeper scan mode and bigger caps. It
 * leaves a resume request for the scanner that launched the run, which continues the same run folder,
 * so everything already found and explored is kept.
 */
export function DeeperCard({ runName }: { runName: string | null }) {
  const [open, setOpen] = useState(false);
  const [focus, setFocus] = useState("");
  const [mode, setMode] = useState<"same" | "standard" | "deep">("deep");
  const [budget, setBudget] = useState("20");
  const [minutes, setMinutes] = useState("120");
  const [aggressive, setAggressive] = useState(false);
  const [state, setState] = useState<"idle" | "sending" | "sent" | "error">("idle");

  const submit = async () => {
    if (state === "sending" || state === "sent") return;
    setState("sending");
    const options: DeeperOptions = { message: focus.trim() || undefined, aggressive: aggressive || undefined };
    if (mode !== "same") options.mode = mode;
    const b = Number(budget);
    const m = Number(minutes);
    if (Number.isFinite(b) && b > 0) options.budget = b;
    if (Number.isFinite(m) && m >= 1) options.minutes = Math.round(m);
    const result = await requestDeeperResume(runName, options);
    setState(result.ok ? "sent" : "error");
  };

  return (
    <div className="mt-3 rounded-xl border border-[#2a2a2a] bg-[rgba(255,255,255,0.02)]" data-testid="deeper-card">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full items-center gap-3 p-4 text-left"
      >
        <div className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-lg" style={{ border: "1px solid #2a2a2a" }}>
          <Telescope className="h-4 w-4 text-white" aria-hidden="true" />
        </div>
        <div className="min-w-0 flex-1">
          <p className="text-sm font-semibold text-white">Resume and search deeper</p>
          <p className="mt-0.5 text-xs text-[#888]">
            Continue this run with a deeper mode, bigger caps and an optional focus. What it already found is kept.
          </p>
        </div>
        <span className="flex-shrink-0 text-xs text-[#888]">{open ? "Hide" : "Set up"}</span>
      </button>

      {open && (
        <div className="space-y-4 border-t border-[#222] p-4">
          <label className="block">
            <span className="mb-1 block text-xs font-semibold text-white">Focus (optional)</span>
            <textarea
              value={focus}
              onChange={(e) => setFocus(e.target.value)}
              rows={3}
              maxLength={3500}
              placeholder="e.g. go after the admin panel and file upload, and try to chain the SSRF into the metadata service"
              className="w-full rounded-lg border border-[#2a2a2a] bg-black/40 p-2.5 text-sm text-white placeholder:text-[#555]"
              data-testid="deeper-focus"
            />
            <span className="mt-1 block text-[11px] text-[#666]">Left blank, it re-checks covered ground, follows every lead and explores what was not reached.</span>
          </label>

          <div>
            <span className="mb-1 block text-xs font-semibold text-white">Depth</span>
            <div className="flex flex-wrap gap-2" role="radiogroup" aria-label="Depth">
              {MODES.map((m) => (
                <button
                  key={m.id}
                  type="button"
                  role="radio"
                  aria-checked={mode === m.id}
                  onClick={() => setMode(m.id)}
                  title={m.hint}
                  className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors ${
                    mode === m.id ? "border-white bg-white text-black" : "border-[#2a2a2a] text-[#aaa] hover:text-white"
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap gap-4">
            <label className="block">
              <span className="mb-1 block text-xs font-semibold text-white">Spend cap ($)</span>
              <input type="number" min={1} step={1} value={budget} onChange={(e) => setBudget(e.target.value)} className="w-28 rounded-lg border border-[#2a2a2a] bg-black/40 p-2 text-sm text-white" data-testid="deeper-budget" />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-semibold text-white">Time cap (minutes)</span>
              <input type="number" min={1} step={10} value={minutes} onChange={(e) => setMinutes(e.target.value)} className="w-28 rounded-lg border border-[#2a2a2a] bg-black/40 p-2 text-sm text-white" data-testid="deeper-minutes" />
            </label>
          </div>

          <label
            className={`flex items-start gap-2 rounded-lg border p-2.5 text-xs transition-colors ${
              aggressive ? "border-red-500/40 bg-red-500/5 text-white" : "border-[#2a2a2a] text-[#888]"
            }`}
            data-testid="deeper-aggressive"
          >
            <input type="checkbox" className="mt-0.5" checked={aggressive} onChange={(e) => setAggressive(e.target.checked)} />
            <span>
              <span className="font-semibold text-white">Aggressive exploitation.</span> Don&apos;t just prove a finding — actually breach it, pull real
              data, and follow any foothold to other in-scope targets. Still won&apos;t leave anything behind or destroy data.
            </span>
          </label>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={submit}
              disabled={state === "sending" || state === "sent"}
              className="inline-flex items-center gap-1.5 rounded-lg bg-white px-3 py-1.5 text-xs font-semibold text-black transition-opacity hover:opacity-90 disabled:cursor-default disabled:opacity-60"
              data-testid="deeper-submit"
            >
              {state === "sending" ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : state === "sent" ? <CheckCircle className="h-3.5 w-3.5" aria-hidden="true" /> : <Telescope className="h-3.5 w-3.5" aria-hidden="true" />}
              {state === "sending" ? "Sending..." : state === "sent" ? "Resume requested" : state === "error" ? "Failed, retry" : "Resume and search deeper"}
            </button>
            {state === "sent" && (
              <span className="text-xs text-emerald-400">
                Queued. The scanner restarts this run within a few seconds; open the live dashboard from Tendril to follow it.
              </span>
            )}
            {state === "error" && <span className="text-xs text-red-400">Could not queue it. Is the run still finished?</span>}
          </div>
        </div>
      )}
    </div>
  );
}
