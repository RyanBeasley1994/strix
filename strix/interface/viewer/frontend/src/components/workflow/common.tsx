import React from "react";

/**
 * Small shared primitives for the pentest-as-a-service workflow views
 * (Clients, Engagement, Ask Strix). They match the viewer's existing visual
 * language: dark surfaces, #222 hairline borders, rgba(255,255,255,0.02) card
 * fills, white primary buttons.
 */

export function Card({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`animate-card-in rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5 ${className}`}
    >
      {children}
    </div>
  );
}

export function SectionTitle({
  children,
  sub,
}: {
  children: React.ReactNode;
  sub?: string;
}) {
  return (
    <div className="mb-4">
      <h2 className="text-sm font-semibold text-white">{children}</h2>
      {sub && <p className="mt-0.5 text-xs text-[#888]">{sub}</p>}
    </div>
  );
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <label className="block">
      <span className="mb-1 block text-[11px] font-semibold uppercase tracking-wide text-[#777]">
        {label}
      </span>
      {children}
      {hint && <span className="mt-1 block text-xs text-[#666]">{hint}</span>}
    </label>
  );
}

const INPUT_CLASS =
  "w-full rounded-lg border border-[#2a2a2a] bg-[rgba(255,255,255,0.03)] px-3 py-2 text-sm text-white placeholder-[#555] outline-none transition-colors focus:border-[#555]";

export function TextInput(props: React.InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={`${INPUT_CLASS} ${props.className ?? ""}`} />;
}

export function TextArea(props: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...props} className={`${INPUT_CLASS} ${props.className ?? ""}`} />;
}

export function Select(props: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      {...props}
      className={`${INPUT_CLASS} appearance-none ${props.className ?? ""}`}
    >
      {props.children}
    </select>
  );
}

export function PrimaryButton({
  children,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      {...props}
      className={`cursor-pointer rounded-lg bg-white px-4 py-2 text-sm font-semibold text-black transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40 ${props.className ?? ""}`}
    >
      {children}
    </button>
  );
}

export function GhostButton({
  children,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      {...props}
      className={`cursor-pointer rounded-lg border border-[#2a2a2a] px-3 py-1.5 text-sm font-medium text-white transition-colors hover:bg-white/5 disabled:cursor-not-allowed disabled:opacity-40 ${props.className ?? ""}`}
    >
      {children}
    </button>
  );
}

const STATUS_STYLES: Record<string, string> = {
  pass: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  done: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  fail: "bg-red-500/15 text-red-300 border-red-500/30",
  in_progress: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  not_checked: "bg-white/5 text-[#999] border-white/10",
  not_started: "bg-white/5 text-[#999] border-white/10",
  client_declined: "bg-white/5 text-[#999] border-white/10",
  n_a: "bg-white/5 text-[#999] border-white/10",
  queued: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  running: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  failed: "bg-red-500/15 text-red-300 border-red-500/30",
  stopped: "bg-white/5 text-[#999] border-white/10",
};

export function StatusBadge({ status, label }: { status: string; label?: string }) {
  const cls = STATUS_STYLES[status] ?? "bg-white/5 text-[#999] border-white/10";
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold capitalize ${cls}`}
    >
      {label ?? status.replace(/_/g, " ")}
    </span>
  );
}

export function ErrorNote({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <p className="rounded-lg border border-red-500/30 bg-red-500/5 px-3 py-2 text-sm text-red-300">
      {message}
    </p>
  );
}

/** Shared budget / minutes caps row used by every scan launcher. */
export function CapsRow({
  budget,
  minutes,
  onBudget,
  onMinutes,
}: {
  budget: string;
  minutes: string;
  onBudget: (v: string) => void;
  onMinutes: (v: string) => void;
}) {
  return (
    <div className="grid grid-cols-2 gap-3">
      <Field label="Budget ($)" hint="Max 50">
        <TextInput
          type="number"
          min={1}
          max={50}
          value={budget}
          onChange={(e) => onBudget(e.target.value)}
          placeholder="5"
        />
      </Field>
      <Field label="Time limit (min)" hint="Max 240">
        <TextInput
          type="number"
          min={1}
          max={240}
          value={minutes}
          onChange={(e) => onMinutes(e.target.value)}
          placeholder="60"
        />
      </Field>
    </div>
  );
}

/** url/code target picker, reused by the engagement and ad-hoc launchers. */
export function TargetPicker({
  kind,
  value,
  onKind,
  onValue,
  lockKind,
}: {
  kind: "url" | "code";
  value: string;
  onKind: (k: "url" | "code") => void;
  onValue: (v: string) => void;
  lockKind?: boolean;
}) {
  return (
    <div className="space-y-2">
      {!lockKind && (
        <div className="flex gap-2">
          {(["url", "code"] as const).map((k) => (
            <button
              key={k}
              type="button"
              onClick={() => onKind(k)}
              className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors ${
                kind === k
                  ? "border-white/40 bg-white/10 text-white"
                  : "border-[#2a2a2a] text-[#888] hover:text-white"
              }`}
            >
              {k === "url" ? "URL" : "Source path"}
            </button>
          ))}
        </div>
      )}
      <TextInput
        value={value}
        onChange={(e) => onValue(e.target.value)}
        placeholder={kind === "url" ? "https://client.example.com" : "/workspace/client-repo"}
        className="font-mono"
      />
    </div>
  );
}

export function parseNum(value: string): number | undefined {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : undefined;
}
