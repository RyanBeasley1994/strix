import type { Agreement } from "@/data/serverSource";

/**
 * Form-side helpers for the rules-of-engagement agreement.
 *
 * The server (`clients.py` `validate_agreement`) is the authority. The checks in
 * `validateAgreementForm` mirror its rules exactly (same caps, same window
 * rules) so the setup wizard can stop on the step that holds the problem rather
 * than only failing at the final save. They add no rule of their own.
 */

// Mirrors clients.py MAX_EXCLUDED_HOSTS / MAX_EXCLUDED_HOST_LEN / MAX_FREE_TEXT.
export const MAX_EXCLUDED_HOSTS = 100;
export const MAX_EXCLUDED_HOST_LEN = 300;
export const MAX_FREE_TEXT = 20_000;

export interface AgreementForm {
  hosts: string;
  techniques: string;
  dataHandling: string;
  start: string;
  end: string;
}

export type AgreementField = keyof AgreementForm;
export type AgreementErrors = Partial<Record<AgreementField, string>>;

/** Convert a datetime-local string to unix seconds, or 0 if empty/invalid. */
export function toUnix(value: string): number {
  if (!value) return 0;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : 0;
}

/** Unix seconds to a datetime-local input value, or "". */
export function toLocalInput(seconds: number | undefined): string {
  if (!seconds) return "";
  const d = new Date(seconds * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formFromAgreement(agreement: Agreement | null): AgreementForm {
  return {
    hosts: (agreement?.excludedHosts ?? []).join("\n"),
    techniques: agreement?.techniqueRestrictions ?? "",
    dataHandling: agreement?.dataHandling ?? "",
    start: toLocalInput(agreement?.testingWindow?.start),
    end: toLocalInput(agreement?.testingWindow?.end),
  };
}

export function parseHosts(hosts: string): string[] {
  return hosts
    .split("\n")
    .map((h) => h.trim())
    .filter(Boolean);
}

/** The exact request body the agreement endpoint takes (same as the old editor sent). */
export function agreementBody(form: AgreementForm): Partial<Agreement> {
  const body: Partial<Agreement> = {
    excludedHosts: parseHosts(form.hosts),
    techniqueRestrictions: form.techniques,
    dataHandling: form.dataHandling,
  };
  const s = toUnix(form.start);
  const e = toUnix(form.end);
  if (s || e) body.testingWindow = { start: s, end: e };
  return body;
}

/** Client-side mirror of validate_agreement; an empty object means valid. */
export function validateAgreementForm(form: AgreementForm): AgreementErrors {
  const errors: AgreementErrors = {};
  const hosts = parseHosts(form.hosts);
  if (hosts.some((h) => h.length > MAX_EXCLUDED_HOST_LEN)) {
    errors.hosts = `An excluded host must be at most ${MAX_EXCLUDED_HOST_LEN} characters.`;
  } else if (hosts.length > MAX_EXCLUDED_HOSTS) {
    errors.hosts = `At most ${MAX_EXCLUDED_HOSTS} excluded hosts.`;
  }
  if (form.techniques.length > MAX_FREE_TEXT) {
    errors.techniques = `Must be at most ${MAX_FREE_TEXT.toLocaleString()} characters.`;
  }
  if (form.dataHandling.length > MAX_FREE_TEXT) {
    errors.dataHandling = `Must be at most ${MAX_FREE_TEXT.toLocaleString()} characters.`;
  }
  const s = toUnix(form.start);
  const e = toUnix(form.end);
  if (s || e) {
    if (!s) errors.start = "Set a start, or clear both to allow testing at any time.";
    if (!e) errors.end = "Set an end, or clear both to allow testing at any time.";
    if (s && e && e < s) errors.end = "The window must end at or after it starts.";
  }
  return errors;
}

export type WindowState =
  | { kind: "none" }
  | { kind: "open"; end: number }
  | { kind: "upcoming"; start: number }
  | { kind: "closed"; end: number };

/** Where "now" sits relative to a testing window. The runner blocks scans outside it. */
export function windowState(
  window: Agreement["testingWindow"] | undefined,
  now = Date.now() / 1000
): WindowState {
  if (!window || !window.start || !window.end) return { kind: "none" };
  if (now < window.start) return { kind: "upcoming", start: window.start };
  if (now > window.end) return { kind: "closed", end: window.end };
  return { kind: "open", end: window.end };
}

export function formatWhen(seconds: number): string {
  return new Date(seconds * 1000).toLocaleString(undefined, {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function timeAgo(seconds: number, now = Date.now() / 1000): string {
  const d = Math.max(0, now - seconds);
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.floor(d / 60)}m ago`;
  if (d < 86400) return `${Math.floor(d / 3600)}h ago`;
  if (d < 86400 * 30) return `${Math.floor(d / 86400)}d ago`;
  return new Date(seconds * 1000).toLocaleDateString();
}

/** Only the RoE keys the server snapshots into an engagement, normalised for comparison. */
function roeKey(a: Agreement | null | undefined): string {
  if (!a) return "null";
  const w = a.testingWindow && a.testingWindow.start && a.testingWindow.end ? a.testingWindow : null;
  return JSON.stringify([
    [...(a.excludedHosts ?? [])],
    a.techniqueRestrictions ?? "",
    a.dataHandling ?? "",
    w ? [w.start, w.end] : null,
  ]);
}

export function sameRoe(a: Agreement | null | undefined, b: Agreement | null | undefined): boolean {
  return roeKey(a) === roeKey(b);
}
