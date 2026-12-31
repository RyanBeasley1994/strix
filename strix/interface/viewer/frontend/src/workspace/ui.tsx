import { useEffect, useId, useRef, useState } from "react";
import type {
  ButtonHTMLAttributes,
  InputHTMLAttributes,
  ReactNode,
  SelectHTMLAttributes,
  TextareaHTMLAttributes,
} from "react";
import { ChevronLeft, ChevronRight, Search, Menu, X } from "lucide-react";
import type { VulnerabilitySeverity } from "@/types/issues";
import { cn } from "@/lib/utils";

export const SEVERITIES: VulnerabilitySeverity[] = ["critical", "high", "medium", "low"];

export const SEVERITY_FILL: Record<VulnerabilitySeverity, string> = {
  critical: "bg-red-500",
  high: "bg-orange-500",
  medium: "bg-amber-400",
  low: "bg-sky-500",
};

const FOCUS = "outline-none focus-visible:ring-2 focus-visible:ring-act-ink/70";

type Variant = "primary" | "secondary" | "quiet";

const VARIANTS: Record<Variant, string> = {
  primary: "bg-act text-canvas hover:bg-act-hover",
  secondary: "border border-line-strong bg-raised text-ink hover:border-faint",
  quiet: "text-muted hover:bg-raised hover:text-ink",
};

export function buttonClass(variant: Variant = "secondary", className?: string): string {
  return cn(
    "inline-flex h-9 cursor-pointer items-center justify-center gap-2 whitespace-nowrap rounded-lg px-3.5 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45",
    FOCUS,
    VARIANTS[variant],
    className
  );
}

export function Button({
  variant = "secondary",
  className,
  type = "button",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }) {
  return <button type={type} {...props} className={buttonClass(variant, className)} />;
}

export function Panel({
  title,
  action,
  children,
  className,
  flush,
}: {
  title?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  /** No body padding, for tables and lists that run edge to edge. */
  flush?: boolean;
}) {
  return (
    <section className={cn("overflow-hidden rounded-xl border border-line bg-panel", className)}>
      {title && (
        <header className="flex min-h-12 flex-wrap items-center gap-3 border-b border-line px-4 py-3">
          <h2 className="text-[15px] font-semibold text-ink">{title}</h2>
          {action && (
            <div className="ml-auto flex w-full items-center gap-2 has-[>button]:w-auto sm:w-auto">
              {action}
            </div>
          )}
        </header>
      )}
      <div className={flush ? undefined : "p-4 sm:p-5"}>{children}</div>
    </section>
  );
}

export function PageHeader({
  title,
  sub,
  actions,
  back,
}: {
  title: ReactNode;
  sub?: ReactNode;
  actions?: ReactNode;
  back?: { href: string; label: string };
}) {
  return (
    <header className="mb-5">
      {back && (
        <a
          href={back.href}
          className={cn(
            "mb-3 inline-flex items-center gap-1 rounded text-sm text-muted hover:text-ink",
            FOCUS
          )}
        >
          <ChevronLeft className="h-4 w-4" aria-hidden="true" />
          {back.label}
        </a>
      )}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start">
        <div className="min-w-0 flex-1">
          <h1 className="wrap-anywhere text-2xl font-semibold tracking-tight text-ink">{title}</h1>
          {sub && <div className="mt-1.5 max-w-2xl text-sm leading-6 text-muted">{sub}</div>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </header>
  );
}

export function ErrorNote({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <p
      role="alert"
      className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-200"
    >
      {message}
    </p>
  );
}

export function Empty({
  title,
  children,
  action,
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="px-4 py-10 text-center">
      <p className="text-[15px] font-medium text-ink">{title}</p>
      {children && <p className="mx-auto mt-1.5 max-w-md text-sm leading-6 text-muted">{children}</p>}
      {action && <div className="mt-5 flex justify-center">{action}</div>}
    </div>
  );
}

export function Loading() {
  return <p className="px-4 py-10 text-center text-sm text-muted">Loading…</p>;
}

/** Native <dialog>: the browser handles focus trapping, Escape and the inert page behind it. */
export function Modal({
  title,
  sub,
  onClose,
  children,
  footer,
  wide,
}: {
  title: string;
  sub?: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
    return () => dialog?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      className={cn(
        "ws-modal max-h-[88dvh] w-[calc(100vw-2rem)] overflow-hidden rounded-2xl border border-line-strong bg-panel p-0 shadow-xl",
        wide ? "max-w-2xl" : "max-w-lg"
      )}
    >
      <div className="flex max-h-[88dvh] flex-col">
        <header className="flex items-start gap-4 px-6 pb-4 pt-6">
          <div className="min-w-0 flex-1">
            <h2 id={titleId} className="text-lg font-semibold text-ink">
              {title}
            </h2>
            {sub && <p className="mt-1 text-sm leading-6 text-muted">{sub}</p>}
          </div>
          <Button variant="quiet" className="-mr-2 w-9 px-0" onClick={onClose} aria-label="Close">
            <X className="h-4 w-4" aria-hidden="true" />
          </Button>
        </header>
        <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-6 pb-6 pt-1">{children}</div>
        {footer && (
          <footer className="flex justify-end gap-2 border-t border-line bg-rail px-6 py-4">{footer}</footer>
        )}
      </div>
    </dialog>
  );
}

export function Field({
  label,
  hint,
  error,
  children,
}: {
  label: string;
  hint?: string;
  error?: string;
  children: ReactNode;
}) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-sm font-medium text-ink">{label}</span>
      {children}
      {error ? (
        <span className="mt-1.5 block text-xs text-red-300">{error}</span>
      ) : (
        hint && <span className="mt-1.5 block text-xs leading-5 text-faint">{hint}</span>
      )}
    </label>
  );
}

const INPUT = cn(
  "w-full rounded-lg border border-line-strong bg-canvas px-3 text-sm text-ink placeholder:text-faint transition-colors hover:border-faint",
  FOCUS
);

export function TextInput({ className, ...props }: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={cn(INPUT, "h-10", className)} />;
}

export function TextArea({ className, ...props }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...props} className={cn(INPUT, "py-2.5 leading-6", className)} />;
}

export function Select({ className, ...props }: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select {...props} className={cn(INPUT, "h-10 cursor-pointer", className)} />;
}

export function Checkbox({
  checked,
  onChange,
  children,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  children: ReactNode;
}) {
  return (
    <label className="flex cursor-pointer items-start gap-3 text-sm leading-6 text-ink">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className={cn("mt-1 h-4 w-4 flex-shrink-0 cursor-pointer accent-act", FOCUS)}
      />
      <span className="min-w-0">{children}</span>
    </label>
  );
}

export function SearchInput({
  value,
  onChange,
  label,
}: {
  value: string;
  onChange: (v: string) => void;
  label: string;
}) {
  return (
    <div className="relative w-full sm:w-72">
      <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-faint" aria-hidden="true" />
      <TextInput
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={label}
        aria-label={label}
        className="pl-9"
      />
    </div>
  );
}

const PILL: Record<string, string> = {
  done: "bg-emerald-500/12 text-emerald-300",
  running: "bg-act/18 text-act-ink",
  queued: "bg-act/18 text-act-ink",
  in_progress: "bg-amber-400/12 text-amber-200",
  failed: "bg-red-500/14 text-red-300",
};

export function Pill({ status, children }: { status: string; children: ReactNode }) {
  return (
    <span
      className={cn(
        "inline-flex h-6 items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 text-xs font-medium",
        PILL[status] ?? "bg-raised text-muted"
      )}
    >
      {status === "running" && (
        <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-act-ink" aria-hidden="true" />
      )}
      {children}
    </span>
  );
}

export function SeverityTag({ severity }: { severity: VulnerabilitySeverity }) {
  return (
    <span className="inline-flex items-center gap-2 text-sm capitalize text-ink">
      <span className={cn("h-2 w-2 rounded-full", SEVERITY_FILL[severity])} aria-hidden="true" />
      {severity}
    </span>
  );
}

export function SeverityCounts({
  counts,
}: {
  counts: Partial<Record<VulnerabilitySeverity, number>> | undefined;
}) {
  const shown = SEVERITIES.filter((s) => (counts?.[s] ?? 0) > 0);
  if (shown.length === 0) return <span className="text-sm text-faint">None</span>;
  return (
    <span className="inline-flex flex-wrap gap-2">
      {shown.map((s) => (
        <span key={s} className="inline-flex items-center gap-1.5 text-sm tabular-nums text-ink">
          <span className={cn("h-2 w-2 rounded-full", SEVERITY_FILL[s])} aria-hidden="true" />
          {counts?.[s]}
          <span className="sr-only">{s}</span>
        </span>
      ))}
    </span>
  );
}

export interface Column<T> {
  label: string;
  render: (row: T) => ReactNode;
  className?: string;
}

/** The first column holds the row's link or button; clicking elsewhere on the row does the same. */
export function Table<T>({
  columns,
  rows,
  rowKey,
  onOpen,
}: {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  onOpen?: (row: T) => void;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-line">
            {columns.map((c) => (
              <th
                key={c.label}
                scope="col"
                className={cn("whitespace-nowrap px-4 py-3 text-xs font-medium text-faint", c.className)}
              >
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr
              key={rowKey(row)}
              onClick={onOpen ? () => onOpen(row) : undefined}
              className={cn(
                "border-b border-line last:border-0",
                onOpen && "cursor-pointer transition-colors hover:bg-raised/60"
              )}
            >
              {columns.map((c, i) => (
                <td key={c.label} className={cn("px-4 py-2.5 align-middle text-muted", c.className)}>
                  {i === 0 && onOpen ? (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onOpen(row);
                      }}
                      className={cn("cursor-pointer rounded text-left", FOCUS)}
                    >
                      {c.render(row)}
                    </button>
                  ) : (
                    c.render(row)
                  )}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Pager({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (p: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  if (total <= pageSize) return null;
  return (
    <nav
      aria-label="Pages"
      className="flex items-center gap-3 border-t border-line px-3 py-2 text-xs sm:text-sm text-muted"
    >
      <span className="tabular-nums">
        {(page - 1) * pageSize + 1} to {Math.min(page * pageSize, total)} of {total}
      </span>
      <div className="ml-auto flex items-center gap-2">
        <Button
          className="w-9 px-0"
          disabled={page <= 1}
          onClick={() => onPage(page - 1)}
          aria-label="Previous page"
        >
          <ChevronLeft className="h-4 w-4" aria-hidden="true" />
        </Button>
        <span className="tabular-nums">
          Page {page} of {pages}
        </span>
        <Button
          className="w-9 px-0"
          disabled={page >= pages}
          onClick={() => onPage(page + 1)}
          aria-label="Next page"
        >
          <ChevronRight className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>
    </nav>
  );
}

/** Client-side paging; clamps when filtering shrinks the list. */
export function usePaged<T>(rows: T[], pageSize = 6) {
  const [wanted, setPage] = useState(1);
  const page = Math.min(wanted, Math.max(1, Math.ceil(rows.length / pageSize)));
  return {
    resetPage: () => setPage(1),
    visible: rows.slice((page - 1) * pageSize, page * pageSize),
    pager: <Pager page={page} pageSize={pageSize} total={rows.length} onPage={setPage} />,
  };
}

export function parseNum(value: string): number | undefined {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

export function Sections({
  labels,
  active,
  onChange,
}: {
  labels: string[];
  active: number;
  onChange: (index: number) => void;
}) {
  return (
    <div className="mb-4 flex flex-wrap gap-1 border-b border-line">
      {labels.map((label, index) => (
        <button
          key={label}
          type="button"
          aria-pressed={active === index}
          onClick={() => onChange(index)}
          className={cn(
            "cursor-pointer border-b-2 px-2 sm:px-3 py-2 text-sm font-medium",
            FOCUS,
            active === index ? "border-act text-act-ink" : "border-transparent text-muted hover:text-ink"
          )}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

export function MobileMenu({ title, children }: { title: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="sticky top-0 z-20 flex items-center gap-3 border-b border-line bg-rail px-4 py-2 lg:hidden">
      <Button onClick={() => setOpen(true)} aria-haspopup="dialog">
        <Menu size={16} />
        Menu
      </Button>
      <span className="truncate text-sm font-medium">{title}</span>
      {open && (
        <Modal title="Navigation" onClose={() => setOpen(false)}>
          <div
            onClick={(event) => {
              if ((event.target as Element).closest("a,button")) setOpen(false);
            }}
          >
            {children}
          </div>
        </Modal>
      )}
    </div>
  );
}
