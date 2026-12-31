import { useCallback, useEffect, useRef, useState } from "react";

/**
 * Minimal data hook for the workspace screens: runs an async fetch, tracks
 * loading / error, and exposes a `reload`. Every page polls or reloads through
 * this so the shape is identical across the workspace.
 */
export function useData<T>(fn: () => Promise<T>, deps: unknown[] = []): {
  data: T | null;
  error: string | null;
  loading: boolean;
  reload: () => void;
  setData: (value: T) => void;
} {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  // Latest-call guard: a reload while one is in flight must win.
  const token = useRef(0);

  // The fetch identity changes with deps; useCallback keeps the effect stable otherwise.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const run = useCallback(fn, deps);

  const load = useCallback(() => {
    const mine = ++token.current;
    setLoading(true);
    run()
      .then((value) => {
        if (mine !== token.current) return;
        setData(value);
        setError(null);
      })
      .catch((e: unknown) => {
        if (mine !== token.current) return;
        setError(e instanceof Error ? e.message : "Something went wrong.");
      })
      .finally(() => {
        if (mine === token.current) setLoading(false);
      });
  }, [run]);

  useEffect(() => {
    load();
    return () => {
      // Abandon an in-flight result when deps change or we unmount.
      token.current++;
    };
  }, [load]);

  return { data, error, loading, reload: load, setData };
}
