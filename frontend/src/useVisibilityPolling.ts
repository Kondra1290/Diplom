import { useEffect, useRef } from "react";

export function useVisibilityPolling(
  refresh: () => void | Promise<unknown>,
  intervalMilliseconds: number,
  enabled = true,
  runImmediately = false,
): void {
  const refreshRef = useRef(refresh);

  useEffect(() => {
    refreshRef.current = refresh;
  }, [refresh]);

  useEffect(() => {
    if (!enabled) return;
    let disposed = false;
    let inProgress = false;

    const run = () => {
      if (disposed || inProgress || document.visibilityState !== "visible") return;
      inProgress = true;
      void Promise.resolve(refreshRef.current()).finally(() => {
        inProgress = false;
      });
    };
    if (runImmediately) run();
    const timer = window.setInterval(run, intervalMilliseconds);
    window.addEventListener("focus", run);
    document.addEventListener("visibilitychange", run);
    return () => {
      disposed = true;
      window.clearInterval(timer);
      window.removeEventListener("focus", run);
      document.removeEventListener("visibilitychange", run);
    };
  }, [enabled, intervalMilliseconds, runImmediately]);
}
