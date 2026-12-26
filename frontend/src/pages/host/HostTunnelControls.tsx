import { useEffect, useState } from "react";
import { Shell } from "../../services/bindings/github.com/iammarco11/Wormhole/desktop";

export function HostTunnelControls({ approved }: { approved: boolean }) {
  const [status, setStatus] = useState("checking");
  const [statusError, setStatusError] = useState("");
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (busy) return;
    let active = true;
    async function refresh() {
      try {
        const current = await Shell.HostTunnelStatus();
        if (active) {
          setStatus(current);
          setStatusError("");
        }
      } catch (error) {
        if (active) setStatusError(error instanceof Error ? error.message : "Could not read tunnel status.");
      }
    }
    void refresh();
    const timer = window.setInterval(() => void refresh(), 3000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [busy]);

  async function change(action: () => Promise<string>) {
    setBusy(true);
    setActionError("");
    try {
      setStatus(await action());
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Could not change the host tunnel.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="mb-4 space-y-3 border-t border-white/25 pt-3" aria-labelledby="host-tunnel-heading">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 id="host-tunnel-heading" className="text-sm">Host tunnel</h2>
          <p className="mt-1 text-xs text-muted" role="status">
            {busy ? "Updating tunnel…" : statusError ? "Tunnel status unavailable" : `Service ${status}`}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="rounded-sm border border-white/40 px-3 py-2 text-xs hover:bg-white/10 focus-visible:outline-2 focus-visible:outline-warning disabled:opacity-60"
            disabled={busy || !approved || status !== "stopped" || !!statusError} onClick={() => void change(Shell.StartHosting)}>
            Start hosting
          </button>
          <button type="button" className="rounded-sm border border-white/40 px-3 py-2 text-xs hover:bg-white/10 focus-visible:outline-2 focus-visible:outline-warning disabled:opacity-60"
            disabled={busy || status !== "running" || !!statusError} onClick={() => void change(Shell.StopHosting)}>
            Stop hosting
          </button>
        </div>
      </div>
      {!approved && <p className="text-xs text-muted">Approve a client to start hosting.</p>}
      {(actionError || statusError) && <p className="text-xs text-warning" role="alert">{actionError || statusError}</p>}
    </section>
  );
}
