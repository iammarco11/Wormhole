import { Clipboard } from "@wailsio/runtime";
import { useEffect, useState } from "react";
import { Shell } from "../../services/bindings/github.com/iammarco11/Wormhole/desktop";
import type { HostNetwork } from "../../services/bindings/github.com/iammarco11/Wormhole/core/types";

export function HostTunnelControls({ approved }: { approved: boolean }) {
  const [status, setStatus] = useState("checking");
  const [statusError, setStatusError] = useState("");
  const [actionError, setActionError] = useState("");
  const [network, setNetwork] = useState<HostNetwork>();
  const [networkError, setNetworkError] = useState("");
  const [feedback, setFeedback] = useState("");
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
        if (current === "running" || current === "gateway offline") {
          try {
            const report = await Shell.HostNetworkStatus();
            if (active) {
              setNetwork(report);
              setNetworkError("");
            }
          } catch {
            if (active) setNetworkError("Could not read the gateway network report.");
          }
        } else if (active) {
          setNetwork(undefined);
          setNetworkError("");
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
    setFeedback("");
    try {
      setStatus(await action());
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Could not change the host tunnel.");
    } finally {
      setBusy(false);
    }
  }

  async function copyEndpoint(endpoint: string) {
    try {
      await Clipboard.SetText(endpoint);
      setFeedback("Endpoint copied");
    } catch {
      setFeedback("Could not copy the endpoint");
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
            disabled={busy || (status !== "running" && status !== "gateway offline" && status !== "cleanup pending") || !!statusError} onClick={() => void change(Shell.StopHosting)}>
            {status === "cleanup pending" ? "Retry cleanup" : "Stop hosting"}
          </button>
        </div>
      </div>
      {network && (
        <div className="space-y-2 text-xs">
          <dl className="flex flex-wrap gap-x-5 gap-y-2">
            {network.lanEndpoint && (
              <div>
                <dt className="text-muted">LAN endpoint</dt>
                <dd><button type="button" className="underline" aria-label="Copy LAN endpoint"
                  onClick={() => void copyEndpoint(network.lanEndpoint)}>{network.lanEndpoint}</button></dd>
              </div>
            )}
            {network.publicEndpoint && (
              <div>
                <dt className="text-muted">Public endpoint</dt>
                <dd><button type="button" className="underline" aria-label="Copy public endpoint"
                  onClick={() => void copyEndpoint(network.publicEndpoint)}>{network.publicEndpoint}</button></dd>
              </div>
            )}
            {network.mapping && <div><dt className="text-muted">Port mapping</dt><dd>{network.mapping}</dd></div>}
            {network.wanIp && <div><dt className="text-muted">Router WAN address</dt><dd>{network.wanIp}</dd></div>}
          </dl>
          <p className="text-muted">{network.detail}</p>
          {feedback && <p role="status">{feedback}</p>}
        </div>
      )}
      {networkError && <p className="text-xs text-warning" role="alert">{networkError}</p>}
      {!approved && <p className="text-xs text-muted">Approve a client to start hosting.</p>}
      {(actionError || statusError) && <p className="text-xs text-warning" role="alert">{actionError || statusError}</p>}
    </section>
  );
}
