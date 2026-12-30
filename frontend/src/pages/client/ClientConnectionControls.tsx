import { useEffect, useState } from "react";
import { Shell } from "../../services/bindings/github.com/iammarco11/Wormhole/desktop";
import { type WorkflowState } from "../../services/bindings/github.com/iammarco11/Wormhole/core/types";

const buttonClass =
  "rounded-sm border border-white/40 px-3 py-2 text-xs hover:bg-white/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-warning disabled:opacity-60";

const setupMessages: Record<string, string> = {
  disabled: "Enable the VPN helper to connect.",
  approval: "Allow Wormhole to run in the background in System Settings.",
  install: "Move Wormhole Client to Applications and reopen it to enable the VPN.",
  missing: "The VPN helper is missing. Reinstall Wormhole Client from its disk image.",
};

type ClientConnectionProps = {
  workflow: WorkflowState;
  endpointOverride: string;
  busy: boolean;
  onBusyChange: (busy: boolean) => void;
  onChange: (workflow: WorkflowState) => void;
};

export function ClientConnectionControls({
  workflow, endpointOverride, busy, onBusyChange, onChange,
}: ClientConnectionProps) {
  const [error, setError] = useState("");
  const [vpnSetup, setVPNSetup] = useState("");
  const connected = workflow.connection === "connected";
  const reconnecting = workflow.connection === "reconnecting";
  const connecting = workflow.connection === "connecting" || reconnecting;
  const disconnecting = workflow.connection === "disconnecting";
  const active = connected || connecting || disconnecting;
  const failed = workflow.connection === "failed";
  const endpoint = endpointOverride || workflow.client.endpoint;
  const currentEndpoint = active ? workflow.tunnel.endpoint : endpoint;
  const retrySeconds = Math.max(0, Math.ceil((workflow.tunnel.retryAt - Date.now()) / 1000));
  const retryLabel = `Retry ${workflow.tunnel.retryAttempt} of ${workflow.tunnel.retryLimit}`;
  const status = disconnecting ? "Disconnecting…"
    : reconnecting ? (retrySeconds ? `${retryLabel} in ${retrySeconds}s` : `${retryLabel} in progress…`)
    : connecting ? "Connecting…"
    : connected ? "Connected"
    : failed ? "Connection failed"
    : "Disconnected";

  useEffect(() => {
    if (!active || busy) return;
    let polling = true;
    const timer = window.setInterval(() => {
      void Shell.State().then(
        (state) => { if (polling) onChange(state.workflow); },
        (error: unknown) => { if (polling) setError(error instanceof Error ? error.message : "Could not read tunnel state."); },
      );
    }, connecting ? 500 : 3000);
    return () => {
      polling = false;
      window.clearInterval(timer);
    };
  }, [active, connecting, busy, onChange]);

  useEffect(() => {
    let mounted = true;
    const refresh = () => {
      void Shell.VPNSetupStatus().then(
        (status) => { if (mounted) setVPNSetup(status); },
        (error: unknown) => { if (mounted) setError(error instanceof Error ? error.message : "Could not check VPN setup."); },
      );
    };
    refresh();
    window.addEventListener("focus", refresh);
    const timer = vpnSetup === "approval" ? window.setInterval(refresh, 1500) : undefined;
    return () => {
      mounted = false;
      window.removeEventListener("focus", refresh);
      window.clearInterval(timer);
    };
  }, [vpnSetup]);

  async function enableVPN() {
    onBusyChange(true);
    setError("");
    try {
      setVPNSetup(await Shell.EnableVPN());
    } catch (error) {
      setError(error instanceof Error ? error.message : "Could not enable the VPN helper.");
    } finally {
      onBusyChange(false);
    }
  }

  async function run(action: () => Promise<WorkflowState>) {
    onBusyChange(true);
    setError("");
    try {
      onChange(await action());
    } catch (error) {
      setError(error instanceof Error ? error.message : "The tunnel action failed.");
    } finally {
      onBusyChange(false);
    }
  }

  return (
    <section className="mb-4 space-y-3 border-t border-white/25 pt-3" aria-labelledby="connection-heading">
      <h2 id="connection-heading" className="text-sm">WireGuard tunnel</h2>
      <dl className="flex flex-wrap gap-x-8 gap-y-2 text-xs">
        <div>
          <dt className="text-muted">Status</dt>
          <dd className={failed ? "mt-1 text-warning" : "mt-1"} role="status">
            {busy ? "Updating tunnel…" : status}
          </dd>
        </div>
        <div>
          <dt className="text-muted">{connected ? "Connected endpoint" : "Endpoint"}</dt>
          <dd className="mt-1">{currentEndpoint || "Not set"}</dd>
        </div>
        {active && endpoint !== currentEndpoint && (
          <div>
            <dt className="text-muted">Next endpoint</dt>
            <dd className="mt-1">{endpoint || "Not set"}</dd>
          </div>
        )}
      </dl>
      {!workflow.client.hostName && (
        <p className="text-xs text-muted">Import a host invitation and trust its key to connect.</p>
      )}
      {vpnSetup !== "enabled" && (
        <p className="text-xs text-muted" role="status">{setupMessages[vpnSetup] || "Checking VPN setup…"}</p>
      )}
      <div className="flex flex-wrap gap-2">
        {active ? (
          <button type="button" className={buttonClass} disabled={busy || disconnecting} onClick={() => void run(Shell.Disconnect)}>
            {connecting ? "Cancel connection" : "Disconnect"}
          </button>
        ) : vpnSetup === "disabled" || vpnSetup === "approval" ? (
          <button type="button" className={buttonClass} disabled={busy} onClick={() => void enableVPN()}>
            {vpnSetup === "approval" ? "Open System Settings" : "Enable VPN"}
          </button>
        ) : vpnSetup === "enabled" && (
          <button type="button" className={buttonClass} disabled={busy || !workflow.client.hostName} onClick={() => void run(Shell.Connect)}>
            {failed ? "Retry connection" : "Connect"}
          </button>
        )}
      </div>
      {(error || workflow.tunnel.failure) && (
        <p className="text-xs text-warning" role={failed || error ? "alert" : "status"}>{error || workflow.tunnel.failure}</p>
      )}
    </section>
  );
}
