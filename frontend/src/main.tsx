import { useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Shell, type ShellState } from "./services/bindings/github.com/iammarco11/Wormhole/desktop";
import type { WorkflowState } from "./services/bindings/github.com/iammarco11/Wormhole/core/types";
import { ClientPage } from "./pages/client/ClientPage";
import { HostTunnelControls } from "./pages/host/HostTunnelControls";
import { HostControls } from "./pages/host/HostControls";
import { ProfileForm } from "./components/ProfileForm";
import "./style.css";

function App() {
  const [state, setState] = useState<ShellState>();
  const [loadError, setLoadError] = useState("");

  useEffect(() => {
    Shell.State().then(setState, (error: unknown) =>
      setLoadError(error instanceof Error ? error.message : "Could not load the local profile."),
    );
  }, []);

  const changeWorkflow = useCallback((workflow: WorkflowState) => {
    setState((current) => current && { ...current, workflow });
  }, []);

  const status = state ? "ready" : loadError ? "error" : "loading";
  const statusText = {
    ready: "Go backend responding",
    error: loadError,
    loading: "Loading local profile…",
  }[status];

  return (
    <main
      className="mx-auto flex min-h-dvh w-full max-w-3xl flex-col p-6 font-mono sm:px-10"
      aria-labelledby="app-name"
    >
      <header className="flex min-h-8 justify-between gap-4 border-b border-white/25 pb-3 text-xs tracking-widest uppercase">
        {state && (
          <>
            <p>VPN {state.info.role}</p>
            <p className="text-muted">{state.info.platform}</p>
          </>
        )}
      </header>

      <h1
        id="app-name"
        className="pt-5 pb-4 font-display text-[clamp(2.25rem,8vw,3.5rem)] leading-none font-extrabold tracking-tight"
      >
        Wormhole
      </h1>

      {state && (
        <>
          <p className="pb-4 text-xs text-muted">
            This device key fingerprint <code className="break-all text-white">{state.fingerprint}</code>
          </p>
          {state.info.role === "Host" ? (
            <>
              <HostTunnelControls approved={state.workflow.peerApproval === "approved"} />
              <HostControls
                workflow={state.workflow}
                endpoint={state.profile.endpoint}
                onChange={changeWorkflow}
              />
            </>
          ) : (
            <ClientPage
              workflow={state.workflow}
              endpointOverride={state.profile.endpoint}
              onChange={changeWorkflow}
            />
          )}
          <ProfileForm
            initialProfile={state.profile}
            endpointLabel={state.info.role === "Client" ? "Endpoint override (optional)" : undefined}
            onSaved={(profile) => setState((current) => current && { ...current, profile })}
          />
        </>
      )}

      <p
        className="group mt-auto flex items-center gap-2.5 border-t border-white/25 pt-3 text-xs text-muted data-[state=error]:text-warning data-[state=ready]:text-white"
        data-state={status}
        role="status"
      >
        <span aria-hidden="true" className="size-2 shrink-0 rounded-full bg-current group-data-[state=ready]:text-signal" />
        {statusText}
      </p>
    </main>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
