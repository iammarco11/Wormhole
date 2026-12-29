import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Shell, type ShellInfo } from "../bindings/github.com/iammarco11/Wormhole";
import "./style.css";

function App() {
  const [info, setInfo] = useState<ShellInfo>();
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    Shell.Info().then(setInfo, () => setFailed(true));
  }, []);

  const status = info ? "ready" : failed ? "error" : "loading";
  const statusText = {
    ready: "Go backend responding",
    error: "Could not reach the Go backend",
    loading: "Starting the Go backend…",
  }[status];

  return (
    <main
      className="mx-auto grid min-h-dvh w-full max-w-3xl grid-rows-[auto_1fr_auto] p-6 font-mono sm:p-10"
      aria-labelledby="app-name"
    >
      <header className="flex min-h-8 justify-between gap-4 border-b border-white/25 pb-3 text-xs tracking-widest uppercase">
        {info && (
          <>
            <p>VPN {info.role}</p>
            <p className="text-muted">{info.platform}</p>
          </>
        )}
      </header>

      <h1
        id="app-name"
        className="self-center py-10 font-display text-[clamp(2.75rem,10vw,4.75rem)] leading-none font-extrabold tracking-tight"
      >
        Wormhole
      </h1>

      <p
        className="group flex items-center gap-2.5 border-t border-white/25 pt-4 text-sm text-muted data-[state=error]:text-warning data-[state=ready]:text-white"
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
