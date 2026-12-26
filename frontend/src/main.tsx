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

  return (
    <main className="shell" aria-labelledby="app-name">
      <h1 id="app-name">Wormhole</h1>
      <section className="device" aria-label="This device" aria-live="polite">
        {info && (
          <>
            <h2>VPN {info.role.toLowerCase()}</h2>
            <p>{info.platform}</p>
          </>
        )}
        <p className="status" data-state={info ? "ready" : failed ? "error" : "loading"}>
          {info ? "Go backend responding" : failed ? "Could not reach the Go backend" : "Starting the Go backend…"}
        </p>
      </section>
    </main>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
