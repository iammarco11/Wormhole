import { Clipboard } from "@wailsio/runtime";
import { useState, type FormEvent } from "react";
import { Shell, type WorkflowState } from "../bindings/github.com/iammarco11/Wormhole";

const buttonClass =
  "rounded-sm border border-white/40 px-3 py-2 text-xs hover:bg-white/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-warning disabled:opacity-60";

type HostControlsProps = {
  workflow: WorkflowState;
  endpoint: string;
  onChange: (workflow: WorkflowState) => void;
};

export function HostControls({ workflow, endpoint, onChange }: HostControlsProps) {
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; error: boolean }>();
  const [response, setResponse] = useState("");
  const running = workflow.hosting === "hosting";
  const pending = workflow.peerApproval === "pending";
  const approved = workflow.peerApproval === "approved";
  const { peerName } = workflow.host;

  async function run(action: () => Promise<WorkflowState | void>, success?: string) {
    setBusy(true);
    setFeedback(undefined);

    try {
      const next = await action();
      if (next) onChange(next);
      if (success) setFeedback({ text: success, error: false });
    } catch (error) {
      setFeedback({
        text: error instanceof Error ? error.message : "The demo action failed.",
        error: true,
      });
    } finally {
      setBusy(false);
    }
  }

  function importResponse(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void run(async () => {
      const next = await Shell.ImportDemoResponse(response);
      setResponse("");
      return next;
    });
  }

  return (
    <section className="mb-4 space-y-3 border-t border-white/25 pt-3" aria-labelledby="host-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="host-heading" className="text-sm">Demo hosting</h2>
          <p className="mt-1 text-xs text-muted" aria-live="polite">{running ? "Running" : "Stopped"}</p>
        </div>
        <button
          type="button"
          className={buttonClass}
          disabled={busy}
          onClick={() => void run(async () => {
            const next = await Shell.SetDemoHosting(!running);
            setResponse("");
            return next;
          })}
        >
          {running ? "Stop demo" : "Start demo"}
        </button>
      </div>

      <dl className="flex flex-wrap gap-x-3 gap-y-1 text-xs">
        <dt className="text-muted">Endpoint</dt>
        <dd>{endpoint || "Not set"}</dd>
      </dl>

      {running && (
        <div className="flex flex-wrap items-center justify-between gap-3 border border-white/25 p-3">
          <p className="text-xs text-muted">Demo invitation</p>
          <button
            type="button"
            className={buttonClass}
            disabled={busy}
            onClick={() =>
              void run(async () => {
                await Clipboard.SetText(await Shell.CreateDemoInvitation());
              }, "Demo invitation copied")
            }
          >
            Copy invitation
          </button>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/25 pt-3">
        <div>
          <h3 className="text-sm">Pairing</h3>
          <p className="mt-1 text-xs text-muted" aria-live="polite">
            {pending ? `${peerName} requests access` : approved ? `Approved client: ${peerName}` : "No approved client"}
          </p>
        </div>
        {pending && (
          <div className="flex flex-wrap gap-2">
            <button type="button" className={buttonClass} disabled={busy} onClick={() => void run(() => Shell.ReviewDemoRequest(true))}>
              Approve
            </button>
            <button type="button" className={buttonClass} disabled={busy} onClick={() => void run(() => Shell.ReviewDemoRequest(false))}>
              Decline
            </button>
          </div>
        )}
        {approved && (
          <button type="button" className={buttonClass} disabled={busy} onClick={() => void run(Shell.RevokeDemoPeer)}>
            Revoke client
          </button>
        )}
        {running && !pending && !approved && (
          <button type="button" className={buttonClass} disabled={busy} onClick={() => void run(Shell.RequestDemoPairing)}>
            Simulate request
          </button>
        )}
      </div>

      {running && !pending && !approved && (
        <form className="flex flex-wrap items-end gap-2" onSubmit={importResponse}>
          <label className="grid min-w-48 flex-1 gap-1 text-xs text-muted">
            Pairing response
            <input
              className="rounded-sm border border-white/25 bg-black px-3 py-2 text-xs text-white focus-visible:outline-2 focus-visible:outline-warning"
              value={response}
              onChange={(event) => setResponse(event.currentTarget.value)}
              spellCheck={false}
              required
            />
          </label>
          <button type="submit" className={buttonClass} disabled={busy}>Review response</button>
        </form>
      )}

      {feedback && (
        <p className={feedback.error ? "text-xs text-warning" : "text-xs text-muted"} role="status">
          {feedback.text}
        </p>
      )}
    </section>
  );
}
