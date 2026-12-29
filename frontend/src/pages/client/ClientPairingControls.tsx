import { Clipboard } from "@wailsio/runtime";
import { useState, type FormEvent } from "react";
import { Shell } from "../../services/bindings/github.com/iammarco11/Wormhole/desktop";
import { type ClientPairing, type WorkflowState } from "../../services/bindings/github.com/iammarco11/Wormhole/core/types";

const buttonClass =
  "rounded-sm border border-white/40 px-3 py-2 text-xs hover:bg-white/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-warning disabled:opacity-60";

type ClientPairingProps = {
  pairing: ClientPairing;
  tunnelActive: boolean;
  busy: boolean;
  onBusyChange: (busy: boolean) => void;
  onChange: (workflow: WorkflowState) => void;
};

export function ClientPairingControls({
  pairing, tunnelActive, busy, onBusyChange, onChange,
}: ClientPairingProps) {
  const [invitation, setInvitation] = useState("");
  const [feedback, setFeedback] = useState<{ text: string; error: boolean }>();

  async function run(action: () => Promise<void>, success?: string) {
    onBusyChange(true);
    setFeedback(undefined);
    try {
      await action();
      if (success) setFeedback({ text: success, error: false });
    } catch (error) {
      setFeedback({
        text: error instanceof Error ? error.message : "The pairing action failed.",
        error: true,
      });
    } finally {
      onBusyChange(false);
    }
  }

  function importInvitation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void run(async () => {
      onChange(await Shell.ImportPairingInvitation(invitation));
      setInvitation("");
    });
  }

  return (
    <section className="mb-4 space-y-3 border-t border-white/25 pt-3" aria-labelledby="pairing-heading">
      <h2 id="pairing-heading" className="text-sm">WireGuard pairing</h2>
      <form className="flex flex-wrap items-end gap-2" onSubmit={importInvitation}>
        <label className="grid min-w-48 flex-1 gap-1 text-xs text-muted">
          Host invitation
          <input
            className="rounded-sm border border-white/25 bg-black px-3 py-2 text-xs text-white focus-visible:outline-2 focus-visible:outline-warning"
            value={invitation}
            onChange={(event) => setInvitation(event.currentTarget.value)}
            disabled={busy || tunnelActive}
            spellCheck={false}
            required
          />
        </label>
        <button type="submit" className={buttonClass} disabled={busy || tunnelActive}>Import invitation</button>
      </form>
      {pairing.review.name && (
        <div className="space-y-2 rounded-sm border border-white/25 p-3 text-xs">
          <p>Review host: {pairing.review.name}</p>
          <p className="text-muted">
            Host key fingerprint <code className="break-all text-white">{pairing.review.fingerprint}</code>
          </p>
          <p className="text-muted">Compare the fingerprint with the host before trusting it.</p>
          <div className="flex flex-wrap gap-2">
            <button type="button" className={buttonClass} disabled={busy || tunnelActive}
              onClick={() => void run(async () => onChange(await Shell.ReviewHostKey(true)))}>
              Trust host key
            </button>
            <button type="button" className={buttonClass} disabled={busy}
              onClick={() => void run(async () => onChange(await Shell.ReviewHostKey(false)))}>
              Cancel review
            </button>
          </div>
        </div>
      )}
      {pairing.hostName && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs">
            <p>Trusted host: {pairing.hostName}</p>
            <p className="mt-1 text-muted">
              Host key fingerprint <code className="break-all text-white">{pairing.hostFingerprint}</code>
            </p>
            {pairing.response && !pairing.review.name && (
              <p className="mt-1 text-muted">Paste the response on the host for approval.</p>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            {pairing.response && !pairing.review.name && (
              <button type="button" className={buttonClass} disabled={busy}
                onClick={() => void run(() => Clipboard.SetText(pairing.response), "Pairing response copied")}>
                Copy response
              </button>
            )}
            <button type="button" className={buttonClass} disabled={busy || tunnelActive}
              onClick={() => void run(async () => onChange(await Shell.ForgetHost()))}>
              Forget host
            </button>
          </div>
        </div>
      )}
      {feedback && (
        <p className={feedback.error ? "text-xs text-warning" : "text-xs text-muted"} role="status">
          {feedback.text}
        </p>
      )}
    </section>
  );
}
