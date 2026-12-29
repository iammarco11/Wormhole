import { useState } from "react";
import type { WorkflowState } from "../../services/bindings/github.com/iammarco11/Wormhole/core/types";
import { ClientConnectionControls } from "./ClientConnectionControls";
import { ClientPairingControls } from "./ClientPairingControls";

type ClientPageProps = {
  workflow: WorkflowState;
  endpointOverride: string;
  onChange: (workflow: WorkflowState) => void;
};

export function ClientPage({ workflow, endpointOverride, onChange }: ClientPageProps) {
  const [busy, setBusy] = useState(false);
  const tunnelActive = ["connecting", "connected", "reconnecting", "disconnecting"].includes(workflow.connection);
  return (
    <>
      <ClientConnectionControls
        workflow={workflow}
        endpointOverride={endpointOverride}
        busy={busy}
        onBusyChange={setBusy}
        onChange={onChange}
      />
      <ClientPairingControls
        pairing={workflow.client}
        tunnelActive={tunnelActive}
        busy={busy}
        onBusyChange={setBusy}
        onChange={onChange}
      />
    </>
  );
}
