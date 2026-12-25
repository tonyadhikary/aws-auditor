import { useEffect, useRef, useState } from "react";
import type { Finding, FixResult } from "./types";

const RESULT_TITLES: Record<string, string> = {
  FIXED: "Fixed",
  RESOLVED: "The problem was already gone",
  OPEN: "Refused, nothing was changed",
  REFUSED: "Refused, nothing was changed",
  FIXING: "Not finished yet",
  FAILED: "The fix failed",
};

interface Props {
  finding: Finding;
  approve(findingId: string): Promise<FixResult>;
  onFinished(): void;
  onClose(): void;
}

export function ApproveDialog({ finding, approve, onFinished, onClose }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [isWorking, setIsWorking] = useState(false);
  const [result, setResult] = useState<{ title: string; message: string } | null>(null);

  useEffect(() => dialog.current?.showModal(), []);

  async function start() {
    setIsWorking(true);
    try {
      const { status, message } = await approve(finding.id);
      setResult({ title: RESULT_TITLES[status] ?? status, message });
    } catch (problem) {
      setResult({ title: "Could not confirm the fix", message: (problem as Error).message });
    }
    setIsWorking(false);
    onFinished();
  }

  return (
    <dialog
      ref={dialog}
      aria-labelledby="approve-title"
      // Keep the result on screen: do not let Escape close this while a fix is running.
      onCancel={(event) => isWorking && event.preventDefault()}
      onClose={onClose}
    >
      <h2 id="approve-title">{result ? result.title : "Approve this fix?"}</h2>
      <p>
        {finding.title}
        <code>
          {finding.resourceId} in {finding.region}
        </code>
      </p>
      <p className="change" role={result ? "status" : undefined}>
        {result ? result.message : finding.change}
      </p>
      <div className="buttons">
        {result ? (
          <button type="button" onClick={() => dialog.current?.close()}>
            Close
          </button>
        ) : (
          <>
            {isWorking && <span className="muted">Working. This can take up to five minutes.</span>}
            <button type="button" disabled={isWorking} onClick={() => dialog.current?.close()}>
              Cancel
            </button>
            <button type="button" className="primary" disabled={isWorking} onClick={start}>
              Approve fix
            </button>
          </>
        )}
      </div>
    </dialog>
  );
}
