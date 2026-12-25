import { when } from "./format";
import type { LogEntry } from "./types";

const EVENT_NAMES: Record<string, string> = {
  APPROVED: "Approved",
  CHANGING: "Changing",
  FIXED: "Fixed",
  RESOLVED: "Already gone",
  REFUSED: "Refused",
  FIXING: "Paused",
  FAILED: "Failed",
};

export function History({ entries }: { entries: LogEntry[] }) {
  return (
    <section aria-labelledby="history-title">
      <div className="section-head">
        <h2 id="history-title">Fix history</h2>
      </div>
      {entries.length === 0 ? (
        <p className="empty">No fixes have been approved yet.</p>
      ) : (
        <ol className="history">
          {[...entries].reverse().map((entry) => (
            <li key={entry.id}>
              <time dateTime={entry.time}>{when(entry.time)}</time>
              <strong>{EVENT_NAMES[entry.event] ?? entry.event}</strong>
              <div>
                {entry.message}
                {entry.undo && <p className="muted">To undo: {entry.undo}</p>}
                <p className="muted">By {entry.approvedBy}</p>
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
