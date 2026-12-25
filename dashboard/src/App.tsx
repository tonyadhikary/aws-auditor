import { useCallback, useEffect, useState } from "react";
import { ApproveDialog } from "./ApproveDialog";
import { FindingsTable } from "./FindingsTable";
import { isLate, isSolved, timeAgo, totalWaste, when } from "./format";
import { History } from "./History";
import { SeverityMark, SEVERITY_NAMES } from "./SeverityMark";
import type { Api, DashboardData, Finding, Severity } from "./types";

const SOURCE = "https://github.com/tonyadhikary/aws-auditor";

export function App({ api }: { api: Api }) {
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [toApprove, setToApprove] = useState<Finding | null>(null);

  const load = useCallback(async () => {
    setIsLoading(true);
    try {
      setData(await api.load());
      setError(null);
    } catch (problem) {
      setError((problem as Error).message);
    } finally {
      setIsLoading(false);
    }
  }, [api]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <>
      {api.isDemo && (
        <p className="demo-banner">
          <strong>Demo with made-up data.</strong> Approving a fix here changes nothing.{" "}
          <a href={SOURCE}>See the code</a>
        </p>
      )}
      <main>
        <header>
          <div>
            <h1>AWS auditor</h1>
            {data && <LastScan scan={data.lastScan} />}
          </div>
          <button type="button" onClick={load} disabled={isLoading}>
            {isLoading ? "Loading" : "Refresh"}
          </button>
        </header>

        {error && (
          <p className="notice" role="alert">
            {error}
            {data && ". The page still shows older results"}
          </p>
        )}
        {data && (
          <>
            {data.lastScan && data.lastScan.failures.length > 0 && (
              <div className="notice" role="alert">
                <strong>The last scan is incomplete.</strong> These checks failed, so problems may be
                missing here:
                <ul>
                  {data.lastScan.failures.map((failure) => (
                    <li key={failure}>{failure}</li>
                  ))}
                </ul>
              </div>
            )}
            <Summary findings={data.findings} />
            <FindingsTable
              findings={data.findings}
              hasScanned={data.lastScan !== null}
              onReview={setToApprove}
            />
            <History entries={data.history} />
          </>
        )}
      </main>
      {toApprove && (
        <ApproveDialog
          finding={toApprove}
          approve={api.approve}
          onFinished={load}
          onClose={() => setToApprove(null)}
        />
      )}
    </>
  );
}

function LastScan({ scan }: { scan: DashboardData["lastScan"] }) {
  if (!scan) return <p className="muted">No scan has finished yet</p>;
  const text = `Last scan ${timeAgo(scan.startedAt)}`;
  if (!isLate(scan.startedAt)) {
    return (
      <p className="muted" title={when(scan.startedAt)}>
        {text}
      </p>
    );
  }
  return <p className="late">{text}. The daily scan may have stopped</p>;
}

function Summary({ findings }: { findings: Finding[] }) {
  const open = findings.filter((finding) => !isSolved(finding));
  const waste = totalWaste(findings);
  return (
    <dl className="summary">
      {(["HIGH", "MEDIUM", "LOW"] as Severity[]).map((severity) => (
        <div key={severity}>
          <dt>
            <SeverityMark severity={severity} /> {SEVERITY_NAMES[severity]}
          </dt>
          <dd>{open.filter((finding) => finding.severity === severity).length}</dd>
          <dd className="muted">open</dd>
        </div>
      ))}
      <div className="waste">
        <dt>Wasted money</dt>
        <dd>{waste.amount}</dd>
        <dd className="muted">{waste.note}</dd>
      </div>
    </dl>
  );
}
