import { useState } from "react";
import { checkName, dollars, isSolved, timeAgo, when } from "./format";
import { SeverityMark, SEVERITY_NAMES } from "./SeverityMark";
import type { Finding } from "./types";

const ORDER = { HIGH: 0, MEDIUM: 1, LOW: 2 };

interface Props {
  findings: Finding[];
  hasScanned: boolean;
  onReview(finding: Finding): void;
}

export function FindingsTable({ findings, hasScanned, onReview }: Props) {
  const [check, setCheck] = useState("");
  const [region, setRegion] = useState("");
  const [showSolved, setShowSolved] = useState(false);

  const unsolved = findings.filter((finding) => showSolved || !isSolved(finding));
  const shown = unsolved
    .filter((finding) => !check || finding.check === check)
    .filter((finding) => !region || finding.region === region)
    .sort(
      (a, b) =>
        Number(isSolved(a)) - Number(isSolved(b)) ||
        ORDER[a.severity] - ORDER[b.severity] ||
        (b.monthlyCost ?? 0) - (a.monthlyCost ?? 0),
    );

  return (
    <section aria-labelledby="findings-title">
      <div className="section-head">
        <h2 id="findings-title">Findings</h2>
        <div className="filters">
          <Filter
            label="Check"
            value={check}
            onChange={setCheck}
            options={unique(findings.map((finding) => finding.check))}
            name={checkName}
          />
          <Filter
            label="Region"
            value={region}
            onChange={setRegion}
            options={unique(findings.map((finding) => finding.region))}
          />
          <label className="checkbox">
            <input
              type="checkbox"
              checked={showSolved}
              onChange={(event) => setShowSolved(event.target.checked)}
            />
            Show solved
          </label>
        </div>
      </div>

      {shown.length === 0 ? (
        <p className="empty">{emptyText(hasScanned, Boolean(check || region))}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th scope="col">Severity</th>
              <th scope="col">Problem</th>
              <th scope="col">Region</th>
              <th scope="col">First seen</th>
              <th scope="col" className="number">
                Cost a month
              </th>
              <th scope="col">Fix</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((finding) => (
              <tr key={finding.id} className={isSolved(finding) ? "solved" : undefined}>
                <td>
                  <span className="severity">
                    <SeverityMark severity={finding.severity} /> {SEVERITY_NAMES[finding.severity]}
                  </span>
                </td>
                <td className="problem">
                  {finding.title}
                  <code>{finding.resourceId}</code>
                </td>
                <td data-label="Region">{finding.region}</td>
                <td data-label="First seen" title={when(finding.firstSeen)}>
                  {timeAgo(finding.firstSeen)}
                </td>
                <td data-label="Cost a month" className="number">
                  {cost(finding)}
                </td>
                <td className="action">
                  <Action finding={finding} onReview={onReview} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

function Action({ finding, onReview }: { finding: Finding; onReview(finding: Finding): void }) {
  if (finding.status === "FIXED") return <span className="muted">Fixed</span>;
  if (finding.status === "RESOLVED") return <span className="muted">Went away</span>;
  if (!finding.change) return <span className="muted">By hand</span>;
  const label = { OPEN: "Review fix", FAILED: "Try again", FIXING: "Continue fix" }[finding.status];
  return (
    <>
      <button
        type="button"
        onClick={() => onReview(finding)}
        aria-label={`${label}: ${finding.resourceId}`}
      >
        {label}
      </button>
      {finding.status === "FAILED" && <span className="muted">Last fix failed</span>}
      {finding.status === "FIXING" && <span className="muted">Not finished</span>}
    </>
  );
}

interface FilterProps {
  label: string;
  value: string;
  options: string[];
  onChange(value: string): void;
  name?(option: string): string;
}

function Filter({ label, value, options, onChange, name = (option) => option }: FilterProps) {
  return (
    <label>
      {label}
      <select value={value} onChange={(event) => onChange(event.target.value)}>
        <option value="">All</option>
        {options.map((option) => (
          <option key={option} value={option}>
            {name(option)}
          </option>
        ))}
      </select>
    </label>
  );
}

function cost(finding: Finding): string {
  if (!finding.isWaste) return "–";
  return finding.monthlyCost === null ? "Unknown" : dollars(finding.monthlyCost);
}

function emptyText(hasScanned: boolean, isFiltered: boolean): string {
  if (!hasScanned) return "Nothing here yet. Findings appear after the first scan.";
  return isFiltered ? "Nothing matches these filters." : "No open problems.";
}

const unique = (values: string[]) => [...new Set(values)].sort();
