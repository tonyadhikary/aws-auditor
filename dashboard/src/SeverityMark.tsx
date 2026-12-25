import type { Severity } from "./types";

export const SEVERITY_NAMES: Record<Severity, string> = {
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
};

/** Each severity has its own shape as well as its own color. The name is always written beside it. */
export function SeverityMark({ severity }: { severity: Severity }) {
  return (
    <svg className={`mark ${severity.toLowerCase()}`} viewBox="0 0 12 12" aria-hidden="true">
      {severity === "HIGH" && <path d="M6 .8 11.6 11H.4z" />}
      {severity === "MEDIUM" && <path d="M6 .5 11.5 6 6 11.5.5 6z" />}
      {severity === "LOW" && <circle cx="6" cy="6" r="4.5" />}
    </svg>
  );
}
