export type Severity = "HIGH" | "MEDIUM" | "LOW";
export type Status = "OPEN" | "FIXING" | "FAILED" | "FIXED" | "RESOLVED";

export interface Finding {
  id: string;
  check: string;
  severity: Severity;
  region: string;
  resourceId: string;
  title: string;
  status: Status;
  firstSeen: string;
  lastSeen: string;
  isWaste: boolean;
  /** US dollars, or null when the cost is unknown or does not apply. */
  monthlyCost: number | null;
  /** What a fix would do, or null when this has to be fixed by hand. */
  change: string | null;
}

export interface LogEntry {
  id: string;
  findingId: string;
  time: string;
  event: string;
  approvedBy: string;
  message: string;
  undo: string | null;
}

export interface DashboardData {
  findings: Finding[];
  lastScan: { startedAt: string; failures: string[] } | null;
  history: LogEntry[];
}

export interface FixResult {
  status: string;
  message: string;
}

export interface Api {
  isDemo: boolean;
  load(): Promise<DashboardData>;
  approve(findingId: string): Promise<FixResult>;
}
