import type { Finding } from "./types";

const CHECK_NAMES: Record<string, string> = {
  "unattached-disk": "Unattached disk",
  "open-ssh": "Open SSH",
  "public-bucket": "Public bucket",
  "idle-server": "Idle server",
  "old-access-key": "Old access key",
  "missing-tags": "Missing tags",
};

export const checkName = (check: string) => CHECK_NAMES[check] ?? check;
export const isSolved = (finding: Finding) => ["FIXED", "RESOLVED"].includes(finding.status);
export const dollars = (amount: number) =>
  amount.toLocaleString("en-US", { style: "currency", currency: "USD" });

export function when(time: string): string {
  return new Date(time).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });
}

export function timeAgo(time: string, now = new Date()): string {
  const minutes = Math.floor((now.getTime() - new Date(time).getTime()) / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return count(minutes, "minute");
  if (minutes < 48 * 60) return count(Math.floor(minutes / 60), "hour");
  return count(Math.floor(minutes / 1440), "day");
}

function count(number: number, unit: string): string {
  return `${number} ${unit}${number === 1 ? "" : "s"} ago`;
}

/** The scan runs once a day, so a longer gap means that it has probably stopped. */
export function isLate(time: string, now = new Date()): boolean {
  return now.getTime() - new Date(time).getTime() > 26 * 3_600_000;
}

/** Never let an unknown cost look like zero. */
export function totalWaste(findings: Finding[]): { amount: string; note: string } {
  const waste = findings.filter((finding) => finding.isWaste && !isSolved(finding));
  const known = waste.flatMap((finding) => finding.monthlyCost ?? []);
  const total = dollars(known.reduce((sum, cost) => sum + cost, 0));
  if (waste.length > 0 && known.length === 0) return { amount: "Unknown", note: "No price found" };
  if (known.length < waste.length) return { amount: `${total}+`, note: "Some prices are unknown" };
  return { amount: total, note: "Estimated, each month" };
}
