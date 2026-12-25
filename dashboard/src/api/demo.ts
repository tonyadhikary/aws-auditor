import type { Api, DashboardData, Finding, FixResult } from "../types";
import { sampleData } from "./sampleData";

const FIX_TAKES_MS = 1200;
const NO_ALLOW_TAG = "vol-demo-no-allow-tag";
const data: DashboardData = sampleData(new Date());

function pretendToFix(finding: Finding): FixResult {
  if (finding.resourceId === NO_ALLOW_TAG) {
    const message =
      "Refused: tag it with auditor-allow-fix=true first, to allow the auditor to change it";
    record(finding, "REFUSED", message);
    return { status: "OPEN", message };
  }
  const isDisk = finding.check === "unattached-disk";
  const undo = isDisk
    ? "Create a new disk from snapshot snap-demo-new"
    : "Add an inbound rule to sg-demo-web: TCP port 22 from 0.0.0.0/0";
  const message = isDisk
    ? `Deleted ${finding.resourceId}. Snapshot snap-demo-new costs a little each month until you delete it`
    : "Removed rule sgr-demo-ssh from sg-demo-web";
  record(finding, "CHANGING", isDisk ? `Deleting ${finding.resourceId}` : "Removing the rule", undo);
  record(finding, "FIXED", message);
  finding.status = "FIXED";
  return { status: "FIXED", message };
}

function record(finding: Finding, event: string, message: string, undo: string | null = null) {
  data.history.push({
    id: String(data.history.length + 1),
    findingId: finding.id,
    time: new Date().toISOString(),
    event,
    approvedBy: "user/demo-person",
    message,
    undo,
  });
}

/** Works only on the sample data in this tab. There is no server behind it. */
export const api: Api = {
  isDemo: true,
  load: async () => structuredClone(data),
  approve: async (findingId) => {
    const finding = data.findings.find((item) => item.id === findingId);
    if (!finding) throw new Error("There is no finding with that ID");
    record(finding, "APPROVED", `${finding.title}: ${finding.resourceId} in ${finding.region}`);
    await new Promise((resolve) => setTimeout(resolve, FIX_TAKES_MS));
    return pretendToFix(finding);
  },
};
