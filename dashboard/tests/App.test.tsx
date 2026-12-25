import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeAll, expect, test, vi } from "vitest";
import { App } from "../src/App";
import { sampleData } from "../src/api/sampleData";
import type { Api, DashboardData, FixResult } from "../src/types";

// The fake browser used here has no pop-up dialogs.
beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    this.open = false;
    this.dispatchEvent(new Event("close"));
  };
});
afterEach(cleanup);

function show(change: Partial<DashboardData> = {}, approve = vi.fn<Api["approve"]>()) {
  const load = vi.fn(async () => ({ ...sampleData(new Date()), ...change }));
  render(<App api={{ isDemo: false, load, approve }} />);
  return { load, approve };
}

const rows = () => screen.getAllByRole("row").slice(1);

test("lists open problems with the most severe first", async () => {
  show();
  await screen.findByText("SSH is open to everyone (0.0.0.0/0, port 22)");

  const severities = rows().map((row) => within(row).getAllByRole("cell")[0]!.textContent!.trim());
  expect(severities).toEqual(["High", "High", "Medium", "Medium", "Medium", "Medium", "Low"]);
  expect(screen.queryByText("vol-demo-already-fixed")).toBeNull();
  expect(screen.getByText("$80.74")).toBeTruthy();
});

test("filters by check and region, and can show solved findings", async () => {
  const user = userEvent.setup();
  show();
  await user.selectOptions(await screen.findByLabelText("Check"), "Unattached disk");
  expect(rows()).toHaveLength(2);

  await user.selectOptions(screen.getByLabelText("Region"), "ap-south-1");
  expect(screen.getByText("Nothing matches these filters.")).toBeTruthy();

  await user.click(screen.getByLabelText("Show solved"));
  expect(rows()).toHaveLength(1);
  expect(screen.getByText("vol-demo-already-fixed")).toBeTruthy();
});

test("only fixable problems have a fix button", async () => {
  show();
  await screen.findByRole("table");

  expect(screen.getAllByRole("button", { name: /Review fix/ })).toHaveLength(3);
});

test("nothing is approved until the change is shown and confirmed", async () => {
  const user = userEvent.setup();
  const { approve } = show();
  const review = { name: "Review fix: vol-demo-old-database" };

  await user.click(await screen.findByRole("button", review));
  expect(screen.getByRole("dialog").textContent).toContain("then delete the disk");
  await user.click(screen.getByRole("button", { name: "Cancel" }));

  expect(screen.queryByRole("dialog")).toBeNull();
  expect(approve).not.toHaveBeenCalled();
});

test("approving runs one fix, shows the result and reloads", async () => {
  const user = userEvent.setup();
  let finish!: (result: FixResult) => void;
  const approve = vi.fn(() => new Promise<FixResult>((resolve) => (finish = resolve)));
  const { load } = show({}, approve);

  await user.click(await screen.findByRole("button", { name: /vol-demo-old-database/ }));
  const confirm = screen.getByRole<HTMLButtonElement>("button", { name: "Approve fix" });
  await user.dblClick(confirm);
  expect(confirm.disabled).toBe(true);
  expect(approve.mock.calls).toEqual([["de0000000003"]]);

  finish({ status: "FIXED", message: "Deleted the disk" });
  expect((await screen.findByRole("status")).textContent).toBe("Deleted the disk");
  await waitFor(() => expect(load).toHaveBeenCalledTimes(2));
});

test.each([
  ["OPEN", "Refused, nothing was changed"],
  ["FAILED", "The fix failed"],
  ["FIXING", "Not finished yet"],
])("a fix that ends as %s is not called a success", async (status, title) => {
  const user = userEvent.setup();
  show({}, vi.fn(async () => ({ status, message: "Reason" })));

  await user.click(await screen.findByRole("button", { name: /vol-demo-old-database/ }));
  await user.click(screen.getByRole("button", { name: "Approve fix" }));

  expect(await screen.findByRole("heading", { name: title })).toBeTruthy();
});

test("losing contact is shown as uncertain", async () => {
  const user = userEvent.setup();
  const lost = vi.fn(async () => {
    throw new Error("It may still have run");
  });
  show({}, lost);

  await user.click(await screen.findByRole("button", { name: /vol-demo-old-database/ }));
  await user.click(screen.getByRole("button", { name: "Approve fix" }));

  expect(await screen.findByRole("heading", { name: "Could not confirm the fix" })).toBeTruthy();
});

test("a failed check is never hidden behind an empty list", async () => {
  const failures = ["open-ssh in us-east-1: AccessDenied"];
  show({ findings: [], lastScan: { startedAt: new Date().toISOString(), failures } });

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("incomplete");
  expect(alert.textContent).toContain("AccessDenied");
});

test("warns when the daily scan has stopped", async () => {
  const startedAt = new Date(Date.now() - 3 * 86_400_000).toISOString();
  show({ lastScan: { startedAt, failures: [] } });

  expect(await screen.findByText(/Last scan 3 days ago. The daily scan may have stopped/)).toBeTruthy();
});

test("an unknown cost is not shown as zero", async () => {
  const [finding] = sampleData(new Date()).findings.filter((item) => item.isWaste);
  show({ findings: [{ ...finding!, monthlyCost: null }] });

  expect(await screen.findAllByText("Unknown")).toHaveLength(2);
});

test("shows a server error", async () => {
  const load = async () => {
    throw new Error("AWS replied with AccessDenied");
  };
  render(<App api={{ isDemo: false, load, approve: vi.fn() }} />);

  expect((await screen.findByRole("alert")).textContent).toContain("AccessDenied");
});

test("only the demo says that its data is made up", async () => {
  show();
  await screen.findByRole("table");
  expect(screen.queryByText(/made-up data/)).toBeNull();
  cleanup();

  render(<App api={{ isDemo: true, load: async () => sampleData(new Date()), approve: vi.fn() }} />);
  expect(await screen.findByText(/made-up data/)).toBeTruthy();
});
