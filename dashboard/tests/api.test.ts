import { afterEach, beforeEach, expect, test, vi } from "vitest";

beforeEach(() => {
  vi.resetModules();
  sessionStorage.clear();
});
afterEach(() => vi.unstubAllGlobals());

test("takes the token out of the address and sends it as a header", async () => {
  location.hash = "#token=secret";
  const fetch = vi.fn(async () => new Response("{}"));
  vi.stubGlobal("fetch", fetch);

  const { api } = await import("../src/api/local");
  await api.approve("abc");

  expect(location.href).not.toContain("secret");
  const [path, options] = fetch.mock.calls[0] as unknown as [string, RequestInit];
  expect(path).toBe("/api/approve");
  expect(options.headers).toMatchObject({ "X-Auditor-Token": "secret" });
  expect(options.body).toBe('{"findingId":"abc"}');
});

test("shows the server's reason when a request is refused", async () => {
  vi.stubGlobal("fetch", async () => new Response('{"error":"Refused"}', { status: 403 }));
  const { api } = await import("../src/api/local");

  await expect(api.load()).rejects.toThrow("Refused");
});

test("the demo changes only its own copy of the sample data", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const { api } = await import("../src/api/demo");

  expect((await api.approve("de0000000003")).status).toBe("FIXED");
  expect((await api.approve("de0000000004")).message).toContain("Refused");

  const { findings, history } = await api.load();
  expect(findings.find((item) => item.id === "de0000000003")!.status).toBe("FIXED");
  expect(findings.find((item) => item.id === "de0000000004")!.status).toBe("OPEN");
  expect(history).toHaveLength(3 + 3 + 2);
  expect(fetch).not.toHaveBeenCalled();
});
