// @vitest-environment node
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "vite";
import { expect, test } from "vitest";

async function builtText(mode: string): Promise<string> {
  const outDir = mkdtempSync(join(tmpdir(), "auditor-build-"));
  try {
    await build({ mode, logLevel: "error", build: { outDir } });
    return readdirSync(outDir, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => readFileSync(join(entry.parentPath, entry.name), "utf8"))
      .join("\n");
  } finally {
    rmSync(outDir, { recursive: true });
  }
}

test("the public demo has sample data and no way to reach real findings", async () => {
  const text = await builtText("demo");

  expect(text).toContain("vol-demo-old-database");
  expect(text).not.toContain("/api/");
  expect(text).not.toContain("X-Auditor-Token");
  expect(text).not.toMatch(/\bfetch\(/);
  // Real AWS IDs are a prefix followed by 8 or 17 hexadecimal digits.
  expect(text).not.toMatch(/\b(vol|sg|sgr|i|snap)-[0-9a-f]{8,17}\b/);
  expect(text).not.toMatch(/\b\d{12}\b/);
});

test("the local dashboard has no sample data", async () => {
  const text = await builtText("production");

  expect(text).toContain("/api/dashboard");
  expect(text).not.toContain("vol-demo");
});
