import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const path = (relative: string) => fileURLToPath(new URL(relative, import.meta.url));

export default defineConfig(({ mode }) => {
  const version = mode === "demo" ? "demo" : "local";
  return {
    root: path("."),
    plugins: [react()],
    // The demo swaps this one file, so it contains no code that could ask for real findings.
    resolve: { alias: { "#api": path(`./src/api/${version}.ts`) } },
    base: "./",
    build: {
      outDir: path(`./dist/${version}`),
      emptyOutDir: true,
      // The local server only allows real files, not data written inside the page.
      assetsInlineLimit: 0,
      modulePreload: { polyfill: false },
    },
    test: { environment: "jsdom", include: ["tests/**/*.test.{ts,tsx}"], testTimeout: 30_000 },
  };
});
