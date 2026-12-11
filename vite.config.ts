import { defineConfig } from "vitest/config";
import pyodideAssets from "crypto-lab-hidden-bit/vite-pyodide";
import pythonKit from "crypto-lab-hidden-bit/vite-python-kit";

function resolvePagesBase(): string {
  const explicitBase = process.env.PAGES_BASE_PATH;
  if (explicitBase) {
    return explicitBase;
  }

  const repositoryName = process.env.GITHUB_REPOSITORY?.split("/")[1] ?? "";
  if (!repositoryName || repositoryName.endsWith(".github.io")) {
    return "/";
  }

  return `/${repositoryName}/`;
}

export default defineConfig(() => ({
  base: "/crypto-lab-format-ward/",
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: "format-ward-python-kit.zip", prefix: "format-ward-python-kit" }),
  ],
  build: {
    sourcemap: true,
    rollupOptions: { input: { index: "index.html" } },
  },
  server: {
    host: true,
    port: 4638
  },
  preview: { port: 4638 },
  test: {
    include: ["src/**/*.test.ts"],
    exclude: ["e2e/**", "node_modules/**", "dist/**"]
  }
}));
