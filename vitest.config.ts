import { defineConfig } from "vitest/config";

// Vitest 4 no longer excludes build output by default; keep compiled `dist/` copies out of the run.
export default defineConfig({ test: { include: ["tests/**/*.test.ts"] } });
