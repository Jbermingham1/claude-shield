import { defineConfig } from "tsup";

export default defineConfig({
  entry: [
    "src/index.ts",
    "src/hooks/pre-tool-blocker.ts",
    "src/hooks/post-tool-auditor.ts",
  ],
  format: ["cjs", "esm"],
  dts: true,
  splitting: false,
  clean: true,
  shims: true,
});
