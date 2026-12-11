// build.mjs — フロントの配布物を組み立てる。
// 使い方: node build.mjs → dist/ に index.html / theme.css / main.js を出す。
// 前提: @liru/runtime の dist がビルド済みであること。
import { build } from "esbuild";
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const outDir = join(root, "dist");
rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });

await build({
  entryPoints: [join(root, "src", "main.ts")],
  bundle: true,
  format: "esm",
  target: "es2022",
  outfile: join(outDir, "main.js"),
  logLevel: "info",
});
cpSync(join(root, "index.html"), join(outDir, "index.html"));
cpSync(join(root, "src", "theme.css"), join(outDir, "theme.css"));
console.log("built:", outDir);
