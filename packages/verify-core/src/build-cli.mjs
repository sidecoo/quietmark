import path from "node:path";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "../../..");
const require = createRequire(import.meta.url);
const esbuild = require(path.join(rootDir, "apps/web/node_modules/esbuild"));

const outDir = path.join(rootDir, "dist");
fs.mkdirSync(outDir, { recursive: true });
const outFile = path.join(outDir, "quietmark-verify.mjs");

await esbuild.build({
  entryPoints: [path.join(__dirname, "cli.ts")],
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node24",
  minify: true,
  external: ["@aztec-foundation/bb.js"],
  outfile: outFile,
  banner: {
    js: 'import { createRequire as __qmCreateRequire } from "node:module"; const require = __qmCreateRequire(import.meta.url);',
  },
});

const sizeKb = (fs.statSync(outFile).size / 1024).toFixed(1);
console.log(`Built single-file CLI: ${outFile} (${sizeKb} KB)`);
