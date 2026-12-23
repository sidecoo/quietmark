import path from "node:path";
import fs from "node:fs";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "../../..");
const require = createRequire(import.meta.url);
const esbuild = require(path.join(rootDir, "apps/web/node_modules/esbuild"));

const built = await esbuild.build({
  entryPoints: [path.join(__dirname, "standalone-app.ts")],
  bundle: true,
  platform: "browser",
  format: "iife",
  target: "es2022",
  minify: true,
  alias: {
    crypto: path.join(__dirname, "crypto-browser-shim.ts"),
  },
  write: false,
});

const jsCode = built.outputFiles[0].text.replace(/<\/script>/gi, "<\\/script>");
const scriptSha256 = crypto.createHash("sha256").update(jsCode, "utf8").digest("base64");

const RPC_AND_TEE_ORIGINS = [
  "https://bsc-dataseed.binance.org",
  "https://bsc-rpc.publicnode.com",
  "https://bsc-dataseed1.defibit.io",
  "https://bsc-testnet-rpc.publicnode.com",
  "https://data-seed-prebsc-1-s1.binance.org:8545",
  "https://api.agentsonintents.com",
  "https://pccs.phala.network",
].join(" ");

const verifyMetaCsp = [
  "default-src 'none'",
  `script-src 'sha256-${scriptSha256}'`,
  "style-src 'unsafe-inline'",
  "img-src 'self' data:",
  `connect-src ${RPC_AND_TEE_ORIGINS}`,
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
].join("; ");

const verifyHeaderCsp = `${verifyMetaCsp}; frame-ancestors 'none'`;

const appHeaderCsp = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  `connect-src 'self' ${RPC_AND_TEE_ORIGINS} http://127.0.0.1:* http://localhost:*`,
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "object-src 'none'",
].join("; ");

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="${verifyMetaCsp}" />
<title>Quietmark — Standalone Offline & Live Verifier</title>
<style>
  :root{--bg:#0b0f14;--card:#121821;--ink:#e7edf5;--muted:#8fa0b5;--line:#243040;--ok:#1ec28b;--ok-bg:#0d2922;--bad:#ef5350;--bad-bg:#311417;--warn:#f0b429;--warn-bg:#2d240f;--accent:#2dd4bf}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
  main{max-width:1080px;margin:0 auto;padding:24px 16px 64px}
  .hdr{display:flex;flex-wrap:wrap;justify-content:space-between;gap:12px;align-items:flex-end;margin-bottom:18px}
  h1{margin:0;font-size:22px;letter-spacing:-.01em}
  h2.title{margin:0 0 8px;font-size:16px}
  h3{margin:0 0 8px;font-size:14px}
  .sub,.note{margin:4px 0 0;color:var(--muted);font-size:13px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:14px}
  .row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .between{justify-content:space-between}
  .controls-grid{display:grid;grid-template-columns:1.35fr 1fr;gap:16px}
  @media(max-width:820px){.controls-grid,.split{grid-template-columns:1fr}}
  .lbl{display:block;font-size:12px;color:var(--muted);margin-bottom:6px}
  .input{flex:1;min-width:220px;background:#0a0e13;color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:8px 10px;font-size:12.5px}
  .drop{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:8px;border:1px dashed var(--line);border-radius:8px;background:#0a0e13}
  .btn{border:1px solid var(--line);background:#18212d;color:var(--ink);border-radius:8px;padding:7px 12px;font-size:13px;cursor:pointer;text-decoration:none}
  .btn:hover{background:#212e3e}
  .btn.primary{background:#124e4a;border-color:#1ec28b;color:#eafff9;font-weight:600}
  .btn.primary:hover{background:#15625c}
  .btn.active{border-color:var(--accent);color:var(--accent)}
  .btn.danger{border-color:var(--bad);background:var(--bad-bg);color:#ffd7d6}
  .btn:disabled{opacity:.5;cursor:default}
  .pill{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--line);white-space:nowrap;flex-shrink:0}
  .pill.good{background:var(--ok-bg);color:var(--ok);border-color:#1c6b53}
  .pill.bad{background:var(--bad-bg);color:#ff8a80;border-color:#a5302d}
  .pill.warn{background:var(--warn-bg);color:var(--warn);border-color:#785b17}
  .pill.neutral{background:#17202b;color:var(--muted)}
  .split{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:12px}
  .box{border-radius:10px;padding:12px 14px;border:1px solid var(--line)}
  .box-ok{background:#0c1e1b;border-color:#194e40}
  .box-warn{background:#221c0d;border-color:#785b17}
  .box-bad{background:#2a1114;border-color:#a5302d}
  .box-hide{background:#1a1610;border-color:#5b4518}
  .box ul{margin:0;padding-left:18px;font-size:13px}
  .box li{margin:4px 0}
  .honest{margin:10px 0 0;font-size:12px;color:var(--muted)}
  .warn-text{color:var(--warn)}
  .badges{display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:12px;margin-bottom:14px}
  .badge-card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
  .badge-card.good{background:var(--ok-bg);border-color:#1e7a5d}
  .badge-card.bad{background:var(--bad-bg);border-color:#a5302d}
  .badge-card.warn{background:var(--warn-bg);border-color:#8a6816}
  .badge-lbl{font-size:11px;font-weight:700;letter-spacing:.04em;color:var(--muted);margin-bottom:4px}
  .badge-val{font-size:15px;font-weight:700;margin-bottom:6px}
  .badge-card.good .badge-val{color:var(--ok)}
  .badge-card.bad .badge-val{color:#ff8a80}
  .badge-card.warn .badge-val{color:var(--warn)}
  .badge-det{font-size:12px;color:var(--ink);word-break:break-word}
  .badge-trust{font-size:11px;color:var(--muted);margin-top:6px}
  .kv{display:grid;grid-template-columns:210px 1fr;gap:6px 12px;font-size:12.5px}
  .kv dt{color:var(--muted)}
  .kv dd{margin:0;word-break:break-all}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  a{color:var(--accent)}
  code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
</style>
</head>
<body>
<main id="qm-root"><div class="card">Loading Quietmark offline verifier…</div></main>
<script>${jsCode}</script>
</body>
</html>`;

const outDir = path.join(rootDir, "apps/web/public");
fs.mkdirSync(outDir, { recursive: true });
const outFile = path.join(outDir, "verify.html");
fs.writeFileSync(outFile, html, "utf8");

const headersContent = `/*
  Content-Security-Policy: ${appHeaderCsp}
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=()

/verify.html
  Content-Security-Policy: ${verifyHeaderCsp}
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=()
`;
const headersFile = path.join(outDir, "_headers");
fs.writeFileSync(headersFile, headersContent, "utf8");

console.log(
  `Built standalone zero-CDN offline verifier: ${outFile} (${(Buffer.byteLength(html) / 1024).toFixed(1)} KB, script sha256-${scriptSha256})`,
);
console.log(`Updated Cloudflare Pages security headers: ${headersFile}`);
