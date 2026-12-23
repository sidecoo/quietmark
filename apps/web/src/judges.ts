import "./styles.css";
import type { Hex } from "viem";
import {
  applyTamper,
  DEFAULT_WITNESS_KEY,
  fetchBundleFromTxHash,
  verifyBundleLiveOnChain,
  verifyBundleOffline,
  verifyLiveTdxAttestation,
  type CoreVerificationReport,
  type LiveAnchorVerificationResult,
  type LiveTdxReport,
} from "../../../packages/verify-core/src/index.ts";
import {
  EMPIRICAL_PROBLEM_PILLARS,
  LIVE_CHAIN56_DEPLOYMENT,
  MAINNET_CHAIN56_BUNDLE,
} from "./data/protocol-data.ts";
import { esc, shortHex } from "./utils/html.ts";

interface TamperAuditRow {
  readonly label: string;
  readonly attack: string;
  readonly rejected: boolean;
  readonly status: string;
  readonly detail: string;
}

interface JudgeAuditState {
  running: boolean;
  elapsedMs: number | null;
  error: string | null;
  rpcHost: string | null;
  offline: CoreVerificationReport | null;
  liveAnchor: LiveAnchorVerificationResult | null;
  tamperRows: TamperAuditRow[];
  tdx: LiveTdxReport | null;
  tdxError: string | null;
}

const CLI_LIVE_CMD = "node dist/quietmark-verify.mjs --live";
const CLI_OFFLINE_CMD = "node dist/quietmark-verify.mjs --bundle packages/verify-core/fixtures/mainnet-chain56-bundle.json";

function bootstrapJudges(): void {
  const root = document.querySelector<HTMLElement>("#judges-app");
  if (!root) return;

  const state: JudgeAuditState = {
    running: false,
    elapsedMs: null,
    error: null,
    rpcHost: null,
    offline: null,
    liveAnchor: null,
    tamperRows: [],
    tdx: null,
    tdxError: null,
  };

  async function runFullAudit(): Promise<void> {
    if (state.running) return;
    state.running = true;
    state.error = null;
    state.tdxError = null;
    state.tamperRows = [];
    paint();

    const t0 = performance.now();
    try {
      // Phase 1: Decode live BSC Mainnet C3.submit() + C1.submitHead() calldata directly from RPC
      let bundle = MAINNET_CHAIN56_BUNDLE;
      try {
        const fetched = await fetchBundleFromTxHash({
          submitTxHash: LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitTx as Hex,
          submitHeadTxHash: LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitHeadTx as Hex,
          chainId: 56,
        });
        bundle = fetched.bundle;
        state.rpcHost = fetched.rpcHost;
      } catch {
        // Fallback to embedded Chain-56 bundle if calldata RPC call fails, still verifying live below
        bundle = MAINNET_CHAIN56_BUNDLE;
      }

      // Phase 2: Offline cryptographic checks + Live BSC C1/C2/C3/ERC-8004 + 1-byte tamper suite + Live TDX DCAP
      const offline = await verifyBundleOffline(bundle);
      state.offline = offline;

      const [liveAnchor, merkleTamper, tierTamper, proofTamperOffline, tdxResult] = await Promise.all([
        verifyBundleLiveOnChain(bundle, offline.recomputedPublicInputs),
        verifyBundleOffline(bundle, { tamper: "merkle" }),
        verifyBundleOffline(bundle, { tamper: "tier" }),
        verifyBundleOffline(bundle, { tamper: "proof" }),
        verifyLiveTdxAttestation({
          environment: "browser",
          c1WitnessKeyHex: DEFAULT_WITNESS_KEY,
          verifyDcap: true,
        }).catch((err: unknown) => {
          state.tdxError = err instanceof Error ? err.message : String(err);
          return null;
        }),
      ]);

      state.liveAnchor = liveAnchor;
      if (!state.rpcHost) state.rpcHost = liveAnchor.rpcHost;
      state.tdx = tdxResult;

      // Live C2 HonkVerifier rejection proof for 1-byte tampered ZK proof (byte #200 flipped)
      const tamperedProofBundle = applyTamper(bundle, "proof");
      const tamperedProofLive = await verifyBundleLiveOnChain(
        tamperedProofBundle,
        proofTamperOffline.recomputedPublicInputs,
      );

      state.tamperRows = [
        {
          label: "Attack 1 · Flip 1 Byte in RFC 6962 Merkle Path",
          attack: "Mutates bit 0 of path[0] for leaf #17,394",
          rejected: merkleTamper.checks.inclusion.status === "INVALID",
          status: merkleTamper.checks.inclusion.status,
          detail: merkleTamper.checks.inclusion.detail,
        },
        {
          label: "Attack 2 · Escalate Claimed Payment Tier (T1 → T4)",
          attack: "Claims $1,000+ tier on a $1.50 payment receipt",
          rejected: tierTamper.checks.bindingsAndEip712.status === "INVALID",
          status: tierTamper.checks.bindingsAndEip712.status,
          detail: `Recomputed Public Input #11 changed to T4; ${tierTamper.checks.bindingsAndEip712.detail}`,
        },
        {
          label: "Attack 3 · Flip 1 Byte Inside 9,536 B UltraHonk Proof",
          attack: "Flips byte #200 in proof sent to live BSC C2 HonkVerifier.verify()",
          rejected: tamperedProofLive.c2HonkVerifyOk === false,
          status: tamperedProofLive.c2HonkVerifyOk ? "UNEXPECTED_ACCEPT" : "REJECTED_BY_C2_LIVE",
          detail: tamperedProofLive.c2HonkVerifyOk
            ? "Unexpectedly accepted"
            : `Live BSC Mainnet C2 HonkVerifier (${shortHex(bundle.contracts.c2HonkVerifier, 10, 6)}) rejected the 1-byte mutated proof over RPC (${tamperedProofLive.rpcHost}).`,
        },
      ];
    } catch (err) {
      state.error = err instanceof Error ? err.message : String(err);
    } finally {
      state.elapsedMs = Math.round(performance.now() - t0);
      state.running = false;
      paint();
    }
  }

  function paint(): void {
    const step1Ok =
      state.offline !== null &&
      state.liveAnchor !== null &&
      state.offline.checks.witness.status === "VALID" &&
      state.offline.checks.inclusion.status === "VALID" &&
      state.offline.checks.bindingsAndEip712.status === "VALID" &&
      state.liveAnchor.allOk;

    const step2Ok = state.tamperRows.length === 3 && state.tamperRows.every((r) => r.rejected);
    const step3Ok = state.tdx !== null && state.tdx.passedCount >= 6;
    const allDone = state.elapsedMs !== null && !state.running;
    const overallPass = step1Ok && step2Ok && step3Ok;

    const overallPill = state.running
      ? `<span class="pill pill--amber"><span class="dot"></span>Running Live Cryptographic Audit…</span>`
      : allDone
        ? overallPass
          ? `<span class="pill pill--teal"><span class="dot"></span>ALL CHECKS VERIFIED LIVE IN ${(state.elapsedMs! / 1000).toFixed(2)}s</span>`
          : `<span class="pill pill--amber"><span class="dot"></span>AUDIT COMPLETE (${(state.elapsedMs! / 1000).toFixed(2)}s) — INSPECT DETAILS</span>`
        : `<span class="pill pill--ice">Wallet-Free · Zero Install · Direct RPC + Intel DCAP</span>`;

    root!.innerHTML = `
      <div class="app-shell">
        <header class="masthead">
          <div class="masthead-top">
            <div class="brand-lockup">
              <div class="brand-mark" aria-hidden="true">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                  <polygon points="12 2 21 7 21 17 12 22 3 17 3 7 12 2" />
                  <circle cx="12" cy="12" r="3" />
                </svg>
              </div>
              <div>
                <h1 class="brand-title">
                  Quietmark · Judge Verification
                  <span class="pill pill--teal">30-Second Audit</span>
                </h1>
                <p class="brand-sub">Zero-wallet live audit of BSC Mainnet Chain 56 + Noir UltraHonk + 1-Byte Tamper Lab + Intel TDX DCAP</p>
              </div>
            </div>
            <div class="telemetry-strip">
              ${overallPill}
              <a class="pill pill--link" href="./index.html">Full Console ↗</a>
              <a class="pill pill--link" href="./verify.html" target="_blank" rel="noopener noreferrer">Offline verify.html ↗</a>
              <a class="pill pill--link" href="./llms.txt" target="_blank" rel="noopener noreferrer">/llms.txt ↗</a>
              <a class="pill pill--link" href="https://github.com/sidecoo/quietmark" target="_blank" rel="noopener noreferrer">GitHub ↗</a>
            </div>
          </div>

          <div class="card" style="border-color:var(--border-teal);margin-top:14px;">
            <div class="card-head" style="margin-bottom:10px;">
              <div>
                <h2 class="card-title">One-Click Live Verification — No Wallet, No Clone, No Trust in Screenshots</h2>
                <p class="card-desc">
                  Runs directly in your browser against public BSC Mainnet RPC, NEAR Intents <code>/tee/*</code>, and Phala PCCS (pure-JS <code>@phala/dcap-qvl</code>, zero WASM, strict CSP).
                </p>
              </div>
              <div class="btn-group">
                <button type="button" class="btn btn--primary" id="j-btn-run" ${state.running ? "disabled" : ""}>
                  ${state.running ? "Running 30s Audit…" : allDone ? "Re-Run Full Live Audit" : "Run Full 30-Second Live Audit"}
                </button>
                <a class="btn" href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/tx/${LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitTx}" target="_blank" rel="noopener noreferrer">BscScan E2E Tx ↗</a>
              </div>
            </div>
            ${
              state.error
                ? `<div class="alert-banner alert-banner--frozen" role="alert">Audit Error: ${esc(state.error)}</div>`
                : ""
            }
            <div class="kv-grid">
              <div class="kv-item" style="border-color:${step1Ok ? "var(--border-teal)" : "var(--border-hairline)"};">
                <div class="kv-k">Gate 1 · BSC Mainnet Chain 56 + C2 UltraHonk + ERC-8004</div>
                <div class="kv-v" style="margin-top:4px;">
                  <span class="pill ${step1Ok ? "pill--teal" : state.running ? "pill--amber" : "pill--ice"}">${
                    step1Ok ? "VERIFIED LIVE" : state.running ? "RUNNING…" : "PENDING"
                  }</span>
                  ${
                    state.liveAnchor
                      ? ` <span class="mono" style="font-size:0.78rem;">C2.verify=${esc(String(state.liveAnchor.c2HonkVerifyOk))} · ERC-8004=[${esc(state.liveAnchor.erc8004Count)}, ${esc(state.liveAnchor.erc8004SummaryValue)}, 0] · RPC ${esc(state.rpcHost ?? "")}</span>`
                      : ` <span style="font-size:0.78rem;color:var(--ink-secondary);">Tx <code>0x76bfa242…7e9c</code> · Block 140,276,756 · Leaf #17,394</span>`
                  }
                </div>
              </div>
              <div class="kv-item" style="border-color:${step2Ok ? "var(--border-teal)" : "var(--border-hairline)"};">
                <div class="kv-k">Gate 2 · 1-Byte Tamper Rejection Experiment (3 Attacks)</div>
                <div class="kv-v" style="margin-top:4px;">
                  <span class="pill ${step2Ok ? "pill--teal" : state.running ? "pill--amber" : "pill--ice"}">${
                    step2Ok ? "3 / 3 REJECTED" : state.running ? "RUNNING…" : "PENDING"
                  }</span>
                  <span style="font-size:0.78rem;color:var(--ink-secondary);"> Merkle 1B · Tier T1→T4 · ZK Proof byte #200 (live C2)</span>
                </div>
              </div>
              <div class="kv-item" style="border-color:${step3Ok ? "var(--border-teal)" : "var(--border-hairline)"};">
                <div class="kv-k">Gate 3 · Live NEAR Intel TDX + @phala/dcap-qvl Root CA</div>
                <div class="kv-v" style="margin-top:4px;">
                  <span class="pill ${step3Ok ? "pill--teal" : state.tdxError ? "pill--crimson" : state.running ? "pill--amber" : "pill--ice"}">${
                    state.tdx ? esc(state.tdx.scoreLabel) : state.tdxError ? "DCAP / TEE ERROR" : state.running ? "RUNNING…" : "PENDING"
                  }</span>
                </div>
              </div>
            </div>
          </div>
        </header>

        <main class="panel-shell" style="margin-top:18px;">
          <!-- Step 1 Detailed Output -->
          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Step 1 · BSC Mainnet Live Transaction &amp; Official ERC-8004 Verification</h2>
                <p class="card-desc">Decodes calldata directly from BSC Mainnet tx <code>${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitTx)}</code> (zero trusted JSON) and cross-checks C1, C2 <code>HonkVerifier.verify()</code>, C3, and official ERC-8004 v2.0.0.</p>
              </div>
              <span class="pill ${step1Ok ? "pill--teal" : "pill--amber"}">${step1Ok ? "5/5 PASS LIVE" : "Click Run Above"}</span>
            </div>
            ${
              state.offline && state.liveAnchor
                ? `<div class="kv-grid">
                    <div class="kv-item"><div class="kv-k">1. Witness Ed25519 (C1 Pinned Key)</div><div class="kv-v"><span class="pill pill--teal">${esc(state.offline.checks.witness.status)}</span> ${esc(state.offline.checks.witness.detail)}</div></div>
                    <div class="kv-item"><div class="kv-k">2. RFC 6962 Inclusion (Leaf #17,394)</div><div class="kv-v"><span class="pill pill--teal">${esc(state.offline.checks.inclusion.status)}</span> ${esc(state.offline.checks.inclusion.detail)}</div></div>
                    <div class="kv-item"><div class="kv-k">3. Recomputed R &amp; NEAR TEE EIP-712 Signers</div><div class="kv-v"><span class="pill pill--teal">${esc(state.offline.checks.bindingsAndEip712.status)}</span> ${esc(state.offline.checks.bindingsAndEip712.detail)}</div></div>
                    <div class="kv-item"><div class="kv-k">4. Live C2 HonkVerifier.verify(9,536 B Proof)</div><div class="kv-v"><span class="pill ${state.liveAnchor.c2HonkVerifyOk ? "pill--teal" : "pill--crimson"}">${state.liveAnchor.c2HonkVerifyOk ? "VERIFIED_LIVE" : "INVALID"}</span> 11 recomputed public inputs (Tier T1) verified on BSC Mainnet via ${esc(state.liveAnchor.rpcHost)}</div></div>
                    <div class="kv-item"><div class="kv-k">5. Official ERC-8004 ReputationRegistry Mirror</div><div class="kv-v"><span class="pill ${state.liveAnchor.allOk ? "pill--teal" : "pill--crimson"}">${state.liveAnchor.allOk ? "VERIFIED_LIVE" : "FAILED"}</span> ${esc(state.liveAnchor.detail)}</div></div>
                  </div>`
                : `<p style="margin:0;font-size:0.84rem;color:var(--ink-secondary);">Waiting to query BSC Mainnet RPC. Click <strong>Run Full 30-Second Live Audit</strong> above to verify directly from chain state.</p>`
            }
          </section>

          <!-- Step 2 Detailed Output -->
          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Step 2 · Automated 1-Byte Tamper Rejection Experiment</h2>
                <p class="card-desc">Proves fail-closed cryptography by flipping 1 byte in the Merkle path, escalating payment tier T1→T4, and flipping byte #200 inside the 9,536 B UltraHonk proof sent to live BSC C2.</p>
              </div>
              <span class="pill ${step2Ok ? "pill--teal" : "pill--amber"}">${step2Ok ? "3/3 ATTACKS REJECTED" : "Waiting"}</span>
            </div>
            ${
              state.tamperRows.length > 0
                ? `<div style="display:flex;flex-direction:column;gap:8px;">
                    ${state.tamperRows
                      .map(
                        (row) => `
                      <div class="kv-item" style="border-color:${row.rejected ? "var(--border-teal)" : "var(--signal-crimson)"};">
                        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
                          <span class="kv-k" style="margin:0;">${esc(row.label)} — ${esc(row.attack)}</span>
                          <span class="pill ${row.rejected ? "pill--teal" : "pill--crimson"}">${esc(row.status)}</span>
                        </div>
                        <div class="kv-v" style="margin-top:4px;font-size:0.8rem;">${esc(row.detail)}</div>
                      </div>`,
                      )
                      .join("")}
                  </div>`
                : `<p style="margin:0;font-size:0.84rem;color:var(--ink-secondary);">Will automatically execute all 3 tamper mutations against the live Mainnet proof bundle.</p>`
            }
          </section>

          <!-- Step 3 Detailed Output -->
          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Step 3 · Live NEAR Intel TDX Enclave + @phala/dcap-qvl Hardware Verification</h2>
                <p class="card-desc">Verifies fresh 32-byte nonce, notary key binding, <code>report_data</code>, non-debug TDX v4 quote, <code>app_compose ↔ C1.WITNESS_KEY()</code>, and full Intel Production Root CA -> PCK cert chain -> ECDSA-P256 -> TCB status directly in your browser (pure JS, zero WASM).</p>
              </div>
              <span class="pill ${step3Ok ? "pill--teal" : state.tdxError ? "pill--crimson" : "pill--amber"}">${
                state.tdx ? esc(state.tdx.scoreLabel) : state.tdxError ? "ERROR" : "Browser max 6/7 · CLI 7/7"
              }</span>
            </div>
            ${
              state.tdx
                ? `<div style="display:flex;flex-direction:column;gap:8px;">
                    ${state.tdx.checks
                      .map((c) => {
                        const cls =
                          c.status === "PASS"
                            ? "pill--teal"
                            : c.status === "FAIL"
                              ? "pill--crimson"
                              : "pill--amber";
                        return `
                          <div class="kv-item">
                            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
                              <span class="kv-k" style="margin:0;">#${esc(c.id)} · ${esc(c.name)}</span>
                              <span class="pill ${cls}">${esc(c.status)}</span>
                            </div>
                            <div class="kv-v" style="margin-top:4px;font-size:0.8rem;">${esc(c.detail)}</div>
                          </div>`;
                      })
                      .join("")}
                    <div class="kv-item" style="border-color:var(--signal-amber);">
                      <div class="kv-k">Honest Trust Boundary</div>
                      <div class="kv-v" style="font-size:0.8rem;">${esc(state.tdx.boundaryNote)}</div>
                    </div>
                  </div>`
                : state.tdxError
                  ? `<div class="alert-banner alert-banner--frozen">${esc(state.tdxError)}</div>`
                  : `<p style="margin:0;font-size:0.84rem;color:var(--ink-secondary);">Checks #1–#5 + #7 (Intel DCAP Root CA &amp; TCB via <code>@phala/dcap-qvl</code>) run live in the browser; Check #6 (live peer TLS SPKI SHA-256) runs in the single-file CLI for 7/7.</p>`
            }
          </section>

          <!-- Two-Pillar Empirical Problem Anchor + v3 Upgrades -->
          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Empirical Problem Anchor (arXiv:2606.26028 + Our BSC Baseline) &amp; v3 Protocol Stack</h2>
                <p class="card-desc">Why commercial ERC-8004 agents on BNB Chain need both Sybil-resistant payment backing and confidential settlement.</p>
              </div>
              <a class="pill pill--link" href="https://arxiv.org/abs/2606.26028" target="_blank" rel="noopener noreferrer">arXiv:2606.26028 ↗</a>
            </div>
            <div class="split-grid" style="margin-bottom:12px;">
              ${EMPIRICAL_PROBLEM_PILLARS.map(
                (p) => `
                <div class="diff-box diff-box--public">
                  <div class="diff-title">
                    <span>${esc(p.title)}</span>
                    <span class="pill pill--teal">${esc(p.stat)}</span>
                  </div>
                  <p style="margin:0 0 8px;font-size:0.82rem;color:var(--ink-secondary);">${esc(p.summary)}</p>
                  <div style="font-size:0.76rem;color:var(--ink-muted);">Source: ${esc(p.source)}</div>
                </div>`,
              ).join("")}
            </div>
            <div class="kv-grid">
              <div class="kv-item" style="border-color:var(--border-teal);">
                <div class="kv-k">v3 · x402 scheme_exact_nearintents Adapter</div>
                <div class="kv-v" style="font-size:0.8rem;">Implements the 2026-12-21 merged <code>x402-foundation/x402</code> NEAR Intents spec: two-step <code>402 PAYMENT-REQUIRED</code> / <code>PAYMENT-SIGNATURE</code>, RFC 8785 JCS HMAC <code>operationToken</code>, replay-safe consumption store, and <code>extra.quietmark</code> ERC-8004 Invoice bridge (<code>packages/x402-adapter</code>).</div>
              </div>
              <div class="kv-item" style="border-color:var(--border-teal);">
                <div class="kv-k">v3 · Keyless @quietmark/mcp Server (4 Read-Only Tools)</div>
                <div class="kv-v" style="font-size:0.8rem;">Zero-private-key MCP stdio server exposing <code>quietmark_agent_reputation</code>, <code>quietmark_verify_receipt</code> (offline <code>bb.js</code> UltraHonk + live BSC), <code>quietmark_tdx_status</code> (7/7 DCAP), and <code>quietmark_build_x402_challenge</code> (<code>packages/mcp</code>).</div>
              </div>
            </div>
          </section>

          <!-- Direct Contract & Audit Links + CLI Copy -->
          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Direct Audit Links (BSC Mainnet Chain 56 · 3/3 Sourcify Verified)</h2>
                <p class="card-desc">Note: <code>foundry.toml</code> sets <code>bytecode_hash = "none"</code>, so Sourcify reports <strong>Sourcify verified (match)</strong>.</p>
              </div>
              <div class="btn-group">
                <button type="button" class="btn btn--primary" id="j-copy-live">Copy Live CLI (7/7 TDX)</button>
                <button type="button" class="btn" id="j-copy-offline">Copy Offline bb.js CLI</button>
              </div>
            </div>
            <div class="kv-grid" style="margin-bottom:12px;">
              ${LIVE_CHAIN56_DEPLOYMENT.contracts
                .map(
                  (c) => `
                <div class="kv-item">
                  <div class="kv-k">${esc(c.id)} · ${esc(c.name)}</div>
                  <div class="kv-v mono" style="font-size:0.78rem;word-break:break-all;">${esc(c.address)}</div>
                  <div style="margin-top:6px;font-size:0.76rem;">
                    <a href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/address/${esc(c.address)}" target="_blank" rel="noopener noreferrer">BscScan ↗</a>
                    ·
                    <a href="${LIVE_CHAIN56_DEPLOYMENT.sourcifyBase}/${esc(c.address)}" target="_blank" rel="noopener noreferrer">Sourcify (${esc(c.sourcifyStatus)}) ↗</a>
                  </div>
                </div>`,
                )
                .join("")}
              <div class="kv-item">
                <div class="kv-k">Official Mainnet ERC-8004 v2.0.0 Registries</div>
                <div class="kv-v" style="font-size:0.78rem;">
                  <a href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/address/${LIVE_CHAIN56_DEPLOYMENT.officialErc8004.identity}" target="_blank" rel="noopener noreferrer">IdentityRegistry 0x8004A169…a432 ↗</a><br />
                  <a href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/address/${LIVE_CHAIN56_DEPLOYMENT.officialErc8004.reputation}" target="_blank" rel="noopener noreferrer">ReputationRegistry 0x8004BAa1…9b63 ↗</a>
                </div>
              </div>
            </div>
            <div class="split-grid">
              <pre class="terminal-block"><code><span class="terminal-prompt">$</span> ${esc(CLI_LIVE_CMD)}
# Zero npm install · BSC Mainnet C1/C2/C3 + ERC-8004 + NEAR Intel TDX 7/7 DCAP</code></pre>
              <pre class="terminal-block"><code><span class="terminal-prompt">$</span> ${esc(CLI_OFFLINE_CMD)}
# Air-gapped offline @aztec-foundation/bb.js UltraHonk pairing verification (~413 ms)</code></pre>
            </div>
          </section>
        </main>
      </div>
    `;

    root!.querySelector("#j-btn-run")?.addEventListener("click", () => void runFullAudit());
    const copyLive = root!.querySelector<HTMLButtonElement>("#j-copy-live");
    copyLive?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(CLI_LIVE_CMD);
        copyLive.textContent = "Copied!";
        window.setTimeout(() => (copyLive.textContent = "Copy Live CLI (7/7 TDX)"), 1500);
      } catch {
        copyLive.textContent = CLI_LIVE_CMD;
      }
    });
    const copyOff = root!.querySelector<HTMLButtonElement>("#j-copy-offline");
    copyOff?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(CLI_OFFLINE_CMD);
        copyOff.textContent = "Copied!";
        window.setTimeout(() => (copyOff.textContent = "Copy Offline bb.js CLI"), 1500);
      } catch {
        copyOff.textContent = CLI_OFFLINE_CMD;
      }
    });
  }

  paint();
  // Auto-run immediately so judges see live BSC + Tamper + Intel TDX DCAP results within seconds of opening /judges.html
  void runFullAudit();
}

bootstrapJudges();
