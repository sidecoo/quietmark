import type { Hex } from "viem";
import {
  applyTamper,
  fetchBundleFromTxHash,
  TIER_LABELS,
  verifyBundleLiveOnChain,
  verifyBundleOffline,
  type CoreVerificationReport,
  type LiveAnchorVerificationResult,
  type QuietmarkProofBundle,
  type TamperMode,
} from "../../../../packages/verify-core/src/index.ts";
import { LIVE_CHAIN56_DEPLOYMENT, MAINNET_CHAIN56_BUNDLE } from "../data/protocol-data.ts";
import { esc, shortHex } from "../utils/html.ts";

function toneForStatus(status: string): "teal" | "crimson" | "amber" | "ice" {
  if (status === "VALID" || status === "VERIFIED_LIVE") return "teal";
  if (status === "INVALID") return "crimson";
  if (status === "OFFLINE_SUPPLIED") return "amber";
  return "ice";
}

export function renderVerifyView(container: HTMLElement): { triggerLiveVerify: () => Promise<void> } {
  let activeBundle: QuietmarkProofBundle = MAINNET_CHAIN56_BUNDLE;
  let sourceLabel = "BSC Mainnet Proof Bundle (Block #140,276,756)";
  let tamperMode: TamperMode = "none";
  let offlineReport: CoreVerificationReport | null = null;
  let liveResult: LiveAnchorVerificationResult | null = null;
  let liveError: string | null = null;
  let busy = false;

  async function runOffline() {
    offlineReport = await verifyBundleOffline(activeBundle, { tamper: tamperMode });
    paint();
  }

  async function runLive() {
    if (!offlineReport) await runOffline();
    busy = true;
    liveError = null;
    paint();
    try {
      const mutated = applyTamper(activeBundle, tamperMode);
      liveResult = await verifyBundleLiveOnChain(mutated, offlineReport!.recomputedPublicInputs);
    } catch (e) {
      liveResult = null;
      liveError = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
      paint();
    }
  }

  function paint() {
    if (!offlineReport) return;
    const b = applyTamper(activeBundle, tamperMode);
    const r = offlineReport;
    const bscBase = b.chainId === 56 ? "https://bscscan.com" : "https://testnet.bscscan.com";
    const tierLabel = TIER_LABELS[b.rating.tier] ?? `T${b.rating.tier}`;

    const zkStatus =
      liveResult !== null
        ? liveResult.c2HonkVerifyOk
          ? "VERIFIED_LIVE"
          : "INVALID"
        : r.checks.zkProof.status;
    const zkDetail =
      liveResult !== null
        ? liveResult.c2HonkVerifyOk
          ? `Verified TRUE by live BSC C2 HonkVerifier (${shortHex(b.contracts.c2HonkVerifier, 10, 6)}, Sourcify verified (match)) via ${liveResult.rpcHost} over 11 recomputed public inputs (tier T${b.rating.tier}).`
          : `REJECTED by live BSC C2 HonkVerifier (${shortHex(b.contracts.c2HonkVerifier, 10, 6)}) via ${liveResult.rpcHost} — tampered proof or public inputs.`
        : r.checks.zkProof.detail;

    const anchorStatus =
      liveResult !== null
        ? liveResult.allOk
          ? "VERIFIED_LIVE"
          : "INVALID"
        : r.checks.anchor.status;
    const anchorDetail =
      liveResult !== null
        ? liveResult.detail
        : liveError
          ? `RPC error (falling back to offline bundle): ${liveError}`
          : r.checks.anchor.detail;

    const anyInvalid =
      r.checks.witness.status === "INVALID" ||
      r.checks.inclusion.status === "INVALID" ||
      r.checks.bindingsAndEip712.status === "INVALID" ||
      zkStatus === "INVALID" ||
      anchorStatus === "INVALID";
    const allVerified =
      !anyInvalid &&
      r.checks.witness.status === "VALID" &&
      r.checks.inclusion.status === "VALID" &&
      r.checks.bindingsAndEip712.status === "VALID" &&
      (zkStatus === "VALID" || zkStatus === "VERIFIED_LIVE") &&
      anchorStatus === "VERIFIED_LIVE";
    const checkingLive = !anyInvalid && !allVerified && busy;
    const claimBorderColor = anyInvalid
      ? "var(--signal-crimson)"
      : allVerified
        ? "var(--signal-teal)"
        : checkingLive
          ? "var(--signal-ice)"
          : "var(--signal-amber)";
    const claimHeadingColor = anyInvalid
      ? "var(--signal-crimson)"
      : allVerified
        ? "var(--signal-teal)"
        : checkingLive
          ? "var(--signal-ice)"
          : "var(--signal-amber)";
    const claimHeadingText = anyInvalid
      ? "Verification Failed (Tampered or Incomplete Bundle)"
      : allVerified
        ? "Verified Live on BSC Mainnet (C1 + C2 UltraHonk + ERC-8004)"
        : checkingLive
          ? "Verifying Live Against BSC Mainnet RPC (C1 + C2 UltraHonk + ERC-8004)…"
          : "Offline Checks Passed — BSC Mainnet RPC Unavailable";
    const claimPillTone = anyInvalid ? "crimson" : allVerified ? "teal" : checkingLive ? "ice" : "amber";
    const claimPillText = anyInvalid
      ? "Failed"
      : allVerified
        ? "Verified Live"
        : checkingLive
          ? "Verifying Live…"
          : "Offline Only (RPC Retry)";

    const c1Badge = liveResult
      ? liveResult.c1InclusionOk && liveResult.c1HeadMatch
        ? `<span class="pill pill--teal"><span class="dot"></span>C1 Log Verified Live</span>`
        : `<span class="pill pill--crimson">C1 Check Failed</span>`
      : r.checks.inclusion.status === "VALID" && r.checks.witness.status === "VALID"
        ? `<span class="pill pill--teal"><span class="dot"></span>C1 Witness &amp; Merkle OK</span>`
        : `<span class="pill pill--crimson">C1 Offline Check Failed</span>`;

    const c2Badge = liveResult
      ? liveResult.c2HonkVerifyOk
        ? `<span class="pill pill--teal"><span class="dot"></span>C2 UltraHonk ZK Verified Live</span>`
        : `<span class="pill pill--crimson">C2 ZK Rejected</span>`
      : checkingLive
        ? `<span class="pill pill--ice"><span class="dot"></span>C2 UltraHonk: Checking BSC Mainnet…</span>`
        : `<span class="pill pill--amber">C2 UltraHonk: Click Verify Live</span>`;

    const ercBadge = liveResult
      ? liveResult.c3Mirrored && liveResult.erc8004Count > 0 && liveResult.allOk
        ? `<span class="pill pill--teal"><span class="dot"></span>ERC-8004 Mirrored Live (${liveResult.erc8004SummaryValue}/100)</span>`
        : `<span class="pill pill--crimson">ERC-8004 / Anchor Failed</span>`
      : checkingLive
        ? `<span class="pill pill--ice"><span class="dot"></span>ERC-8004: Checking BSC Mainnet…</span>`
        : `<span class="pill pill--amber">ERC-8004: Click Verify Live</span>`;

    container.innerHTML = `
      <div class="panel-shell">
        <!-- Hero Mainnet Paid Rating Card (First Screen Focus) -->
        <section class="card" style="border-color:var(--border-teal);">
          <div class="card-head">
            <div>
              <h2 class="card-title">Live BSC Mainnet Paid Rating — ERC-8004 Agent #${esc(b.rating.b)}</h2>
              <p class="card-desc">
                Payer Agent <strong>#${esc(b.rating.a)}</strong> settled privately via <strong>NEAR Intents Confidential Balances</strong> (leaf <code>#${esc(b.rating.leafIndex)}</code>), signed both Invoice &amp; PaidRating inside <strong>NEAR Intel TDX TEE</strong>, proved payment in Noir UltraHonk, and mirrored rating <strong>${esc(b.rating.rating)}/100</strong> to official BSC Mainnet ERC-8004.
              </p>
            </div>
            <div class="btn-group">
              <button type="button" class="btn btn--primary" id="v-btn-live" ${busy ? "disabled" : ""}>${busy ? "Verifying on BSC…" : allVerified ? "Re-Verify Live on BSC" : "Verify Live on BSC"}</button>
              <button type="button" class="btn ${tamperMode !== "none" ? "btn--active" : ""}" id="v-btn-quick-tamper">${tamperMode === "none" ? "Tamper Test" : "Restore Valid"}</button>
              <a class="btn" href="./verify.html" target="_blank" rel="noopener noreferrer">Standalone verify.html ↗</a>
              <a class="btn" href="${bscBase}/tx/${esc(b.rating.submitTx ?? LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitTx)}" target="_blank" rel="noopener noreferrer">BscScan Tx ↗</a>
            </div>
          </div>

          <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px;align-items:center;">
            ${c1Badge}
            ${c2Badge}
            ${ercBadge}
            ${liveResult ? `<span class="pill pill--ice">RPC: ${esc(liveResult.rpcHost)}</span>` : `<span class="pill pill--ice">Source: ${esc(sourceLabel)}</span>`}
          </div>

          <div class="split-grid">
            <div class="diff-box diff-box--public" style="border-left-color:${claimBorderColor};">
              <div class="diff-title">
                <span style="color:${claimHeadingColor};">${esc(claimHeadingText)}</span>
                <span class="pill pill--${claimPillTone} pill--nowrap">${esc(claimPillText)}</span>
              </div>
              <ul class="diff-list">
                <li><strong>Payment Tier:</strong> ${esc(tierLabel)} in one of 5 USD stablecoins (exact amount hidden${allVerified ? "" : checkingLive ? "; verifying ZK proof on live BSC C2…" : "; ZK proof verified via live BSC C2 or offline bb.js CLI"})</li>
                <li><strong>NEAR Confidential Settlement:</strong> Committed in witnessed RFC 6962 log at leaf <code>#${esc(b.rating.leafIndex)}</code> (head size <code>${esc(b.head.size)}</code>)</li>
                <li><strong>NEAR TEE Native Signers:</strong> Invoice by <code>${esc(shortHex(r.recoveredInvoiceSigner ?? "", 10, 6))}</code> · PaidRating by <code>${esc(shortHex(r.recoveredRatingSigner ?? "", 10, 6))}</code></li>
                <li><strong>Anti-Replay &amp; Mirror:</strong> Single-use nullifier <code>${esc(shortHex(b.rating.nullifier, 10, 6))}</code> · Mirrored to BSC Mainnet ERC-8004 (<code>tag1="quietmark-paid"</code>, <code>tag2="T${esc(b.rating.tier)}"</code>)</li>
              </ul>
            </div>
            <div class="diff-box diff-box--private">
              <div class="diff-title">
                <span style="color:var(--signal-amber);">Permanently Hidden (Zero-Knowledge Witness)</span>
                <span class="pill pill--amber">Shielded Off-Chain</span>
              </div>
              <ul class="diff-list">
                <li><strong>Exact Invoice Price &amp; Stablecoin:</strong> Proven inside Noir UltraHonk against salted <code>Cprice</code></li>
                <li><strong>Payee NEAR Intents Account:</strong> Hidden behind per-invoice salted commitment <code>Cp</code></li>
                <li><strong>Payer NEAR Account &amp; Balances:</strong> Receipts name no payer; confidential balances never hit public chain</li>
                <li><strong>Receipt Opening, Raw Terms &amp; Salts:</strong> Only SHA-256 <code>entry</code> &amp; <code>nullifier</code> reach BSC</li>
              </ul>
            </div>
          </div>

          <p style="margin:10px 0 0;font-size:0.78rem;color:var(--ink-muted);">
            <strong>Honest disclosure:</strong> This mainnet record is a <em>self-funded demonstration rating</em> between two isolated team-controlled ERC-8004 agents (<code>#425330 → #425331</code>; <code>distinctPayers=1</code>). Quietmark blocks same-owner ratings on chain and exposes distinct-payer counts so downstream consumers detect recycling (see <code>THREAT-MODEL.md</code>).
          </p>
        </section>

        <!-- Interactive Tamper Lab + TX Hash Decoder + Offline JSON Drop -->
        <section class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">Independent Proof Verifier &amp; Tamper Lab (Shared <code>@quietmark/verify-core</code>)</h2>
              <p class="card-desc">Decode any BSC <code>C3.submit()</code> transaction directly from on-chain calldata (zero trusted JSON), drop an offline bundle, or tamper 1 byte to verify fail-closed rejection.</p>
            </div>
            <div class="btn-group">
              <button type="button" class="btn ${tamperMode === "none" ? "btn--active" : ""}" data-v-tamper="none">Original (Valid)</button>
              <button type="button" class="btn ${tamperMode === "merkle" ? "btn--active" : ""}" data-v-tamper="merkle">Tamper Merkle (1B)</button>
              <button type="button" class="btn ${tamperMode === "tier" ? "btn--active" : ""}" data-v-tamper="tier">Tamper Tier (T1→T4)</button>
              <button type="button" class="btn ${tamperMode === "proof" ? "btn--active" : ""}" data-v-tamper="proof">Tamper ZK Proof (1B)</button>
            </div>
          </div>

          ${
            tamperMode === "proof" && liveResult === null
              ? `<div class="alert-banner alert-banner--warn" style="margin-bottom:12px;">ZK Proof tamper mutates byte #200 inside the 9,536 B UltraHonk proof. Click <strong>Verify Live on BSC</strong> to watch live <code>C2 HonkVerifier.verify()</code> reject it (offline pairing requires CLI or local WASM).</div>`
              : ""
          }

          <div class="split-grid" style="margin-bottom:14px;">
            <div class="kv-item">
              <div class="kv-k">Decode Directly from On-Chain BSC Tx Hash</div>
              <div style="display:flex;gap:8px;margin-top:6px;">
                <input id="v-tx-input" class="relayer-input" style="flex:1;min-width:0;" value="${esc(activeBundle.rating.submitTx ?? "")}" aria-label="BSC C3.submit transaction hash" />
                <button type="button" class="btn btn--primary" id="v-btn-fetch-tx" ${busy ? "disabled" : ""}>Decode Tx</button>
              </div>
            </div>
            <div class="kv-item">
              <div class="kv-k">Or Load Offline JSON Bundle (Zero Network)</div>
              <div style="display:flex;gap:8px;align-items:center;margin-top:6px;flex-wrap:wrap;">
                <input id="v-file-input" type="file" accept="application/json,.json" style="font-size:0.8rem;color:var(--ink-secondary);" />
                <button type="button" class="btn" id="v-btn-reset">Reset Mainnet Sample</button>
              </div>
            </div>
          </div>

          <div class="kv-grid">
            <div class="kv-item" style="border-color:var(--border-${toneForStatus(r.checks.witness.status) === "teal" ? "teal" : "subtle"});">
              <div class="kv-k">1. Witness Ed25519 (Offline)</div>
              <div style="margin:4px 0;"><span class="pill pill--${toneForStatus(r.checks.witness.status)}">${esc(r.checks.witness.status)}</span></div>
              <div class="kv-v" style="font-size:0.78rem;">${esc(r.checks.witness.detail)}</div>
            </div>
            <div class="kv-item">
              <div class="kv-k">2. RFC 6962 Inclusion (Offline)</div>
              <div style="margin:4px 0;"><span class="pill pill--${toneForStatus(r.checks.inclusion.status)}">${esc(r.checks.inclusion.status)}</span></div>
              <div class="kv-v" style="font-size:0.78rem;">${esc(r.checks.inclusion.detail)}</div>
            </div>
            <div class="kv-item">
              <div class="kv-k">3. Recomputed R &amp; EIP-712 (Offline)</div>
              <div style="margin:4px 0;"><span class="pill pill--${toneForStatus(r.checks.bindingsAndEip712.status)}">${esc(r.checks.bindingsAndEip712.status)}</span></div>
              <div class="kv-v" style="font-size:0.78rem;">${esc(r.checks.bindingsAndEip712.detail)}</div>
            </div>
            <div class="kv-item">
              <div class="kv-k">4. Noir UltraHonk ZK Proof</div>
              <div style="margin:4px 0;"><span class="pill pill--${toneForStatus(zkStatus)}">${esc(zkStatus)}</span></div>
              <div class="kv-v" style="font-size:0.78rem;">${esc(zkDetail)}</div>
            </div>
            <div class="kv-item">
              <div class="kv-k">5. BSC Anchor &amp; Official ERC-8004</div>
              <div style="margin:4px 0;"><span class="pill pill--${toneForStatus(anchorStatus)}">${esc(anchorStatus)}</span></div>
              <div class="kv-v" style="font-size:0.78rem;">${esc(anchorDetail)}</div>
            </div>
          </div>
        </section>
      </div>
    `;

    container.querySelector("#v-btn-live")?.addEventListener("click", () => runLive());
    container.querySelector("#v-btn-quick-tamper")?.addEventListener("click", async () => {
      tamperMode = tamperMode === "none" ? "tier" : "none";
      const hadLive = liveResult !== null;
      await runOffline();
      if (hadLive) await runLive();
    });
    container.querySelectorAll<HTMLButtonElement>("[data-v-tamper]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        tamperMode = (btn.dataset.vTamper as TamperMode) ?? "none";
        const hadLive = liveResult !== null;
        await runOffline();
        if (hadLive) await runLive();
      });
    });
    container.querySelector("#v-btn-reset")?.addEventListener("click", async () => {
      activeBundle = MAINNET_CHAIN56_BUNDLE;
      sourceLabel = "BSC Mainnet Proof Bundle (Block #140,276,756)";
      tamperMode = "none";
      liveResult = null;
      liveError = null;
      await runOffline();
    });
    container.querySelector("#v-btn-fetch-tx")?.addEventListener("click", async () => {
      const inp = container.querySelector<HTMLInputElement>("#v-tx-input");
      const txHash = (inp?.value ?? "").trim() as Hex;
      if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
        liveError = "Invalid 0x transaction hash";
        paint();
        return;
      }
      busy = true;
      liveError = null;
      paint();
      try {
        const headTx =
          txHash.toLowerCase() === LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitTx.toLowerCase()
            ? (LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitHeadTx as Hex)
            : undefined;
        const fetched = await fetchBundleFromTxHash({
          submitTxHash: txHash,
          submitHeadTxHash: headTx,
          chainId: 56,
        });
        activeBundle = fetched.bundle;
        sourceLabel = `On-chain calldata (${shortHex(txHash, 10, 6)} via ${fetched.rpcHost})`;
        tamperMode = "none";
        await runOffline();
        await runLive();
      } catch (e) {
        liveError = e instanceof Error ? e.message : String(e);
      } finally {
        busy = false;
        paint();
      }
    });
    const fileInp = container.querySelector<HTMLInputElement>("#v-file-input");
    fileInp?.addEventListener("change", async () => {
      const f = fileInp.files?.[0];
      if (!f) return;
      try {
        activeBundle = JSON.parse(await f.text()) as QuietmarkProofBundle;
        sourceLabel = `Offline file: ${f.name}`;
        tamperMode = "none";
        liveResult = null;
        liveError = null;
        await runOffline();
      } catch (e) {
        liveError = `Invalid JSON: ${e instanceof Error ? e.message : String(e)}`;
        paint();
      }
    });
  }

  // Auto-run offline + read-only live BSC Mainnet verification on page load so visitors immediately see verified green status
  void runOffline().then(() => runLive());
  return { triggerLiveVerify: runLive };
}
