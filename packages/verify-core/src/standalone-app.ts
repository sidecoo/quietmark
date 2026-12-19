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
} from "./index.ts";
import type { Hex } from "viem";
import embeddedBundleJson from "../fixtures/mainnet-chain56-bundle.json" with { type: "json" };

const DEFAULT_BUNDLE = embeddedBundleJson as unknown as QuietmarkProofBundle;

function esc(v: unknown): string {
  return String(v ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function shortHex(h: string | null | undefined, head = 10, tail = 8): string {
  if (!h) return "—";
  if (h.length <= head + tail + 3) return h;
  return `${h.slice(0, head)}…${h.slice(-tail)}`;
}

let activeBundle: QuietmarkProofBundle = DEFAULT_BUNDLE;
let activeSource = "Embedded BSC Mainnet Proof Bundle (Block #140,276,756)";
let tamperMode: TamperMode = "none";
let offlineReport: CoreVerificationReport | null = null;
let liveResult: LiveAnchorVerificationResult | null = null;
let liveError: string | null = null;
let busy = false;

function badgeClass(status: string): string {
  if (status === "VALID" || status === "VERIFIED_LIVE") return "good";
  if (status === "INVALID") return "bad";
  if (status === "OFFLINE_SUPPLIED") return "warn";
  return "neutral";
}

function render(): void {
  const root = document.getElementById("qm-root");
  if (!root || !offlineReport) return;
  const b = applyTamper(activeBundle, tamperMode);
  const r = offlineReport;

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
        : `REJECTED by live BSC C2 HonkVerifier (${shortHex(b.contracts.c2HonkVerifier, 10, 6)}) via ${liveResult.rpcHost} — proof bytes or recomputed public inputs are invalid!`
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
        ? `Live RPC error: ${liveError}`
        : r.checks.anchor.detail;

  const bscBase = b.chainId === 56 ? "https://bscscan.com" : "https://testnet.bscscan.com";
  const tierLabel = TIER_LABELS[b.rating.tier] ?? `T${b.rating.tier}`;

  const anyInvalid =
    r.checks.witness.status === "INVALID" ||
    r.checks.inclusion.status === "INVALID" ||
    r.checks.bindingsAndEip712.status === "INVALID" ||
    zkStatus === "INVALID" ||
    anchorStatus === "INVALID";
  const allVerifiedLive =
    !anyInvalid &&
    r.checks.witness.status === "VALID" &&
    r.checks.inclusion.status === "VALID" &&
    r.checks.bindingsAndEip712.status === "VALID" &&
    (zkStatus === "VALID" || zkStatus === "VERIFIED_LIVE") &&
    anchorStatus === "VERIFIED_LIVE";
  const claimBoxClass = anyInvalid ? "box-bad" : allVerifiedLive ? "box-ok" : "box-warn";
  const claimPillClass = anyInvalid ? "bad" : allVerifiedLive ? "good" : "warn";
  const claimPillText = anyInvalid
    ? "FAILED"
    : allVerifiedLive
      ? "VERIFIED"
      : "PARTIAL · ZK NOT CHECKED";
  const claimHeading = anyInvalid
    ? "Verification Failed (Tampered or Incomplete)"
    : allVerifiedLive
      ? "Cryptographically Verified (Assuming Witness & NEAR TEE)"
      : "Partially Checked Offline — ZK Requires Live RPC or Local CLI";

  root.innerHTML = `
    <header class="hdr">
      <div>
        <h1>Quietmark Offline &amp; Live Verifier</h1>
        <p class="sub">Self-contained, zero-CDN cryptographic verifier for NEAR Confidential Intents + Noir UltraHonk + BSC ERC-8004.</p>
      </div>
      <div class="meta-pills">
        <span class="pill ${b.chainId === 56 ? "good" : "warn"}">Chain ${esc(b.chainId)} · ${esc(b.network ?? "BSC")}</span>
        <span class="pill neutral">${esc(activeSource)}</span>
      </div>
    </header>

    <section class="card">
      <div class="controls-grid">
        <div>
          <label class="lbl" for="tx-input">Option A — Decode directly from BSC on-chain <code>C3.submit()</code> tx hash (zero trusted JSON)</label>
          <div class="row">
            <input id="tx-input" class="input mono" value="${esc(activeBundle.rating.submitTx ?? "")}" placeholder="0x76bfa242..." />
            <button id="btn-fetch-tx" class="btn primary" ${busy ? "disabled" : ""}>Fetch &amp; Verify Tx</button>
          </div>
        </div>
        <div>
          <label class="lbl" for="file-input">Option B — Offline drop or pick a <code>quietmark-proof-bundle.json</code></label>
          <div class="drop" id="drop-zone">
            <input id="file-input" type="file" accept="application/json,.json" />
            <button id="btn-reset-default" class="btn" type="button">Load Mainnet Sample</button>
          </div>
        </div>
      </div>
    </section>

    <section class="card claim-card">
      <div class="row between">
        <div>
          <h2 class="title">Semantic Claim — Agent #${esc(b.rating.b)} Paid Reputation</h2>
          <p class="note">Payer Agent <strong>#${esc(b.rating.a)}</strong> → Payee Agent <strong>#${esc(b.rating.b)}</strong> · Rating <strong>${esc(b.rating.rating)}/100</strong> · Leaf <strong>#${esc(b.rating.leafIndex)}</strong> (Head #${esc(b.head.headIndex)}, Tree Size ${esc(b.head.size)})</p>
        </div>
        <div class="row">
          <button id="btn-verify-live" class="btn primary" ${busy ? "disabled" : ""}>${busy ? "Querying BSC RPC…" : "Verify Live on BSC (C1 + C2 + C3 + ERC-8004)"}</button>
          ${b.rating.submitTx ? `<a class="btn" href="${bscBase}/tx/${esc(b.rating.submitTx)}" target="_blank" rel="noopener noreferrer">BscScan Tx ↗</a>` : ""}
        </div>
      </div>

      <div class="split">
        <div class="box ${claimBoxClass}">
          <div class="row between" style="margin-bottom:8px;">
            <h3 style="margin:0;">${esc(claimHeading)}</h3>
            <span class="pill ${claimPillClass}">${esc(claimPillText)}</span>
          </div>
          <ul>
            <li>Payment settled via NEAR Intents Confidential Transfer and committed to witnessed log leaf <code>#${esc(b.rating.leafIndex)}</code></li>
            <li>Amount meets <strong>${esc(tierLabel)}</strong> in one of 5 USD stablecoins${allVerifiedLive ? "" : " <em>(ZK proof pending live BSC C2 or local bb.js CLI check)</em>"}</li>
            <li>Invoice &amp; PaidRating signed by NEAR TEE native EVM keys (<code>${esc(shortHex(r.recoveredInvoiceSigner, 10, 6))}</code> / <code>${esc(shortHex(r.recoveredRatingSigner, 10, 6))}</code>)</li>
            <li>Single-use nullifier <code>${esc(shortHex(b.rating.nullifier, 10, 6))}</code> prevents replay</li>
          </ul>
        </div>
        <div class="box box-hide">
          <h3>Permanently Hidden from Public &amp; Chain</h3>
          <ul>
            <li>Exact payment amount &amp; chosen stablecoin</li>
            <li>Payee NEAR Intents account (hidden inside salted <code>Cp</code>)</li>
            <li>Payer NEAR Intents account &amp; confidential balances</li>
            <li>Receipt opening, raw terms, and salts (never reach BSC)</li>
          </ul>
        </div>
      </div>
      <p class="honest">Honest disclosure: The embedded mainnet bundle is a self-funded demonstration rating between two isolated team-controlled ERC-8004 agents (#425330 → #425331); distinct-payer counts remain observable on chain (see THREAT-MODEL.md).</p>
    </section>

    <section class="tamper-bar card">
      <div class="row between">
        <div>
          <strong>Tamper Lab</strong>
          <span class="note"> — Mutate 1 field or 1 byte and watch cryptographic checks reject it immediately.</span>
        </div>
        <div class="row">
          <button class="btn ${tamperMode === "none" ? "active" : ""}" data-tamper="none">Original (Valid)</button>
          <button class="btn ${tamperMode === "merkle" ? "danger" : ""}" data-tamper="merkle">Tamper Merkle (1 byte)</button>
          <button class="btn ${tamperMode === "tier" ? "danger" : ""}" data-tamper="tier">Tamper Tier (T1→T4)</button>
          <button class="btn ${tamperMode === "proof" ? "danger" : ""}" data-tamper="proof">Tamper ZK Proof (1 byte)</button>
        </div>
      </div>
      ${tamperMode === "proof" && liveResult === null ? `<p class="note warn-text">Note: Tampering 1 byte inside the 9,536 B UltraHonk proof requires pairing verification — click <strong>Verify Live on BSC</strong> above (or run CLI) to watch C2 HonkVerifier reject the tampered proof.</p>` : ""}
    </section>

    <section class="badges">
      <div class="badge-card ${badgeClass(r.checks.witness.status)}">
        <div class="badge-lbl">1. WITNESS ED25519 (OFFLINE)</div>
        <div class="badge-val">${esc(r.checks.witness.status)}</div>
        <div class="badge-det">${esc(r.checks.witness.detail)}</div>
        <div class="badge-trust">${esc(r.checks.witness.trustNote)}</div>
      </div>
      <div class="badge-card ${badgeClass(r.checks.inclusion.status)}">
        <div class="badge-lbl">2. RFC 6962 INCLUSION (OFFLINE)</div>
        <div class="badge-val">${esc(r.checks.inclusion.status)}</div>
        <div class="badge-det">${esc(r.checks.inclusion.detail)}</div>
      </div>
      <div class="badge-card ${badgeClass(r.checks.bindingsAndEip712.status)}">
        <div class="badge-lbl">3. R &amp; EIP-712 SIGNERS (OFFLINE)</div>
        <div class="badge-val">${esc(r.checks.bindingsAndEip712.status)}</div>
        <div class="badge-det">${esc(r.checks.bindingsAndEip712.detail)}</div>
      </div>
      <div class="badge-card ${badgeClass(zkStatus)}">
        <div class="badge-lbl">4. NOIR ULTRAHONK ZK PROOF</div>
        <div class="badge-val">${esc(zkStatus)}</div>
        <div class="badge-det">${esc(zkDetail)}</div>
      </div>
      <div class="badge-card ${badgeClass(anchorStatus)}">
        <div class="badge-lbl">5. BSC ANCHOR &amp; ERC-8004</div>
        <div class="badge-val">${esc(anchorStatus)}</div>
        <div class="badge-det">${esc(anchorDetail)}</div>
      </div>
    </section>

    <section class="card">
      <h2 class="title">Recomputed Commitments &amp; 11 Public Inputs</h2>
      <div class="kv">
        <dt>C1 WitnessedLogClient</dt><dd class="mono"><a href="${bscBase}/address/${esc(b.contracts.c1WitnessedLogClient)}" target="_blank" rel="noopener noreferrer">${esc(b.contracts.c1WitnessedLogClient)}</a></dd>
        <dt>C2 HonkVerifier</dt><dd class="mono"><a href="${bscBase}/address/${esc(b.contracts.c2HonkVerifier)}" target="_blank" rel="noopener noreferrer">${esc(b.contracts.c2HonkVerifier)}</a></dd>
        <dt>C3 QuietmarkRatings</dt><dd class="mono"><a href="${bscBase}/address/${esc(b.contracts.c3QuietmarkRatings)}" target="_blank" rel="noopener noreferrer">${esc(b.contracts.c3QuietmarkRatings)}</a></dd>
        <dt>Recomputed R (SHA-256)</dt><dd class="mono">${esc(r.recomputedR)}</dd>
        <dt>Invoice Digest (EIP-712)</dt><dd class="mono">${esc(r.invoiceDigest)} → signer ${esc(r.recoveredInvoiceSigner ?? "invalid")}</dd>
        <dt>PaidRating Digest (EIP-712)</dt><dd class="mono">${esc(r.ratingDigest)} → signer ${esc(r.recoveredRatingSigner ?? "invalid")}</dd>
        <dt>Public Input #11 (minUnits)</dt><dd class="mono">${esc(r.recomputedPublicInputs[10])} (Tier T${esc(b.rating.tier)})</dd>
      </div>
    </section>
  `;

  root.querySelectorAll<HTMLButtonElement>("[data-tamper]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      tamperMode = (btn.dataset.tamper as TamperMode) ?? "none";
      const shouldReverifyLive = liveResult !== null;
      await runOffline();
      if (shouldReverifyLive) await runLive();
    });
  });

  root.querySelector("#btn-verify-live")?.addEventListener("click", () => runLive());
  root.querySelector("#btn-reset-default")?.addEventListener("click", async () => {
    activeBundle = DEFAULT_BUNDLE;
    activeSource = "Embedded BSC Mainnet Proof Bundle (Block #140,276,756)";
    tamperMode = "none";
    liveResult = null;
    liveError = null;
    await runOffline();
  });

  root.querySelector("#btn-fetch-tx")?.addEventListener("click", async () => {
    const input = root.querySelector<HTMLInputElement>("#tx-input");
    const txHash = (input?.value ?? "").trim() as Hex;
    if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
      liveError = "Enter a valid 66-character 0x transaction hash.";
      render();
      return;
    }
    busy = true;
    liveError = null;
    render();
    try {
      const headTx =
        txHash.toLowerCase() === (DEFAULT_BUNDLE.rating.submitTx ?? "").toLowerCase()
          ? DEFAULT_BUNDLE.head.submitHeadTx
          : undefined;
      const fetched = await fetchBundleFromTxHash({
        submitTxHash: txHash,
        submitHeadTxHash: headTx,
        chainId: 56,
      });
      activeBundle = fetched.bundle;
      activeSource = `Decoded live from BSC Mainnet calldata (${shortHex(txHash, 10, 6)} via ${fetched.rpcHost})`;
      tamperMode = "none";
      await runOffline();
      await runLive();
    } catch (e) {
      liveError = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
      render();
    }
  });

  const fileInput = root.querySelector<HTMLInputElement>("#file-input");
  fileInput?.addEventListener("change", async () => {
    const f = fileInput.files?.[0];
    if (!f) return;
    try {
      const parsed = JSON.parse(await f.text()) as QuietmarkProofBundle;
      activeBundle = parsed;
      activeSource = `Local file: ${f.name}`;
      tamperMode = "none";
      liveResult = null;
      liveError = null;
      await runOffline();
    } catch (e) {
      liveError = `Invalid JSON file: ${e instanceof Error ? e.message : String(e)}`;
      render();
    }
  });
}

async function runOffline(): Promise<void> {
  offlineReport = await verifyBundleOffline(activeBundle, { tamper: tamperMode });
  render();
}

async function runLive(): Promise<void> {
  if (!offlineReport) await runOffline();
  busy = true;
  liveError = null;
  render();
  try {
    const mutated = applyTamper(activeBundle, tamperMode);
    liveResult = await verifyBundleLiveOnChain(mutated, offlineReport!.recomputedPublicInputs);
  } catch (e) {
    liveResult = null;
    liveError = e instanceof Error ? e.message : String(e);
  } finally {
    busy = false;
    render();
  }
}

runOffline();
