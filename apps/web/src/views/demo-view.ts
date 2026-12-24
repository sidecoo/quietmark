import {
  CIRCUIT_ASSETS,
  TIER_SPECS,
  classifyTier,
  computeNullifier,
  computePayeeCommitment,
  computePriceCommitment,
  parseDecimalToAtomic,
} from "../crypto-browser.ts";
import {
  BSC_TOKENS_DATA,
  E2E_REPLAY_RUN,
  LIVE_CHAIN56_DEPLOYMENT,
  LIVE_CHAIN97_DEPLOYMENT,
  MAINNET_PIPELINE_STAGES,
  PIPELINE_STAGES,
} from "../data/protocol-data.ts";
import { esc, safeFiniteNumber } from "../utils/html.ts";

export interface DemoModeState {
  mode: "replay" | "live";
  activeStage: number;
  playing: boolean;
  relayerStatusText: string;
  liveRatingsCount: number | null;
}

export function renderLiveNoteHtml(
  relayerUrl: string,
  liveRatingsCount: unknown,
): string {
  const countLabel =
    liveRatingsCount === null || liveRatingsCount === undefined
      ? "1 verified Mainnet rating (#425330 → #425331)"
      : typeof liveRatingsCount === "number" && Number.isFinite(liveRatingsCount)
        ? String(liveRatingsCount)
        : esc(liveRatingsCount);
  return `<div class="kv-item" style="margin-bottom:12px;border-color:var(--border-teal);">
            <div class="kv-k">Live BSC Mainnet (Chain 56) &amp; Relayer Connection</div>
            <div class="kv-v">Live C1 <code>${esc(LIVE_CHAIN56_DEPLOYMENT.contracts[0].address)}</code> (head #1 = ${LIVE_CHAIN56_DEPLOYMENT.liveE2E.headSize.toLocaleString()}, leaf #${LIVE_CHAIN56_DEPLOYMENT.liveE2E.leafIndex.toLocaleString()}) · Live C3 <code>${esc(LIVE_CHAIN56_DEPLOYMENT.contracts[2].address)}</code> · Official ERC-8004 Identity <code>${esc(LIVE_CHAIN56_DEPLOYMENT.officialErc8004.identity)}</code> · Relayer: ${esc(relayerUrl || "(optional — enter URL in top bar)")} · Indexed ratings: ${esc(countLabel)}</div>
           </div>`;
}

export function renderDemoView(
  container: HTMLElement,
  getRelayerUrl: () => string,
): { updateRelayerInfo: (status: string, ratingsCount: number | null) => void } {
  const state: DemoModeState = {
    mode: "live",
    activeStage: 1,
    playing: false,
    relayerStatusText: "Direct BSC Mainnet RPC (Chain 56)",
    liveRatingsCount: null,
  };

  let playTimer: number | null = null;

  function stopPlayback() {
    state.playing = false;
    if (playTimer !== null) {
      window.clearInterval(playTimer);
      playTimer = null;
    }
  }

  function renderPipeline() {
    const stages = state.mode === "live" ? MAINNET_PIPELINE_STAGES : PIPELINE_STAGES;
    const stage = stages.find((s) => s.id === state.activeStage) ?? stages[0]!;
    const modeBanner =
      state.mode === "live"
        ? `<span class="pill pill--teal"><span class="dot"></span>BSC Mainnet Live (Chain 56 · #425330→#425331 · Leaf #17,394 · 95/100) · ${esc(state.relayerStatusText)}</span>`
        : `<span class="pill pill--amber"><span class="dot"></span>Local Anvil Reproducibility Trace (Chain-97 Fork · #3320→#3321 · 94/100) · reports/D/e2e-local.log</span>`;

    const railHtml = stages.map((s) => {
      const cls =
        s.id === state.activeStage
          ? "stage-step is-active"
          : s.id < state.activeStage
            ? "stage-step is-done"
            : "stage-step";
      return `
        <button type="button" class="${cls}" data-stage="${s.id}" aria-pressed="${s.id === state.activeStage}">
          <div class="stage-code">${esc(s.code)}</div>
          <div class="stage-name">${esc(s.title)}</div>
        </button>`;
    }).join("");

    const liveNote =
      state.mode === "live"
        ? renderLiveNoteHtml(getRelayerUrl(), state.liveRatingsCount)
        : "";

    const pipelineTarget = container.querySelector("#demo-pipeline-host");
    if (!pipelineTarget) return;
    pipelineTarget.innerHTML = `
      <div class="card-head">
        <div>
          <h2 class="card-title">End-to-End Confidential Commerce &amp; ZK Rating Flow (${state.mode === "live" ? "BSC Mainnet · Chain 56" : "Local Anvil Reproducibility Trace"})</h2>
          <p class="card-desc">${
            state.mode === "live"
              ? `Step-by-step walkthrough of the live BSC Mainnet Chain-56 end-to-end transaction (<code>#425330 → #425331</code>, <code>1.50 USDT</code>, leaf <code>#17,394</code>, rating <code>95/100</code>, <code>mirrored=true</code>).`
              : `Reproducible local Anvil fork trace from <code>node scripts/e2e-local.mjs</code> (<code>#3320 → #3321</code>, <code>2.50 USDT</code>, rating <code>94/100</code>) — separate from the live BSC Mainnet rating.`
          }</p>
        </div>
        <div class="btn-group">
          <button type="button" class="btn ${state.mode === "live" ? "btn--active" : ""}" data-mode="live">BSC Mainnet (Chain 56)</button>
          <button type="button" class="btn ${state.mode === "replay" ? "btn--active" : ""}" data-mode="replay">Local Anvil Trace</button>
          <button type="button" class="btn btn--primary" id="btn-play-seq">${state.playing ? "Stop Sequence" : "Play 6-Step Sequence"}</button>
        </div>
      </div>

      <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px;align-items:center;">
        ${modeBanner}
        <span class="pill pill--teal">HonkVerifier --optimized: 745,973 gas (3.47× vs 2.59M)</span>
        <span class="pill pill--ice">Noir 1.0.0 + bb 6.0.0 · 177,292 gates</span>
      </div>

      ${liveNote}

      <div class="stage-rail">${railHtml}</div>

      <div style="margin-bottom:14px;">
        <div style="display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-bottom:6px;">
          <strong class="mono" style="color:var(--signal-teal);">${esc(stage.code)}</strong>
          <strong>${esc(stage.title)}</strong>
          <span class="pill pill--${stage.badgeTone}">${esc(stage.badge)}</span>
        </div>
        <p style="margin:0;color:var(--ink-secondary);font-size:0.9rem;">${esc(stage.summary)}</p>
      </div>

      <div class="split-grid">
        <div class="diff-box diff-box--public">
          <div class="diff-title">
            <span style="color:var(--signal-teal);">Public On-Chain / Observable</span>
            <span class="pill ${state.mode === "live" ? "pill--teal" : "pill--amber"} pill--nowrap">${state.mode === "live" ? "BSC Mainnet · Chain 56" : "Local Anvil Trace"}</span>
          </div>
          <ul class="diff-list">
            ${stage.publicState.map((item) => `<li>${esc(item)}</li>`).join("")}
          </ul>
        </div>
        <div class="diff-box diff-box--private">
          <div class="diff-title">
            <span style="color:var(--signal-amber);">Shielded / Private Witness</span>
            <span class="pill pill--amber">Off-Chain Only</span>
          </div>
          <ul class="diff-list">
            ${stage.privateState.map((item) => `<li>${esc(item)}</li>`).join("")}
          </ul>
        </div>
      </div>
    `;

    pipelineTarget.querySelectorAll<HTMLButtonElement>("[data-stage]").forEach((btn) => {
      btn.addEventListener("click", () => {
        stopPlayback();
        state.activeStage = Number(btn.dataset.stage);
        renderPipeline();
      });
    });
    pipelineTarget.querySelectorAll<HTMLButtonElement>("[data-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.mode = btn.dataset.mode === "live" ? "live" : "replay";
        renderPipeline();
      });
    });
    pipelineTarget.querySelector("#btn-play-seq")?.addEventListener("click", () => {
      if (state.playing) {
        stopPlayback();
        renderPipeline();
        return;
      }
      state.playing = true;
      state.activeStage = 1;
      renderPipeline();
      playTimer = window.setInterval(() => {
        if (state.activeStage >= PIPELINE_STAGES.length) {
          stopPlayback();
          renderPipeline();
          return;
        }
        state.activeStage += 1;
        renderPipeline();
      }, 1700);
    });
  }

  container.innerHTML = `
    <div class="panel-shell">
      <section class="card" id="live-contracts-card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Live BSC Mainnet Deployment (Chain 56 · 3/3 Sourcify Verified (match))</h2>
            <p class="card-desc">All three Quietmark contracts are deployed live on BNB Smart Chain Mainnet (Chain 56), source-verified on Sourcify (<code>match</code>; <code>bytecode_hash = "none"</code> in <code>foundry.toml</code>), and wired to the official ERC-8004 v2.0.0 registries with real NEAR Intel TDX signing.</p>
          </div>
          <span class="pill pill--teal pill--nowrap"><span class="dot"></span>3/3 Sourcify Verified (match)</span>
        </div>

        <div class="kv-grid" style="margin-bottom:12px;">
          ${LIVE_CHAIN56_DEPLOYMENT.contracts
            .map(
              (c) => `
            <div class="kv-item" style="border-color:var(--border-teal);">
              <div class="kv-k">${esc(c.id)} · ${esc(c.name)} — ${esc(c.role)}</div>
              <div class="kv-v" style="word-break:break-all;">
                <a href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/address/${esc(c.address)}" target="_blank" rel="noopener noreferrer">${esc(c.address)}</a>
              </div>
              <div style="margin-top:6px;display:flex;flex-wrap:wrap;gap:8px;font-size:0.76rem;color:var(--ink-muted);">
                <a href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/tx/${esc(c.deployTx)}" target="_blank" rel="noopener noreferrer">Deploy Tx ↗</a>
                ·
                <a href="${LIVE_CHAIN56_DEPLOYMENT.sourcifyBase}/${esc(c.address)}" target="_blank" rel="noopener noreferrer">${esc(c.sourcifyStatus)} ↗</a>
              </div>
            </div>`,
            )
            .join("")}
        </div>

        <div class="kv-grid" style="margin-bottom:12px;">
          <div class="kv-item" style="border-color:var(--border-teal);">
            <div class="kv-k">Live Mainnet C3.submit() + Official ERC-8004 Mirror (Leaf #${LIVE_CHAIN56_DEPLOYMENT.liveE2E.leafIndex.toLocaleString()})</div>
            <div class="kv-v" style="word-break:break-all;">
              <a href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/tx/${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitTx)}" target="_blank" rel="noopener noreferrer">${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitTx)}</a>
              · Block ${LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitBlock.toLocaleString()} · ${LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitGasUsed.toLocaleString()} gas · Payer #${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.payerAgentId)} → Payee #${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.payeeAgentId)} (${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.tierTag)}, ${LIVE_CHAIN56_DEPLOYMENT.liveE2E.rating}/100, <code>mirrored=true</code>)
            </div>
          </div>
          <div class="kv-item">
            <div class="kv-k">Official Mainnet ERC-8004 v2.0.0 Registries (Wired to Live C3)</div>
            <div class="kv-v" style="word-break:break-all;">
              Identity: <a href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/address/${esc(LIVE_CHAIN56_DEPLOYMENT.officialErc8004.identity)}" target="_blank" rel="noopener noreferrer">${esc(LIVE_CHAIN56_DEPLOYMENT.officialErc8004.identity)}</a>
              · Reputation: <a href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/address/${esc(LIVE_CHAIN56_DEPLOYMENT.officialErc8004.reputation)}" target="_blank" rel="noopener noreferrer">${esc(LIVE_CHAIN56_DEPLOYMENT.officialErc8004.reputation)}</a>
            </div>
          </div>
        </div>

        <details class="audit-drawer">
          <summary>
            <span>Historical BSC Testnet (Chain 97) Deployment &amp; Leaf #17,202 Proof</span>
            <span class="pill pill--ice">3/3 Sourcify · Archived</span>
          </summary>
          <div class="drawer-body">
            <div class="kv-grid">
              ${LIVE_CHAIN97_DEPLOYMENT.contracts
                .map(
                  (c) => `
                <div class="kv-item">
                  <div class="kv-k">${esc(c.id)} · ${esc(c.name)} (Chain 97)</div>
                  <div class="kv-v" style="word-break:break-all;">
                    <a href="${LIVE_CHAIN97_DEPLOYMENT.explorerBase}/address/${esc(c.address)}" target="_blank" rel="noopener noreferrer">${esc(c.address)}</a>
                    · <a href="${LIVE_CHAIN97_DEPLOYMENT.sourcifyBase}/${esc(c.address)}" target="_blank" rel="noopener noreferrer">Sourcify #${esc(c.sourcifyMatchId)} ↗</a>
                  </div>
                </div>`,
                )
                .join("")}
            </div>
          </div>
        </details>
      </section>

      <section class="card" id="demo-pipeline-host"></section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Interactive Commitment &amp; Tier Simulator (Web Crypto SHA-256)</h2>
            <p class="card-desc">Recomputes exact SPEC §3 / §6 commitments (<code>Cp</code>, <code>Cprice</code>, <code>nullifier</code>) and tier classification live in your browser. Zero private bytes leave the client.</p>
          </div>
          <span class="pill pill--teal">Real Browser SHA-256</span>
        </div>

        <div class="form-grid">
          <div class="field">
            <label for="sim-asset">Stablecoin Asset (5-Asset Circuit Table)</label>
            <select id="sim-asset">
              ${CIRCUIT_ASSETS.map(
                (a) =>
                  `<option value="${a.index}" ${a.index === 3 ? "selected" : ""}>[${a.index}] ${esc(a.chain)} ${esc(a.symbol)} (${a.decimals} dec)</option>`,
              ).join("")}
            </select>
          </div>
          <div class="field">
            <label for="sim-amount">Private Payment Amount (USD Face Value)</label>
            <input id="sim-amount" type="text" value="2.50" inputmode="decimal" />
          </div>
          <div class="field">
            <label for="sim-recipient">Private Payee NEAR Account</label>
            <input id="sim-recipient" type="text" value="payee-demo-b.near" />
          </div>
          <div class="field">
            <label for="sim-rating">Public Rating Score (0–100)</label>
            <input id="sim-rating" type="number" min="0" max="100" value="94" />
          </div>
        </div>

        <div class="kv-grid" id="sim-output"></div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Local Anvil Reproducibility Trace (<code>scripts/e2e-local.mjs</code>) &amp; 46 BSC Assets Catalog</h2>
            <p class="card-desc">Local Anvil fork reproducibility trace from <code>node scripts/e2e-local.mjs</code> (29.6 s, 94/100, 2.50 USDT — separate from live BSC Mainnet Chain-56) and live public <code>GET https://api.agentsonintents.com/v1/tokens</code> (${BSC_TOKENS_DATA.bsc_count} BSC assets of ${BSC_TOKENS_DATA.total} total).</p>
          </div>
          <span class="pill pill--ice pill--nowrap">Local Trace · ${BSC_TOKENS_DATA.bsc_count} BSC Assets</span>
        </div>

        <div class="kv-grid" style="margin-bottom:14px;">
          <div class="kv-item">
            <div class="kv-k">Local Anvil Fork C3.submit() Reference</div>
            <div class="kv-v">${esc(E2E_REPLAY_RUN.onChainResult.submitTxHash)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-k">ERC-8004 Mirror getSummary(3321, [C3], "quietmark-paid", "T1")</div>
            <div class="kv-v">count = 1 · summaryValue = ${E2E_REPLAY_RUN.onChainResult.erc8004SummaryValue} · decimals = 0 · mirrored = true</div>
          </div>
          <div class="kv-item">
            <div class="kv-k">Gas Breakdown (Prague Fork)</div>
            <div class="kv-v">HonkVerifier.verify: 745,973 · C3.submit cold: 1,508,072 · warm: 1,398,742 · C1 live submitHead: 396,449</div>
          </div>
        </div>

        <details class="audit-drawer">
          <summary>
            <span>Inspect Verified NEAR Intents BSC Asset Catalog (${BSC_TOKENS_DATA.bsc_count} tokens from /v1/tokens)</span>
            <span class="pill pill--teal">Live API Probe</span>
          </summary>
          <div class="drawer-body">
            <div class="field" style="max-width:320px;margin-bottom:10px;">
              <label for="token-search">Filter BSC Assets</label>
              <input id="token-search" type="search" placeholder="USDC, USDT, BNB, NVDAon..." />
            </div>
            <div class="table-wrapper" tabindex="0" role="region" aria-labelledby="bsc-tokens-cap">
              <table class="data-table">
                <caption id="bsc-tokens-cap">Public NEAR Intents Agent API BSC Assets (2026-12-18)</caption>
                <thead>
                  <tr>
                    <th>Symbol</th>
                    <th>Asset ID</th>
                    <th>Decimals</th>
                    <th>Circuit Allowlist</th>
                  </tr>
                </thead>
                <tbody id="bsc-tokens-tbody"></tbody>
              </table>
            </div>
          </div>
        </details>
      </section>
    </div>
  `;

  renderPipeline();

  // Interactive SHA-256 Commitment Simulator
  const simAsset = container.querySelector<HTMLSelectElement>("#sim-asset")!;
  const simAmount = container.querySelector<HTMLInputElement>("#sim-amount")!;
  const simRecipient = container.querySelector<HTMLInputElement>("#sim-recipient")!;
  const simRating = container.querySelector<HTMLInputElement>("#sim-rating")!;
  const simOutput = container.querySelector<HTMLElement>("#sim-output")!;

  const FIXED_SALT = "11".repeat(32);
  const FIXED_PRICE_SALT = "22".repeat(32);

  async function recomputeSim() {
    const assetIdx = Number(simAsset.value);
    const asset = CIRCUIT_ASSETS[assetIdx]!;
    const atomic = parseDecimalToAtomic(simAmount.value, asset.decimals);
    const recipient = simRecipient.value.trim() || "payee-demo-b.near";
    const score = Math.max(0, Math.min(100, Number(simRating.value) || 0));

    if (atomic === null || atomic <= 0n) {
      simOutput.innerHTML = `<div class="kv-item" style="border-color:var(--signal-crimson);"><div class="kv-k">Validation</div><div class="kv-v" style="color:var(--signal-crimson);">Enter a positive decimal amount with ≤ ${asset.decimals} decimal places.</div></div>`;
      return;
    }

    const tier = classifyTier(assetIdx, atomic);
    const tierInfo = tier >= 0 ? TIER_SPECS[tier]! : null;
    const [cp, cprice, nullifier] = await Promise.all([
      computePayeeCommitment(recipient, FIXED_SALT),
      computePriceCommitment(asset.id, atomic.toString(), FIXED_PRICE_SALT),
      computeNullifier(`op_demo_${assetIdx}_${atomic.toString().slice(0, 12)}`),
    ]);

    simOutput.innerHTML = `
      <div class="kv-item" style="border-color:var(--border-teal);">
        <div class="kv-k">Public On-Chain Output (Visible on BSC &amp; ERC-8004)</div>
        <div class="kv-v" style="color:var(--signal-teal);">${
          tierInfo
            ? `VERIFIED PAID ≥ ${esc(tierInfo.tag)} (${esc(tierInfo.minUsd)}) · Rating ${score}/100`
            : "Below T0 ($0.01) minimum threshold — circuit rejects"
        }</div>
      </div>
      <div class="kv-item">
        <div class="kv-k">Hidden Private Witness (Stays Off-Chain)</div>
        <div class="kv-v">${esc(simAmount.value)} ${esc(asset.symbol)} (${esc(atomic.toString())} atomic) → ${esc(recipient)}</div>
      </div>
      <div class="kv-item">
        <div class="kv-k">Cp (Salted Payee Commitment)</div>
        <div class="kv-v">${esc(cp)}</div>
      </div>
      <div class="kv-item">
        <div class="kv-k">Cprice (Exact Asset + Amount Commitment)</div>
        <div class="kv-v">${esc(cprice)}</div>
      </div>
      <div class="kv-item">
        <div class="kv-k">Single-Use Receipt Nullifier</div>
        <div class="kv-v">${esc(nullifier)}</div>
      </div>
    `;
  }

  for (const el of [simAsset, simAmount, simRecipient, simRating]) {
    el.addEventListener("input", () => void recomputeSim());
  }
  void recomputeSim();

  // Filterable 46 BSC Tokens Table
  const tokenSearch = container.querySelector<HTMLInputElement>("#token-search")!;
  const tokenTbody = container.querySelector<HTMLElement>("#bsc-tokens-tbody")!;
  const circuitIds = new Set(CIRCUIT_ASSETS.map((a) => a.id));

  function renderTokens(query: string) {
    const q = query.trim().toLowerCase();
    const rows = BSC_TOKENS_DATA.bsc_tokens.filter(
      (t) =>
        !q ||
        t.symbol.toLowerCase().includes(q) ||
        t.asset_id.toLowerCase().includes(q),
    );
    tokenTbody.innerHTML = rows
      .map((t) => {
        const inCircuit = circuitIds.has(t.asset_id);
        return `
          <tr>
            <th>${esc(t.symbol)}</th>
            <td data-label="Asset ID" class="mono" style="word-break:break-all;">${esc(t.asset_id)}</td>
            <td data-label="Decimals" class="mono">${t.decimals}</td>
            <td data-label="Circuit Allowlist">${
              inCircuit
                ? `<span class="pill pill--teal">In 5-Asset ZK Table</span>`
                : `<span class="pill">Supported by Agent API</span>`
            }</td>
          </tr>`;
      })
      .join("");
  }
  tokenSearch.addEventListener("input", () => renderTokens(tokenSearch.value));
  renderTokens("");

  return {
    updateRelayerInfo(status: string, ratingsCount: number | null) {
      state.relayerStatusText = String(status ?? "");
      state.liveRatingsCount =
        ratingsCount === null ? null : safeFiniteNumber(ratingsCount, 0);
      renderPipeline();
    },
  };
}
