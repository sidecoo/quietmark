import { EVIDENCE_DATA, LIVE_CHAIN56_DEPLOYMENT } from "../data/protocol-data.ts";
import { esc, isSafeHttpUrl } from "../utils/html.ts";

const CLI_VERIFY_CMD = `node dist/quietmark-verify.mjs --live`;
const E2E_COMMAND = `node scripts/e2e-local.mjs`;
const RELAYER_DOCKER_CMD = `cd services/relayer && docker compose up --build`;

export function renderEvidenceView(container: HTMLElement): void {
  let activeKind: string = "all";
  const kinds = ["all", "test", "audit", "benchmark", "proof", "tx", "route"] as const;

  container.innerHTML = `
    <div class="panel-shell">
      <section class="card" style="border-color:var(--border-teal);">
        <div class="card-head">
          <div>
            <h2 class="card-title">Live BSC Mainnet Deployment (Chain 56 · 3/3 Sourcify Verified)</h2>
            <p class="card-desc">Non-custodial contracts deployed on BNB Smart Chain Mainnet and wired live to official Mainnet ERC-8004 v2.0.0 registries (<code>0x8004A169…</code> / <code>0x8004BAa1…</code>).</p>
          </div>
          <span class="pill pill--teal"><span class="dot"></span>BSC Mainnet Live</span>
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
              <div style="margin-top:6px;font-size:0.76rem;color:var(--ink-muted);">
                <a href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/tx/${esc(c.deployTx)}" target="_blank" rel="noopener noreferrer">Deploy Tx ↗</a>
                ·
                <a href="${LIVE_CHAIN56_DEPLOYMENT.sourcifyBase}/${esc(c.address)}" target="_blank" rel="noopener noreferrer">Sourcify (${esc(c.sourcifyStatus)}) ↗</a>
              </div>
            </div>`,
            )
            .join("")}
        </div>

        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-k">Mainnet C3.submit() E2E Proof &amp; ERC-8004 Mirror (Block #${LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitBlock.toLocaleString()})</div>
            <div class="kv-v" style="word-break:break-all;">
              <a href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/tx/${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitTx)}" target="_blank" rel="noopener noreferrer">${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitTx)}</a>
              · ${LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitGasUsed.toLocaleString()} gas · Agent #${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.payerAgentId)} → #${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.payeeAgentId)} · Tier ${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.tierTag)} · Score ${LIVE_CHAIN56_DEPLOYMENT.liveE2E.rating}/100 · <code>mirrored=true</code>
            </div>
          </div>
          <div class="kv-item">
            <div class="kv-k">Mainnet C1.submitHead (17,360 → ${LIVE_CHAIN56_DEPLOYMENT.liveE2E.headSize.toLocaleString()} Leaves · Anchoring Leaf #${LIVE_CHAIN56_DEPLOYMENT.liveE2E.leafIndex.toLocaleString()})</div>
            <div class="kv-v" style="word-break:break-all;">
              <a href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/tx/${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitHeadTx)}" target="_blank" rel="noopener noreferrer">${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.submitHeadTx)}</a>
              · NEAR TEE Invoice Signer <code>${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.payeeTeeEvm)}</code> · NEAR TEE Rating Signer <code>${esc(LIVE_CHAIN56_DEPLOYMENT.liveE2E.payerTeeEvm)}</code>
            </div>
          </div>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Security Verification &amp; Audit Scorecard</h2>
            <p class="card-desc">Every figure below links to a raw command output log committed in <code>reports/</code> and indexed in root <code>evidence.json</code>.</p>
          </div>
          <span class="pill pill--teal">${EVIDENCE_DATA.length} Verified Evidence Artifacts</span>
        </div>

        <div class="kpi-region">
          <div class="kpi-grid">
            <div class="kpi-card">
              <div class="kpi-label">Foundry + Official ERC-8004 Fork</div>
              <div class="kpi-value">84 + 6 PASS</div>
              <div class="kpi-sub">0 failed · retryMirror + Ed25519 order-2L · 2×2,048 invariant calls</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">SDK, Circuit, Relayer, Verify-Core, x402, MCP &amp; Web</div>
              <div class="kpi-value">168 + 18 + 11</div>
              <div class="kpi-sub">1,000-case fuzz (0 disagree) · 5,371 tampers rejected · offline bb.js ZK · CLI 7/7 &amp; Browser 6/7 Intel DCAP</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">C3 Mutation Testing</div>
              <div class="kpi-value">12 / 12 (100%)</div>
              <div class="kpi-sub">All 12 security &amp; invariant breaks killed · Slither 0 High / 0 real Medium</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Verifier Gas Optimization</div>
              <div class="kpi-value">745,973 gas</div>
              <div class="kpi-sub">3.47× less gas vs 2,589,684 default · single 17,108 B contract</div>
            </div>
          </div>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Verify in 30–60 Seconds (Zero-Clone CLI + 30s Judge Dashboard + Fork E2E)</h2>
            <p class="card-desc">Run the single-file verifier against BSC Mainnet + live NEAR TEE TLS SPKI &amp; Intel DCAP Root CA (7/7), open <a href="./judges.html">/judges.html</a>, or spin up the 29.6s local fork reproduction.</p>
          </div>
          <div class="btn-group">
            <button type="button" class="btn btn--primary" id="btn-copy-e2e">Copy Live CLI Command</button>
            <button type="button" class="btn" id="btn-copy-docker">Copy Local E2E Command</button>
          </div>
        </div>

        <div class="split-grid">
          <pre class="terminal-block"><code><span class="terminal-prompt">$</span> ${esc(CLI_VERIFY_CMD)}
# Decodes live BSC Mainnet tx 0x76bfa2... calldata, verifies Ed25519 + RFC 6962,
# calls C2 HonkVerifier.verify + ERC-8004 getSummary, and checks NEAR TDX + TLS SPKI + Intel DCAP (7/7)</code></pre>
          <pre class="terminal-block"><code><span class="terminal-prompt">$</span> ${esc(E2E_COMMAND)}
# Expected: E2E PASSED in ~29.6s | Optional relayer: ${esc(RELAYER_DOCKER_CMD)}</code></pre>
        </div>

        <div class="kv-item" style="margin-top:12px;">
          <div class="kv-k">Built by sidecoo — BNB Agent ID Ecosystem Context</div>
          <div class="kv-v" style="font-size:0.82rem;color:var(--ink-secondary);">
            Quietmark is built by <strong>sidecoo</strong> (<a href="https://sidecoo.com" target="_blank" rel="noopener noreferrer">sidecoo.com</a> · <a href="https://github.com/sidecoo/quietmark" target="_blank" rel="noopener noreferrer">github.com/sidecoo/quietmark</a>), ranked <strong>#3 in Binance Wallet's official Agent ID Pioneer Top 10</strong> (<a href="https://x.com/BinanceWallet/status/2133494766277157157" target="_blank" rel="noopener noreferrer">official announcement ↗</a>, ranked by on-chain Agent ID interactions). Quietmark addresses the structural payment-leakage bottleneck observed as BNB Agent ID &amp; ERC-8004 applications expand from free on-chain interactions into paid commercial agent services.
          </div>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Complete Evidence Ledger (evidence.json)</h2>
            <p class="card-desc">Machine-readable verification ledger. Every file reference exists in this repository.</p>
          </div>
          <div class="btn-group" id="ev-filters"></div>
        </div>

        <div class="table-wrapper" tabindex="0" role="region" aria-labelledby="ev-table-caption">
          <table class="data-table">
            <caption id="ev-table-caption">Quietmark Evidence Ledger (evidence.json)</caption>
            <thead>
              <tr>
                <th>Kind</th>
                <th>Chain</th>
                <th>Reference</th>
                <th>Verified Claim</th>
                <th>Timestamp (UTC)</th>
              </tr>
            </thead>
            <tbody id="ev-tbody"></tbody>
          </table>
        </div>
      </section>
    </div>
  `;

  const filtersEl = container.querySelector<HTMLElement>("#ev-filters")!;
  const tbodyEl = container.querySelector<HTMLElement>("#ev-tbody")!;
  const copyE2e = container.querySelector<HTMLButtonElement>("#btn-copy-e2e")!;
  const copyDocker = container.querySelector<HTMLButtonElement>("#btn-copy-docker")!;

  copyE2e.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(CLI_VERIFY_CMD);
      copyE2e.textContent = "Copied!";
      window.setTimeout(() => {
        copyE2e.textContent = "Copy Live CLI Command";
      }, 1500);
    } catch {
      copyE2e.textContent = CLI_VERIFY_CMD;
    }
  });

  copyDocker.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(E2E_COMMAND);
      copyDocker.textContent = "Copied!";
      window.setTimeout(() => {
        copyDocker.textContent = "Copy Local E2E Command";
      }, 1500);
    } catch {
      copyDocker.textContent = E2E_COMMAND;
    }
  });

  function badgeClass(kind: string): string {
    switch (kind) {
      case "test":
      case "proof":
        return "pill--teal";
      case "audit":
        return "pill--ice";
      case "tx":
      case "benchmark":
        return "pill--amber";
      default:
        return "";
    }
  }

  function render() {
    filtersEl.innerHTML = kinds
      .map((k) => {
        const count =
          k === "all" ? EVIDENCE_DATA.length : EVIDENCE_DATA.filter((e) => e.kind === k).length;
        return `<button type="button" class="btn ${activeKind === k ? "btn--active" : ""}" data-kind="${k}">${k.toUpperCase()} (${count})</button>`;
      })
      .join("");

    filtersEl.querySelectorAll<HTMLButtonElement>("[data-kind]").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeKind = btn.dataset.kind ?? "all";
        render();
      });
    });

    const rows =
      activeKind === "all"
        ? EVIDENCE_DATA
        : EVIDENCE_DATA.filter((e) => e.kind === activeKind);

    tbodyEl.innerHTML = rows
      .map(
        (e) => `
        <tr>
          <th><span class="pill ${badgeClass(e.kind)}">${esc(e.kind)}</span></th>
          <td data-label="Chain" class="mono">${esc(e.chain)}</td>
          <td data-label="Reference" class="mono" style="word-break:break-all;">${
            isSafeHttpUrl(e.ref)
              ? `<a href="${esc(e.ref)}" target="_blank" rel="noopener noreferrer">${esc(e.ref)}</a>`
              : esc(e.ref)
          }</td>
          <td data-label="Verified Claim" style="color:var(--ink-secondary);min-width:260px;">${esc(e.what)}</td>
          <td data-label="Timestamp" class="mono" style="white-space:nowrap;">${esc(e.at)}</td>
        </tr>`,
      )
      .join("");
  }

  render();
}
