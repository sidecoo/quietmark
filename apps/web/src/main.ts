import "./styles.css";
import type { Hex } from "viem";
import { fetchLiveOnChainPassport } from "../../../packages/verify-core/src/index.ts";
import { LEAK_METRICS, LIVE_CHAIN56_DEPLOYMENT } from "./data/protocol-data.ts";
import { esc, isSafeHttpUrl, safeFiniteNumber } from "./utils/html.ts";
import { renderDemoView } from "./views/demo-view.ts";
import { renderExplorerView, type RelayerLiveBundle } from "./views/explorer-view.ts";
import { renderEvidenceView } from "./views/evidence-view.ts";
import { renderVerifyView } from "./views/verify-view.ts";
import { renderVisibilityView } from "./views/visibility-view.ts";

interface TabDef {
  readonly id: string;
  readonly panelId: string;
  readonly label: string;
}

const TABS: readonly TabDef[] = [
  { id: "tab-verify", panelId: "panel-verify", label: "01 · Verify & Tamper" },
  { id: "tab-flow", panelId: "panel-flow", label: "02 · How It Works & Competitor View" },
  { id: "tab-explorer", panelId: "panel-explorer", label: "03 · Live Explorer & TEE" },
  { id: "tab-evidence", panelId: "panel-evidence", label: "04 · Evidence & Audits" },
];

function bootstrap() {
  const root = document.querySelector<HTMLElement>("#app");
  if (!root) return;

  root.innerHTML = `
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
                Quietmark
                <span class="pill pill--teal">v3.0</span>
              </h1>
              <p class="brand-sub">Confidential ERC-8004 Agent Commerce &amp; Zero-Knowledge Reputation on BNB Chain</p>
            </div>
          </div>
          <div class="telemetry-strip">
            <span class="pill pill--amber" id="masthead-log-pill"><span class="dot"></span>Connecting to BSC Mainnet RPC…</span>
            <a
              class="pill pill--teal"
              href="./judges.html"
            >30s Judge Verification ↗</a>
            <a
              class="pill pill--link"
              href="${LIVE_CHAIN56_DEPLOYMENT.explorerBase}/address/${LIVE_CHAIN56_DEPLOYMENT.contracts[2].address}"
              target="_blank"
              rel="noopener noreferrer"
            >BSC Mainnet Live (Chain 56) ↗</a>
            <a
              class="pill pill--link"
              href="./verify.html"
              target="_blank"
              rel="noopener noreferrer"
            >Offline Verifier ↗</a>
            <a
              class="pill pill--link"
              href="./llms.txt"
              target="_blank"
              rel="noopener noreferrer"
            >/llms.txt ↗</a>
            <a
              class="pill pill--link"
              href="https://github.com/sidecoo/quietmark"
              target="_blank"
              rel="noopener noreferrer"
            >GitHub Repo ↗</a>
          </div>
        </div>

        <p class="masthead-pitch">
          <strong>Solving both halves of the ERC-8004 trust deadlock (<a href="https://arxiv.org/abs/2606.26028" target="_blank" rel="noopener noreferrer">arXiv:2606.26028</a> + our 99.8% BSC leak baseline).</strong>
          Unbacked ERC-8004 reviews on BSC are 59.2% Sybil (77.9% zeroed after filtering), yet public on-chain payments expose prices and client lists for 99.8% of agents. Quietmark settles via <strong>x402 <code>scheme_exact_nearintents</code> + NEAR Confidential Balances</strong> (verified via <code>@phala/dcap-qvl</code> Intel TDX Root CA) and proves payment in local <strong>Noir UltraHonk</strong> — publishing only <strong>tier ≥ T</strong> and rating to BSC Mainnet &amp; official ERC-8004.
        </p>

        <div class="kpi-region">
          <div class="kpi-grid">
            ${LEAK_METRICS.map(
              (m) => `
              <div class="kpi-card">
                <div class="kpi-label">${esc(m.label)}</div>
                <div class="kpi-value">${esc(m.value)}</div>
                <div class="kpi-sub">${esc(m.sub)}</div>
              </div>`,
            ).join("")}
          </div>
        </div>
      </header>

      <div class="tabs-bar-wrap">
        <div class="tablist" role="tablist" aria-label="Quietmark Audit Console Sections">
          ${TABS.map(
            (t, idx) => `
            <button
              type="button"
              role="tab"
              id="${t.id}"
              aria-selected="${idx === 0 ? "true" : "false"}"
              tabindex="${idx === 0 ? "0" : "-1"}"
            >${esc(t.label)}</button>`,
          ).join("")}
        </div>
        <form class="relayer-connector" id="relayer-form">
          <input
            class="relayer-input"
            id="relayer-url-input"
            type="url"
            placeholder="Optional Relayer URL (e.g. http://127.0.0.1:8787)"
            aria-label="Optional Relayer REST API URL"
          />
          <button type="submit" class="btn btn--primary" id="btn-sync-relayer">Sync Relayer</button>
        </form>
      </div>

      <main>
        <div role="tabpanel" id="panel-verify" aria-labelledby="tab-verify"></div>
        <div role="tabpanel" id="panel-flow" aria-labelledby="tab-flow" hidden="until-found">
          <div id="flow-visibility-slot" style="margin-bottom:20px;"></div>
          <div id="flow-demo-slot"></div>
        </div>
        <div role="tabpanel" id="panel-explorer" aria-labelledby="tab-explorer" hidden="until-found"></div>
        <div role="tabpanel" id="panel-evidence" aria-labelledby="tab-evidence" hidden="until-found"></div>
      </main>

      <footer class="site-footer">
        <span>Quietmark · BNB Chain Privacy Hackathon (NEAR Intents Track) · Zero External CDN · MIT License</span>
        <span class="footer-links">
          <a href="https://github.com/sidecoo/quietmark" target="_blank" rel="noopener noreferrer">GitHub Repository</a>
          ·
          <a href="./judges.html">30s Judge Verification</a>
          ·
          <a href="./verify.html" target="_blank" rel="noopener noreferrer">Offline Verifier</a>
          ·
          <a href="./llms.txt" target="_blank" rel="noopener noreferrer">/llms.txt</a>
          ·
          <a href="https://youtu.be/4C746y_iOOA" target="_blank" rel="noopener noreferrer">Demo Video</a>
          ·
          <a href="https://github.com/sidecoo/quietmark/blob/main/THREAT-MODEL.md" target="_blank" rel="noopener noreferrer">Threat Model</a>
          ·
          <a href="https://github.com/sidecoo/quietmark/blob/main/docs/REDTEAM-REPORT.md" target="_blank" rel="noopener noreferrer">Security Review</a>
          ·
          <a href="https://quietmark.sidecoo.com" target="_blank" rel="noopener noreferrer">quietmark.sidecoo.com</a>
        </span>
      </footer>
    </div>
  `;

  const relayerInput = root.querySelector<HTMLInputElement>("#relayer-url-input")!;
  const relayerForm = root.querySelector<HTMLFormElement>("#relayer-form")!;
  const syncBtn = root.querySelector<HTMLButtonElement>("#btn-sync-relayer")!;

  renderVerifyView(root.querySelector<HTMLElement>("#panel-verify")!);
  renderVisibilityView(root.querySelector<HTMLElement>("#flow-visibility-slot")!);
  const demoCtrl = renderDemoView(
    root.querySelector<HTMLElement>("#flow-demo-slot")!,
    () => relayerInput.value.trim(),
  );
  const explorerCtrl = renderExplorerView(root.querySelector<HTMLElement>("#panel-explorer")!);
  renderEvidenceView(root.querySelector<HTMLElement>("#panel-evidence")!);

  // Accessible tab state management (selection follows focus, arrow keys, beforematch sync)
  const tabButtons = Array.from(root.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
  const tabPanels = TABS.map((t) => root.querySelector<HTMLElement>(`#${t.panelId}`)!);

  function activateTab(index: number, focusTab = false) {
    tabButtons.forEach((btn, i) => {
      const selected = i === index;
      btn.setAttribute("aria-selected", selected ? "true" : "false");
      btn.tabIndex = selected ? 0 : -1;
      if (selected) {
        btn.scrollIntoView({ block: "nearest", inline: "nearest" });
        if (focusTab) btn.focus();
      }
    });
    tabPanels.forEach((panel, i) => {
      if (i === index) {
        panel.removeAttribute("hidden");
      } else {
        panel.setAttribute("hidden", "until-found");
      }
    });
  }

  tabButtons.forEach((btn, i) => {
    btn.addEventListener("click", () => activateTab(i, false));
    btn.addEventListener("keydown", (ev) => {
      let next = i;
      if (ev.key === "ArrowRight") next = (i + 1) % tabButtons.length;
      else if (ev.key === "ArrowLeft") next = (i - 1 + tabButtons.length) % tabButtons.length;
      else if (ev.key === "Home") next = 0;
      else if (ev.key === "End") next = tabButtons.length - 1;
      else return;
      ev.preventDefault();
      activateTab(next, true);
    });
  });

  // Sync tab selection when browser Find-in-Page matches text inside a hidden=until-found panel
  tabPanels.forEach((panel, i) => {
    panel.addEventListener("beforematch", () => activateTab(i, false));
  });

  // Real BSC Mainnet RPC probe on load (honestly degrades to SNAPSHOT on RPC failure — never fakes Live)
  const mastheadLogPill = root.querySelector<HTMLElement>("#masthead-log-pill")!;
  void fetchLiveOnChainPassport({
    chainId: LIVE_CHAIN56_DEPLOYMENT.chainId,
    c1: LIVE_CHAIN56_DEPLOYMENT.contracts[0].address as Hex,
    c3: LIVE_CHAIN56_DEPLOYMENT.contracts[2].address as Hex,
    identity: LIVE_CHAIN56_DEPLOYMENT.officialErc8004.identity as Hex,
    reputation: LIVE_CHAIN56_DEPLOYMENT.officialErc8004.reputation as Hex,
  })
    .then((passport) => {
      if (passport.c1.frozen) {
        mastheadLogPill.className = "pill pill--crimson";
        mastheadLogPill.innerHTML = `<span class="dot"></span>BSC Mainnet C1 FROZEN · ${esc(passport.c1.latestSize.toLocaleString())} Leaves`;
      } else {
        mastheadLogPill.className = "pill pill--teal";
        mastheadLogPill.innerHTML = `<span class="dot"></span>BSC Mainnet Live · C1 ${esc(passport.c1.latestSize.toLocaleString())} Leaves · ${esc(passport.c3.ratingCount)} Rating (${esc(passport.rpcHost)})`;
      }
    })
    .catch(() => {
      mastheadLogPill.className = "pill pill--amber";
      mastheadLogPill.innerHTML = `<span class="dot"></span>SNAPSHOT · 2026-12-19 (RPC Offline)`;
    });

  // Optional live Relayer REST sync (http/https only, zero API keys, read-only GET endpoints)
  relayerForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const base = relayerInput.value.trim().replace(/\/+$/, "");
    if (!base) return;
    if (!isSafeHttpUrl(base)) {
      demoCtrl.updateRelayerInfo("Rejected URL (http/https only)", null);
      syncBtn.textContent = "Invalid URL";
      return;
    }
    syncBtn.textContent = "Syncing…";
    try {
      const [hRes, aRes, rRes] = await Promise.all([
        fetch(`${base}/health`),
        fetch(`${base}/attestation`),
        fetch(`${base}/ratings`),
      ]);
      const bundle: RelayerLiveBundle = {};
      if (hRes.ok || hRes.status === 503) {
        try {
          bundle.health = await hRes.json();
        } catch {
          // ignore malformed health body
        }
      }
      if (aRes.ok) bundle.attestation = await aRes.json();
      if (rRes.ok) bundle.ratings = await rRes.json();

      explorerCtrl.applyLiveRelayerData(bundle);
      if (bundle.health) {
        const size = safeFiniteNumber(bundle.health.onChainSize, 0);
        const lag = bundle.health.lagLeaves === null ? 0 : safeFiniteNumber(bundle.health.lagLeaves, 0);
        if (bundle.health.c1Frozen === true) {
          mastheadLogPill.className = "pill pill--crimson";
          mastheadLogPill.innerHTML = `<span class="dot"></span>C1 FROZEN · size ${esc(size)}`;
        } else if (lag > 0) {
          mastheadLogPill.className = "pill pill--amber";
          mastheadLogPill.innerHTML = `<span class="dot"></span>C1 Lag: ${esc(lag)} leaves (size ${esc(size)})`;
        } else {
          mastheadLogPill.className = "pill pill--teal";
          mastheadLogPill.innerHTML = `<span class="dot"></span>Live C1 Synced: ${esc(size)} Leaves`;
        }
      }
      demoCtrl.updateRelayerInfo(
        bundle.health
          ? `Connected (onChainSize=${safeFiniteNumber(bundle.health.onChainSize, 0)}, lag=${bundle.health.lagLeaves ?? 0}, frozen=${Boolean(bundle.health.c1Frozen)})`
          : "Connected",
        bundle.ratings?.totalCount ?? null,
      );
      syncBtn.textContent = "Synced ✓";
    } catch {
      demoCtrl.updateRelayerInfo("Unreachable (using static snapshot)", null);
      syncBtn.textContent = "Retry Sync";
    }
  });
}

bootstrap();
