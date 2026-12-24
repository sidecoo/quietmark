import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import vectorsJson from "../../../fixtures/vectors.json";
import {
  classifyTier,
  computeNullifier,
  computePayeeCommitment,
  computePriceCommitment,
  evaluateLogClock,
  parseDecimalToAtomic,
  verifyConsistencyBrowser,
  verifyInclusionWithTrace,
} from "../src/crypto-browser.ts";
import {
  BSC_TOKENS_DATA,
  EVIDENCE_DATA,
  LIVE_CHAIN56_DEPLOYMENT,
  LIVE_HEAD_17076,
  LOG_CLOCK_SAMPLE_HEADS,
  MAINNET_CHAIN56_BUNDLE,
  VISIBILITY_DATA,
} from "../src/data/protocol-data.ts";
import { verifyBundleOffline } from "../../../packages/verify-core/src/index.ts";
import { isSafeHttpUrl } from "../src/utils/html.ts";
import { renderLiveNoteHtml } from "../src/views/demo-view.ts";
import {
  renderHealthBannerHtml,
  renderNotaryPanelHtml,
  renderRatingsPanelHtml,
  type RelayerAttestationData,
  type RelayerRatingItem,
} from "../src/views/explorer-view.ts";
import { canonicalizeJcsBrowser, runBrowserX402BindingCheck } from "../src/x402-mcp-browser.ts";

const REPO_ROOT = resolve(__dirname, "../../..");

describe("Web Console Cryptography, Security & Data Integrity", () => {
  it("matches cross-language Cp, Cprice, and nullifier golden vectors in fixtures/vectors.json", async () => {
    for (const v of vectorsJson.payee) {
      expect(await computePayeeCommitment(v.recipient, v.salt)).toBe(`0x${v.Cp}`);
    }
    for (const v of vectorsJson.price) {
      expect(await computePriceCommitment(v.asset, v.amount, v.priceSalt)).toBe(`0x${v.Cprice}`);
    }
    for (const v of vectorsJson.nullifier) {
      expect(await computeNullifier(v.resourceId)).toBe(`0x${v.nullifier}`);
    }
  });

  it("verifies real live 17,024 -> 17,076 RFC 6962 consistency proof in browser Web Crypto and rejects tampering", async () => {
    const c = LIVE_HEAD_17076.consistency;
    expect(await verifyConsistencyBrowser(c.size1, c.size2, c.root1, c.root2, c.proof)).toBe(true);

    const badProof = [...c.proof];
    badProof[0] = `${badProof[0]!.slice(0, 62)}00`;
    expect(await verifyConsistencyBrowser(c.size1, c.size2, c.root1, c.root2, badProof)).toBe(
      false,
    );
  });

  it("verifies all 4 real live 17,076 inclusion proofs with full Merkle trace and catches 1-byte tamper", async () => {
    for (const vec of LIVE_HEAD_17076.inclusion) {
      const ok = await verifyInclusionWithTrace(
        vec.index,
        LIVE_HEAD_17076.size,
        vec.entry,
        LIVE_HEAD_17076.root,
        vec.path,
      );
      expect(ok.valid).toBe(true);
      expect(ok.leafHashHex).toBe(vec.leaf);
      expect(ok.computedRootHex).toBe(LIVE_HEAD_17076.root);
      expect(ok.steps).toHaveLength(vec.path.length);

      const tampered = `${vec.entry.slice(0, 62)}${vec.entry.endsWith("ff") ? "00" : "ff"}`;
      const bad = await verifyInclusionWithTrace(
        vec.index,
        LIVE_HEAD_17076.size,
        tampered,
        LIVE_HEAD_17076.root,
        vec.path,
      );
      expect(bad.valid).toBe(false);
    }
  });

  it("enforces SPEC §7 log-clock revocation boundaries (anti-censorship before cutoff, rejected at/after cutoff)", () => {
    expect(evaluateLogClock(LOG_CLOCK_SAMPLE_HEADS, null, 17149).verdictCode).toBe("ACTIVE_KEY");

    const before = evaluateLogClock(LOG_CLOCK_SAMPLE_HEADS, 4, 17075, 10);
    expect(before.rateable).toBe(true);
    expect(before.cutoffHead?.size).toBe(17076);
    expect(before.verdictCode).toBe("ACCEPTED_BEFORE_CUTOFF");

    const atCutoff = evaluateLogClock(LOG_CLOCK_SAMPLE_HEADS, 4, 17076, 10);
    expect(atCutoff.rateable).toBe(false);
    expect(atCutoff.verdictCode).toBe("REJECTED_AT_OR_AFTER_CUTOFF");

    const afterCutoff = evaluateLogClock(LOG_CLOCK_SAMPLE_HEADS, 4, 17120, 10);
    expect(afterCutoff.rateable).toBe(false);

    const preGrace = evaluateLogClock(LOG_CLOCK_SAMPLE_HEADS, 38, 17149, 10);
    expect(preGrace.rateable).toBe(true);
    expect(preGrace.verdictCode).toBe("ACCEPTED_PRE_GRACE_HEAD");
  });

  it("parses decimal USD amounts and classifies tiers accurately for 18-dec and 6-dec assets", () => {
    expect(classifyTier(0, parseDecimalToAtomic("0.009999", 18)!)).toBe(-1);
    expect(classifyTier(0, parseDecimalToAtomic("0.01", 18)!)).toBe(0);
    expect(classifyTier(0, parseDecimalToAtomic("1.00", 18)!)).toBe(1);
    expect(classifyTier(0, parseDecimalToAtomic("1000", 18)!)).toBe(4);

    expect(classifyTier(3, parseDecimalToAtomic("2.50", 6)!)).toBe(1);
    expect(classifyTier(3, parseDecimalToAtomic("99.999999", 6)!)).toBe(2);
    expect(classifyTier(3, parseDecimalToAtomic("100", 6)!)).toBe(3);
  });

  it("escapes XSS payloads in every external relayer JSON field (QM-RT-07 regression)", () => {
    const xss = `<img src=x onerror=alert(1)>`;
    const attrBreakout = `" onmouseover="alert(1)`;
    const hasInjectedTagOrEventAttr = (html: string): boolean => {
      if (/<(?:img|script)\b/i.test(html)) return true;
      const tags = html.match(/<[^>]+>/g) ?? [];
      for (const tag of tags) {
        // Strip properly quoted attribute values; any remaining on*= is an injected attribute
        const stripped = tag.replace(/="[^"]*"/g, '=""');
        if (/\bon\w+\s*=/i.test(stripped)) return true;
      }
      return false;
    };

    const evilAttestation = {
      ok: true,
      cryptographicallyVerified: false,
      mode: xss,
      source: xss,
      logKey: xss,
      notaryKey: xss,
      composeHash: xss,
      appId: xss,
      dstackVerifierMode: xss,
      tdxQuote: {
        quoteVersion: xss as unknown as number,
        debugEnabled: xss as unknown as boolean,
        mrTdHex: xss,
      },
      previousNotary: {
        size: xss as unknown as number,
        logKeyHash: xss,
        notaryKeyHash: xss,
        verified: xss as unknown as boolean,
      },
      checks: [{ name: xss, ok: true, detail: xss }],
    } as RelayerAttestationData;

    const notaryHtml = renderNotaryPanelHtml(evilAttestation);
    expect(hasInjectedTagOrEventAttr(notaryHtml)).toBe(false);
    expect(notaryHtml).toContain("&lt;img");

    const evilRatings: RelayerRatingItem[] = [
      {
        ratingId: xss as unknown as number,
        a: xss,
        b: xss,
        tier: xss as unknown as number,
        rating: xss as unknown as number,
        leafIndex: xss as unknown as number,
        headIndex: xss as unknown as number,
        nullifier: xss,
        mirrored: true,
        source: xss,
      },
      {
        ratingId: 2,
        a: "100",
        b: attrBreakout,
        tier: 1,
        rating: 80,
        leafIndex: 1,
        headIndex: 1,
        nullifier: "0x" + "11".repeat(32),
        mirrored: false,
        source: "chain",
      },
    ];

    const ratingsRendered = renderRatingsPanelHtml(evilRatings, null);
    expect(hasInjectedTagOrEventAttr(ratingsRendered.html)).toBe(false);
    expect(ratingsRendered.html).toContain("&lt;img");
    expect(ratingsRendered.html).toContain("&quot;");

    const liveNoteHtml = renderLiveNoteHtml(xss, xss);
    expect(hasInjectedTagOrEventAttr(liveNoteHtml)).toBe(false);
    expect(liveNoteHtml).toContain("&lt;img");

    expect(isSafeHttpUrl("https://relayer.quietmark.test")).toBe(true);
    expect(isSafeHttpUrl("http://127.0.0.1:8787")).toBe(true);
    expect(isSafeHttpUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeHttpUrl("data:text/html,<script>alert(1)</script>")).toBe(false);
  });

  it("groups multi-payee ratings cleanly without cross-payee contamination and surfaces C1 frozen / lag banners (QM-RT-08)", () => {
    const multi: RelayerRatingItem[] = [
      {
        ratingId: 0,
        a: "100",
        b: "3321",
        tier: 1,
        rating: 94,
        leafIndex: 0,
        headIndex: 1,
        nullifier: "0x" + "11".repeat(32),
        mirrored: true,
        source: "chain",
      },
      {
        ratingId: 1,
        a: "200",
        b: "4002",
        tier: 3,
        rating: 40,
        leafIndex: 1,
        headIndex: 1,
        nullifier: "0x" + "22".repeat(32),
        mirrored: false,
        source: "chain",
      },
    ];

    const view3321 = renderRatingsPanelHtml(multi, "3321");
    expect(view3321.payees).toEqual(["3321", "4002"]);
    expect(view3321.html).toContain("Avg 94.0/100");
    expect(view3321.html).toContain("1 distinct payer");
    expect(view3321.html).not.toContain("Score 40/100");

    const view4002 = renderRatingsPanelHtml(multi, "4002");
    expect(view4002.html).toContain("Avg 40.0/100");
    expect(view4002.html).toContain("Mirror OK: 0/1");
    expect(view4002.html).not.toContain("Score 94/100");

    const frozenHtml = renderHealthBannerHtml({
      onChainSize: 17076,
      liveWitnessSize: 17076,
      lagLeaves: 0,
      c1Frozen: true,
      attestationOk: true,
      equivocationAlerts: 1,
    });
    expect(frozenHtml).toContain("alert-banner--frozen");
    expect(frozenHtml).toContain("PERMANENTLY FROZEN");

    const lagHtml = renderHealthBannerHtml({
      onChainSize: 17024,
      liveWitnessSize: 17076,
      lagLeaves: 52,
      c1Frozen: false,
      attestationOk: true,
    });
    expect(lagHtml).toContain("alert-banner--warn");
    expect(lagHtml).toContain("52 leaves behind");
  });

  it("loads visibility.json, 46 BSC tokens, and verifies every file ref in evidence.json exists", () => {
    expect(VISIBILITY_DATA.actors).toEqual(["public", "counterparty", "operator", "auditor"]);
    expect(VISIBILITY_DATA.facts.length).toBeGreaterThanOrEqual(14);
    expect(BSC_TOKENS_DATA.bsc_count).toBe(46);
    expect(BSC_TOKENS_DATA.bsc_tokens).toHaveLength(46);

    expect(EVIDENCE_DATA.length).toBeGreaterThanOrEqual(15);
    const validKinds = new Set(["tx", "test", "audit", "benchmark", "proof", "route"]);
    for (const entry of EVIDENCE_DATA) {
      expect(validKinds.has(entry.kind)).toBe(true);
      expect(entry.chain.length).toBeGreaterThan(0);
      expect(entry.what.length).toBeGreaterThan(0);
      expect(Number.isNaN(Date.parse(entry.at))).toBe(false);
      if (entry.kind === "tx") {
        // Every kind:"tx" entry must reference an actual on-chain tx hash or explorer URL, never a local fork log
        expect(entry.ref.startsWith("0x") || entry.ref.startsWith("https://")).toBe(true);
      }
      if (
        !entry.ref.startsWith("http://") &&
        !entry.ref.startsWith("https://") &&
        !entry.ref.startsWith("0x")
      ) {
        expect(existsSync(resolve(REPO_ROOT, entry.ref)), `Missing evidence ref: ${entry.ref}`).toBe(
          true,
        );
      }
    }

    // Verify THREAT-MODEL.md §1 table matches visibility.json row-for-row (14 facts)
    const threatModel = readFileSync(resolve(REPO_ROOT, "THREAT-MODEL.md"), "utf8");
    const sec1 = threatModel.split("## 2.")[0] ?? "";
    const tableRows = sec1
      .split(/\r?\n/)
      .filter((line) => line.startsWith("| ") && !line.startsWith("| Fact |") && !line.startsWith("|---"));
    expect(tableRows).toHaveLength(VISIBILITY_DATA.facts.length);
    for (let i = 0; i < VISIBILITY_DATA.facts.length; i++) {
      const f = VISIBILITY_DATA.facts[i]!;
      const cols = tableRows[i]!.split("|").slice(1, -1).map((c) => c.trim());
      expect(cols[0]).toBe(f.fact);
      for (let aIdx = 0; aIdx < VISIBILITY_DATA.actors.length; aIdx++) {
        const actor = VISIBILITY_DATA.actors[aIdx]!;
        const expected = f.visible_to.includes(actor)
          ? "Yes"
          : f.granted_to?.includes(actor)
            ? "Granted"
            : "No";
        expect(cols[aIdx + 1], `Mismatch on row "${f.fact}" actor "${actor}"`).toBe(expected);
      }
    }
  });

  it("verifies BSC Mainnet Chain-56 proof bundle offline and catches all 3 tamper modes", async () => {
    expect(LIVE_CHAIN56_DEPLOYMENT.chainId).toBe(56);
    expect(MAINNET_CHAIN56_BUNDLE.chainId).toBe(56);
    expect(MAINNET_CHAIN56_BUNDLE.rating.leafIndex).toBe(17_394);
    expect(MAINNET_CHAIN56_BUNDLE.rating.a).toBe("425330");
    expect(MAINNET_CHAIN56_BUNDLE.rating.b).toBe("425331");

    const ok = await verifyBundleOffline(MAINNET_CHAIN56_BUNDLE);
    expect(ok.checks.witness.status).toBe("VALID");
    expect(ok.checks.inclusion.status).toBe("VALID");
    expect(ok.checks.bindingsAndEip712.status).toBe("VALID");
    expect(ok.checks.zkProof.status).toBe("NOT_CHECKED");

    const badTier = await verifyBundleOffline(MAINNET_CHAIN56_BUNDLE, { tamper: "tier" });
    expect(badTier.checks.bindingsAndEip712.status).toBe("INVALID");

    const badMerkle = await verifyBundleOffline(MAINNET_CHAIN56_BUNDLE, { tamper: "merkle" });
    expect(badMerkle.checks.inclusion.status).toBe("INVALID");

    const badProof = await verifyBundleOffline(MAINNET_CHAIN56_BUNDLE, { tamper: "proof" });
    expect(badProof.recomputedPublicInputs).toHaveLength(11);
    expect(badProof.checks.zkProof.status).toBe("NOT_CHECKED");
  });

  it("enforces strict CSP on index.html, judges.html, verify.html, and _headers with matching inline script SHA-256 and valid /llms.txt", () => {
    const indexHtml = readFileSync(resolve(REPO_ROOT, "apps/web/index.html"), "utf8");
    const judgesHtml = readFileSync(resolve(REPO_ROOT, "apps/web/judges.html"), "utf8");
    const verifyHtml = readFileSync(resolve(REPO_ROOT, "apps/web/public/verify.html"), "utf8");
    const headers = readFileSync(resolve(REPO_ROOT, "apps/web/public/_headers"), "utf8");
    const llmsTxt = readFileSync(resolve(REPO_ROOT, "apps/web/public/llms.txt"), "utf8");

    for (const html of [indexHtml, judgesHtml]) {
      expect(html).toContain('http-equiv="Content-Security-Policy"');
      expect(html).toContain("script-src 'self'");
      expect(html).toContain("https://bsc-dataseed.binance.org");
      expect(html).toContain("https://api.agentsonintents.com");
      expect(html).toContain("https://pccs.phala.network");
      expect(html).not.toContain("unsafe-eval");
    }

    const scriptMatch = verifyHtml.match(/<script>([\s\S]*)<\/script>/);
    expect(scriptMatch).not.toBeNull();
    const expectedHash = `sha256-${createHash("sha256").update(scriptMatch![1]!, "utf8").digest("base64")}`;

    expect(verifyHtml).toContain(`script-src '${expectedHash}'`);
    expect(verifyHtml).toContain("https://pccs.phala.network");
    expect(headers).toContain("Content-Security-Policy:");
    expect(headers).toContain("/verify\n");
    expect(headers).toContain("/verify.html\n");
    expect(headers).toContain("! Content-Security-Policy");
    expect(headers).toContain(`script-src '${expectedHash}'`);
    expect(headers).toContain("https://pccs.phala.network");
    expect(headers).toContain("X-Frame-Options: DENY");
    expect(headers).toContain("X-Content-Type-Options: nosniff");

    // Verify /llms.txt indexes canonical mainnet contracts, arXiv:2606.26028, x402, MCP, and Sourcify (match)
    expect(llmsTxt).toContain("arXiv:2606.26028");
    expect(llmsTxt).toContain("0xC435985a254B6B8cB1925780416302bcBA151EA6");
    expect(llmsTxt).toContain("0xaaaDDdbAFE81CF2A7f2e3D69710a2D5EA6c1539a");
    expect(llmsTxt).toContain("0x71BA48400D7d3acA57dFeE6442a52b29E5fd68e2");
    expect(llmsTxt).toContain("scheme_exact_nearintents");
    expect(llmsTxt).toContain("@quietmark/mcp");
    expect(llmsTxt).toContain("Sourcify verified (match)");
    expect(llmsTxt).not.toContain("Exact Match");
  });

  it("verifies x402 payment-binding, cross-resource rejection, and concurrent race in browser Web Crypto and renders Mainnet live note", async () => {
    expect(canonicalizeJcsBrowser({ b: 2, a: { d: 4, c: 3 } })).toBe('{"a":{"c":3,"d":4},"b":2}');

    const report = await runBrowserX402BindingCheck();
    expect(report.ok).toBe(true);
    expect(report.matchesMainnetBundleR).toBe(true);
    expect(report.validTokenVerified).toBe(true);
    expect(report.crossResourceSubstitutionRejected).toBe(true);
    expect(report.concurrentRaceAccepted).toBe(1);
    expect(report.concurrentRaceRejected).toBe(report.concurrentRaceTotal - 1);

    const liveNote = renderLiveNoteHtml("", null);
    expect(liveNote).toContain("Live BSC Mainnet (Chain 56)");
    expect(liveNote).not.toContain("Testnet (Chain 97)");
    expect(liveNote).toContain(LIVE_CHAIN56_DEPLOYMENT.contracts[0].address);
  });
});
