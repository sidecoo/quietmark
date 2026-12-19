#!/usr/bin/env node
/**
 * Quietmark Single-File Independent Verifier CLI (dist/quietmark-verify.mjs)
 * Verifies live BSC Mainnet C1/C2/C3 + official ERC-8004 + NEAR Intel TDX + live TLS SPKI SHA-256.
 * Zero monorepo clone or Noir compiler required.
 */
import fs from "node:fs";
import tls from "node:tls";
import crypto from "node:crypto";
import type { Hex } from "viem";
import {
  DEFAULT_WITNESS_KEY,
  fetchBundleFromTxHash,
  fetchLiveOnChainPassport,
  verifyBundleLiveOnChain,
  verifyBundleOffline,
  verifyLiveTdxAttestation,
  type QuietmarkProofBundle,
} from "./index.ts";

// Canonical BSC Mainnet (Chain 56) demonstration transactions (deployed & verified 2026-12-19)
const DEFAULT_SUBMIT_TX =
  "0x76bfa242f20f3fee432f2ce774341143f4bfbdf924aefd575b8d752b3aec7e9c" as Hex;
const DEFAULT_HEAD_TX =
  "0x67ed8d850c764b251ce57f963c71801a820ad92fbf8a2ed19254de9a5c0a0843" as Hex;

function getArg(flag: string): string | null {
  const i = process.argv.indexOf(flag);
  if (i >= 0 && i + 1 < process.argv.length) return process.argv[i + 1]!;
  return null;
}

function hasFlag(flag: string): boolean {
  return process.argv.includes(flag);
}

/** Measures the live peer TLS SubjectPublicKeyInfo (SPKI) DER SHA-256 of api.agentsonintents.com:443. */
async function measureTlsSpkiSha256(host = "api.agentsonintents.com", port = 443): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: true }, () => {
      try {
        const cert = socket.getPeerCertificate(false);
        if (!cert || !cert.raw) {
          socket.end();
          reject(new Error("Empty peer TLS certificate"));
          return;
        }
        const x509 = new crypto.X509Certificate(cert.raw);
        const spkiDer = x509.publicKey.export({ type: "spki", format: "der" });
        const hash = crypto.createHash("sha256").update(spkiDer).digest("hex");
        socket.end();
        resolve(hash);
      } catch (err) {
        socket.end();
        reject(err);
      }
    });
    socket.setTimeout(12_000, () => {
      socket.destroy();
      reject(new Error("TLS SPKI probe timeout"));
    });
    socket.on("error", reject);
  });
}

async function main() {
  if (hasFlag("--help") || hasFlag("-h")) {
    console.log(`Quietmark Independent Verifier CLI (BSC Mainnet + NEAR Confidential Intents)

Usage:
  node quietmark-verify.mjs --live [--json]
  node quietmark-verify.mjs --tx <0xSubmitTxHash> [--head-tx <0xSubmitHeadTxHash>] [--chain 56|97] [--json]
  node quietmark-verify.mjs --bundle <path/to/bundle.json> [--live] [--json]
`);
    process.exit(0);
  }

  const jsonOut = hasFlag("--json");
  const isLive = hasFlag("--live") || (!getArg("--bundle") && !getArg("--tx"));
  const chainId = Number(getArg("--chain") ?? "56");
  const bundlePath = getArg("--bundle");
  const submitTx = (getArg("--tx") ?? DEFAULT_SUBMIT_TX) as Hex;
  const headTx = (getArg("--head-tx") ?? (getArg("--tx") ? undefined : DEFAULT_HEAD_TX)) as Hex | undefined;

  let bundle: QuietmarkProofBundle;
  let sourceLabel: string;

  if (bundlePath) {
    bundle = JSON.parse(fs.readFileSync(bundlePath, "utf8")) as QuietmarkProofBundle;
    sourceLabel = `local-file:${bundlePath}`;
  } else {
    const fetched = await fetchBundleFromTxHash({ submitTxHash: submitTx, submitHeadTxHash: headTx, chainId });
    bundle = fetched.bundle;
    sourceLabel = `onchain-calldata:${submitTx} (via ${fetched.rpcHost})`;
  }

  const offline = await verifyBundleOffline(bundle);
  const liveAnchor = isLive
    ? await verifyBundleLiveOnChain(bundle, offline.recomputedPublicInputs)
    : null;
  const passport = isLive
    ? await fetchLiveOnChainPassport({
        chainId: bundle.chainId,
        c1: bundle.contracts.c1WitnessedLogClient,
        c3: bundle.contracts.c3QuietmarkRatings,
        identity: bundle.contracts.erc8004Identity,
        reputation: bundle.contracts.erc8004Reputation,
        payeeAgentId: bundle.rating.b,
      })
    : null;

  let tdxReport = null;
  if (isLive) {
    const tlsSpki = await measureTlsSpkiSha256("api.agentsonintents.com", 443);
    tdxReport = await verifyLiveTdxAttestation({
      environment: "cli",
      c1WitnessKeyHex: passport?.c1.witnessKey ?? DEFAULT_WITNESS_KEY,
      observedTlsSpkiSha256: tlsSpki,
    });
  }

  const allPassed =
    offline.checks.inclusion.status === "VALID" &&
    offline.checks.bindingsAndEip712.status === "VALID" &&
    (offline.checks.witness.status === "VALID" || offline.checks.witness.status === "NOT_CHECKED") &&
    (!liveAnchor || liveAnchor.allOk) &&
    (!tdxReport || tdxReport.passedCount >= 6);

  const summary = {
    ok: allPassed,
    source: sourceLabel,
    chainId: bundle.chainId,
    contracts: bundle.contracts,
    rating: {
      a: bundle.rating.a,
      b: bundle.rating.b,
      tier: `T${bundle.rating.tier}`,
      rating: bundle.rating.rating,
      leafIndex: bundle.rating.leafIndex,
      headIndex: bundle.head.headIndex,
      recomputedR: offline.recomputedR,
      recoveredInvoiceSigner: offline.recoveredInvoiceSigner,
      recoveredRatingSigner: offline.recoveredRatingSigner,
    },
    offlineChecks: offline.checks,
    liveAnchor,
    erc8004Passport: passport?.payee ?? null,
    tdxAttestation: tdxReport,
  };

  if (jsonOut) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log("=== Quietmark Independent Verification Report ===");
    console.log("Source        :", sourceLabel);
    console.log("Chain / C3    :", `Chain ${bundle.chainId} · ${bundle.contracts.c3QuietmarkRatings}`);
    console.log("Agents        :", `Payer #${bundle.rating.a} -> Payee #${bundle.rating.b} · Tier T${bundle.rating.tier} · Score ${bundle.rating.rating}/100`);
    console.log("Witness Sig   :", offline.checks.witness.status, "-", offline.checks.witness.detail);
    console.log("RFC 6962 Inc  :", offline.checks.inclusion.status, "-", offline.checks.inclusion.detail);
    console.log("R & EIP-712   :", offline.checks.bindingsAndEip712.status, "-", offline.checks.bindingsAndEip712.detail);
    if (liveAnchor) {
      console.log("Live BSC C1-3 :", liveAnchor.allOk ? "VERIFIED LIVE" : "FAILED", "-", liveAnchor.detail);
    }
    if (tdxReport) {
      console.log("NEAR Intel TDX:", tdxReport.scoreLabel, `(logSize=${tdxReport.liveLogSize}, appId=${tdxReport.appId})`);
      for (const c of tdxReport.checks) {
        console.log(`  [${c.status}] #${c.id} ${c.name}: ${c.detail}`);
      }
    }
    console.log("OVERALL       :", allPassed ? "PASS" : "FAIL");
  }
  process.exit(allPassed ? 0 : 1);
}

main().catch((err) => {
  console.error("VERIFY_ERROR:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
