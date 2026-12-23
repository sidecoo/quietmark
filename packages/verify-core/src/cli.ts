#!/usr/bin/env node
/**
 * Quietmark Single-File Independent Verifier CLI (dist/quietmark-verify.mjs)
 * Verifies live BSC Mainnet C1/C2/C3 + official ERC-8004 + NEAR Intel TDX + live TLS SPKI SHA-256,
 * or offline proof bundles with air-gapped @aztec-foundation/bb.js UltraHonk ZK verification.
 * Fail-closed: missing signer, missing witness signature, non-canonical contracts, or unchecked ZK never return PASS.
 */
import fs from "node:fs";
import tls from "node:tls";
import crypto from "node:crypto";
import type { Hex } from "viem";
import {
  DEFAULT_WITNESS_KEY,
  fetchBundleFromTxHash,
  fetchLiveOnChainPassport,
  fromHex,
  verifyBundleLiveOnChain,
  verifyBundleOffline,
  verifyLiveTdxAttestation,
  type QuietmarkProofBundle,
} from "./index.ts";
import { verifyUltraHonkOffline } from "./offline-zk.ts";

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
  node quietmark-verify.mjs --tx <0xSubmitTxHash> [--head-tx <0xSubmitHeadTxHash>] [--chain 56|97] [--allow-custom-contracts] [--json]
  node quietmark-verify.mjs --bundle <path/to/bundle.json> [--live] [--no-offline-zk] [--allow-custom-contracts] [--json]

Exit codes:
  0  PASS (all cryptographic checks verified, including UltraHonk ZK proof)
  1  FAIL (one or more checks invalid, tampered, missing signer/witness sig, or non-canonical contracts)
  2  PARTIAL (offline checks passed, but UltraHonk ZK proof was NOT_CHECKED; install @aztec-foundation/bb.js or pass --live)
`);
    process.exit(0);
  }

  const jsonOut = hasFlag("--json");
  const isLive = hasFlag("--live") || (!getArg("--bundle") && !getArg("--tx"));
  const noOfflineZk = hasFlag("--no-offline-zk");
  const allowCustomContracts = hasFlag("--allow-custom-contracts");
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
    const fetched = await fetchBundleFromTxHash({
      submitTxHash: submitTx,
      submitHeadTxHash: headTx,
      chainId,
      allowCustomContracts,
    });
    bundle = fetched.bundle;
    sourceLabel = `onchain-calldata:${submitTx} (via ${fetched.rpcHost})`;
  }

  const offline = await verifyBundleOffline(bundle, { allowCustomContracts });

  // Run air-gapped offline UltraHonk ZK verification via @aztec-foundation/bb.js when not running live C2 check
  if (!isLive && !noOfflineZk) {
    let proofBytes: Uint8Array | null = null;
    try {
      const parsed = fromHex(bundle.rating.proof);
      if (parsed.length === 9536) proofBytes = parsed;
    } catch {
      proofBytes = null;
    }
    if (proofBytes) {
      const zkRes = await verifyUltraHonkOffline(proofBytes, offline.recomputedPublicInputs);
      if (zkRes.available) {
        offline.checks.zkProof = {
          status: zkRes.verified ? "VALID" : "INVALID",
          detail: zkRes.verified
            ? `Noir UltraHonk pairing verified TRUE offline (${zkRes.mode}, ${zkRes.elapsedMs} ms) for 11 recomputed public inputs (tier T${bundle.rating.tier}).`
            : `Noir UltraHonk pairing REJECTED offline (${zkRes.mode}, ${zkRes.elapsedMs} ms) — proof or public inputs tampered!`,
          verifierMode: zkRes.mode,
          elapsedMs: zkRes.elapsedMs,
        };
      } else {
        offline.checks.zkProof = {
          status: "NOT_CHECKED",
          detail: `NOT CHECKED OFFLINE (${zkRes.reason}). Install @aztec-foundation/bb.js or pass --live to verify against BSC C2.`,
          verifierMode: "unavailable",
        };
      }
    } else {
      offline.checks.zkProof = {
        status: "INVALID",
        detail: "Invalid proof byte length (expected 9,536 bytes for ZK UltraHonk).",
        verifierMode: "length-check",
      };
    }
  } else if (!isLive && noOfflineZk) {
    offline.checks.zkProof = {
      status: "NOT_CHECKED",
      detail: "NOT CHECKED OFFLINE (--no-offline-zk set; pass --live or omit --no-offline-zk to verify ZK proof).",
      verifierMode: "skipped-by-flag",
    };
  }

  const liveAnchor = isLive
    ? await verifyBundleLiveOnChain(bundle, offline.recomputedPublicInputs, { allowCustomContracts })
    : null;
  if (liveAnchor) {
    offline.checks.zkProof = {
      status: liveAnchor.c2HonkVerifyOk ? "VERIFIED_LIVE" : "INVALID",
      detail: liveAnchor.c2HonkVerifyOk
        ? `Verified TRUE by live BSC C2 HonkVerifier (${bundle.contracts.c2HonkVerifier.slice(0, 10)}…) via ${liveAnchor.rpcHost} over 11 recomputed public inputs (tier T${bundle.rating.tier}).`
        : `REJECTED by live BSC C2 HonkVerifier (${bundle.contracts.c2HonkVerifier.slice(0, 10)}…) via ${liveAnchor.rpcHost}.`,
      verifierMode: "bsc-live-c2",
    };
  }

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

  // Strict fail-closed verdict calculation
  const witnessOk = offline.checks.witness.status === "VALID";
  const inclusionOk = offline.checks.inclusion.status === "VALID";
  const bindingsOk = offline.checks.bindingsAndEip712.status === "VALID";
  const zkStatus = offline.checks.zkProof.status;
  const zkVerified = zkStatus === "VALID" || zkStatus === "VERIFIED_LIVE";
  const zkUnchecked = zkStatus === "NOT_CHECKED";
  const liveOk = !liveAnchor || liveAnchor.allOk;
  const tdxOk = !tdxReport || tdxReport.passedCount >= 7;

  let verdict: string;
  let ok: boolean;
  let exitCode: number;

  if (!witnessOk || !inclusionOk || !bindingsOk || !liveOk || !tdxOk || (!zkUnchecked && !zkVerified)) {
    verdict = "FAIL";
    ok = false;
    exitCode = 1;
  } else if (zkUnchecked) {
    verdict = "PARTIAL";
    ok = false;
    exitCode = 2;
  } else if (allowCustomContracts || bundle.chainId !== 56) {
    verdict = isLive ? "PASS (NON-CANONICAL/TESTNET)" : "PASS (OFFLINE · NON-CANONICAL/TESTNET)";
    ok = true;
    exitCode = 0;
  } else {
    verdict = isLive ? "PASS" : "PASS (OFFLINE)";
    ok = true;
    exitCode = 0;
  }

  const summary = {
    ok,
    verdict,
    exitCode,
    source: sourceLabel,
    chainId: bundle.chainId,
    allowCustomContracts,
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
    console.log(
      "Agents        :",
      `Payer #${bundle.rating.a} -> Payee #${bundle.rating.b} · Tier T${bundle.rating.tier} · Score ${bundle.rating.rating}/100`,
    );
    console.log("Witness Sig   :", offline.checks.witness.status, "-", offline.checks.witness.detail);
    console.log("RFC 6962 Inc  :", offline.checks.inclusion.status, "-", offline.checks.inclusion.detail);
    console.log("R & EIP-712   :", offline.checks.bindingsAndEip712.status, "-", offline.checks.bindingsAndEip712.detail);
    console.log("ZK Proof      :", offline.checks.zkProof.status, "-", offline.checks.zkProof.detail);
    if (liveAnchor) {
      console.log("Live BSC C1-3 :", liveAnchor.allOk ? "VERIFIED LIVE" : "FAILED", "-", liveAnchor.detail);
    } else {
      console.log(
        "On-Chain Anch :",
        "OFFLINE_SUPPLIED - Run with --live to verify C1/C2/C3 state, ERC-8004 mirror, and on-chain signer authorization.",
      );
    }
    if (tdxReport) {
      console.log("NEAR Intel TDX:", tdxReport.scoreLabel, `(logSize=${tdxReport.liveLogSize}, appId=${tdxReport.appId})`);
      for (const c of tdxReport.checks) {
        console.log(`  [${c.status}] #${c.id} ${c.name}: ${c.detail}`);
      }
    }
    console.log("OVERALL       :", verdict);
  }
  process.exit(exitCode);
}

main().catch((err) => {
  console.error("VERIFY_ERROR:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
