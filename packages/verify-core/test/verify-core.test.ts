import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  applyTamper,
  CANONICAL_MAINNET_CONTRACTS,
  extractTdxQuote,
  fromHex,
  matchesCanonicalContracts,
  packReceiptPublicInputs,
  recomputeReference,
  verifyBundleOffline,
  verifyTdxQuoteDcap,
  type QuietmarkProofBundle,
} from "../src/index.ts";
import { dcap } from "../src/dcap.ts";
import { verifyUltraHonkOffline } from "../src/offline-zk.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "../../..");
const bundlePath = path.join(rootDir, "packages/verify-core/fixtures/mainnet-chain56-bundle.json");
const liveBundle: QuietmarkProofBundle = JSON.parse(fs.readFileSync(bundlePath, "utf8"));

test("verifyBundleOffline validates live BSC Mainnet Chain-56 bundle (witness + inclusion + R + EIP-712 TEE signers + canonical contracts)", async () => {
  const report = await verifyBundleOffline(liveBundle);
  assert.equal(report.checks.witness.status, "VALID", report.checks.witness.detail);
  assert.equal(report.checks.inclusion.status, "VALID", report.checks.inclusion.detail);
  assert.equal(report.checks.bindingsAndEip712.status, "VALID", report.checks.bindingsAndEip712.detail);
  assert.equal(report.checks.zkProof.status, "NOT_CHECKED");
  assert.equal(report.checks.anchor.status, "OFFLINE_SUPPLIED");
  assert.equal(report.recomputedR.toLowerCase(), liveBundle.rating.R?.toLowerCase());
  assert.equal(report.recomputedPublicInputs.length, 11);
  assert.deepEqual(report.recomputedPublicInputs, liveBundle.rating.publicInputs);
  assert.equal(
    report.recoveredInvoiceSigner?.toLowerCase(),
    liveBundle.rating.invoiceSignerTeeEvm?.toLowerCase(),
  );
  assert.equal(
    report.recoveredRatingSigner?.toLowerCase(),
    liveBundle.rating.ratingSignerTeeEvm?.toLowerCase(),
  );
});

test("Offline bb.js UltraHonk ZK verification passes valid Mainnet proof and rejects 1-byte tampered proof & escalated tier", async () => {
  const validReport = await verifyBundleOffline(liveBundle, {
    verifyZkFn: async (proofBytes, publicInputs) => {
      const res = await verifyUltraHonkOffline(proofBytes, publicInputs);
      assert.equal(res.available, true, "Expected @aztec-foundation/bb.js to be installed in workspace");
      return { verified: res.verified, elapsedMs: res.elapsedMs, mode: res.mode };
    },
  });
  assert.equal(validReport.checks.zkProof.status, "VALID", validReport.checks.zkProof.detail);

  // 1. 1-byte proof flip is rejected by real bb.js UltraHonk verifier
  const tamperedProofReport = await verifyBundleOffline(liveBundle, {
    tamper: "proof",
    verifyZkFn: async (proofBytes, publicInputs) => {
      const res = await verifyUltraHonkOffline(proofBytes, publicInputs);
      assert.equal(res.available, true);
      return { verified: res.verified, elapsedMs: res.elapsedMs, mode: res.mode };
    },
  });
  assert.equal(tamperedProofReport.checks.zkProof.status, "INVALID");

  // 2. Tier escalation (T1 -> T4) fails BOTH PaidRating EIP-712 binding AND bb.js UltraHonk verifier
  const tamperedTierReport = await verifyBundleOffline(liveBundle, {
    tamper: "tier",
    verifyZkFn: async (proofBytes, publicInputs) => {
      const res = await verifyUltraHonkOffline(proofBytes, publicInputs);
      assert.equal(res.available, true);
      return { verified: res.verified, elapsedMs: res.elapsedMs, mode: res.mode };
    },
  });
  assert.notEqual(tamperedTierReport.recomputedPublicInputs[10], liveBundle.rating.publicInputs?.[10]);
  assert.equal(tamperedTierReport.checks.bindingsAndEip712.status, "INVALID");
  assert.equal(tamperedTierReport.checks.zkProof.status, "INVALID");
});

test("Fail-closed tamper checks reject all 4 attack variants offline (merkle, score+drop signer, tier, missing witness sig)", async () => {
  // 1. Merkle tamper fails RFC 6962 inclusion immediately offline
  const rMerkle = await verifyBundleOffline(liveBundle, { tamper: "merkle" });
  assert.equal(rMerkle.checks.inclusion.status, "INVALID");
  assert.equal(rMerkle.checks.witness.status, "VALID");

  // 2. Score tampered to 100 and ratingSignerTeeEvm removed -> MUST FAIL (no silent signer omission)
  const scoreDropSigner: QuietmarkProofBundle = JSON.parse(JSON.stringify(liveBundle));
  scoreDropSigner.rating.rating = 100;
  delete scoreDropSigner.rating.ratingSignerTeeEvm;
  const rScoreDrop = await verifyBundleOffline(scoreDropSigner);
  assert.equal(rScoreDrop.checks.bindingsAndEip712.status, "INVALID");
  assert.match(rScoreDrop.checks.bindingsAndEip712.detail, /ratingSignerTeeEvm/i);

  // 3. Tier escalated T1 -> T4 -> fails PaidRating EIP-712 binding
  const rTier = await verifyBundleOffline(liveBundle, { tamper: "tier" });
  assert.equal(rTier.checks.bindingsAndEip712.status, "INVALID");

  // 4. Witness signature removed -> MUST FAIL (never NOT_CHECKED PASS)
  const dropWitness: QuietmarkProofBundle = JSON.parse(JSON.stringify(liveBundle));
  delete dropWitness.head.witnessSig;
  const rDropWitness = await verifyBundleOffline(dropWitness);
  assert.equal(rDropWitness.checks.witness.status, "INVALID");

  // 5. Proof tamper without verifyZkFn stays NOT_CHECKED (never VALID)
  const tamperedProofBundle = applyTamper(liveBundle, "proof");
  assert.notEqual(tamperedProofBundle.rating.proof, liveBundle.rating.proof);
  assert.equal(fromHex(tamperedProofBundle.rating.proof).length, 9536);
  const rProofNoZk = await verifyBundleOffline(tamperedProofBundle);
  assert.equal(rProofNoZk.checks.zkProof.status, "NOT_CHECKED");
});

test("Canonical mainnet contract pinning rejects spoofed C1/C2/C3 addresses by default", async () => {
  assert.equal(matchesCanonicalContracts(56, CANONICAL_MAINNET_CONTRACTS).ok, true);

  const spoofed: QuietmarkProofBundle = JSON.parse(JSON.stringify(liveBundle));
  spoofed.contracts.c3QuietmarkRatings = "0x1111111111111111111111111111111111111111";
  assert.equal(matchesCanonicalContracts(56, spoofed.contracts).ok, false);

  const rSpoofed = await verifyBundleOffline(spoofed);
  assert.equal(rSpoofed.checks.bindingsAndEip712.status, "INVALID");
  assert.match(rSpoofed.checks.bindingsAndEip712.detail, /Non-canonical/i);
});

test("recomputeReference matches contract sha256(abi.encode(REF_TAG, chainId, identity, a, b, jobId))", () => {
  const r = recomputeReference({
    chainId: 56,
    identityRegistry: liveBundle.contracts.erc8004Identity,
    a: liveBundle.rating.a,
    b: liveBundle.rating.b,
    jobId: liveBundle.rating.jobId,
  });
  assert.equal(r.toLowerCase(), liveBundle.rating.R?.toLowerCase());
  const pi = packReceiptPublicInputs({
    entry: liveBundle.rating.entry,
    R: r,
    Cp: liveBundle.rating.Cp,
    Cprice: liveBundle.rating.Cprice,
    nullifier: liveBundle.rating.nullifier,
    tier: liveBundle.rating.tier,
  });
  assert.deepEqual(pi, liveBundle.rating.publicInputs);
});

test("@phala/dcap-qvl parses captured NEAR Intel TDX v4 birth quote and fails closed on bad collateral or malformed quotes", async () => {
  const notaryFixturePath = path.join(rootDir, "services/relayer/fixtures/live-tee-notary-17076.json");
  const notaryFixture = JSON.parse(fs.readFileSync(notaryFixturePath, "utf8")) as {
    birth: { attestation: string };
  };
  const quoteBytes = extractTdxQuote(fromHex(notaryFixture.birth.attestation));
  const parsed = dcap.Quote.parse(quoteBytes);
  assert.equal(parsed.header.version, 4);
  assert.equal(parsed.header.isSgx(), false);
  assert.equal(parsed.report.type, "td10");
  const fmspc = Buffer.from(dcap.intel.getFmspc(parsed)).toString("hex").toUpperCase();
  assert.equal(fmspc.length, 12);

  // Fail-closed: empty/forged collateral MUST return ok=false (never silent pass)
  const badCollateralRes = await verifyTdxQuoteDcap(quoteBytes, {
    collateral: {
      pck_crl_issuer_chain: "",
      root_ca_crl: [],
      pck_crl: [],
      tcb_info_issuer_chain: "",
      tcb_info: "{}",
      tcb_info_signature: [],
      qe_identity_issuer_chain: "",
      qe_identity: "{}",
      qe_identity_signature: [],
    },
    nowSecs: 1_797_600_000,
  });
  assert.equal(badCollateralRes.ok, false);
  assert.match(badCollateralRes.detail, /Intel DCAP verification failed/i);

  // Fail-closed: truncated bytes rejected
  const badQuoteRes = await verifyTdxQuoteDcap(new Uint8Array(16));
  assert.equal(badQuoteRes.ok, false);
});
