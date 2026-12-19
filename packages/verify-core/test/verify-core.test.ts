import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  applyTamper,
  recomputeReference,
  packReceiptPublicInputs,
  verifyBundleOffline,
  type QuietmarkProofBundle,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "../../..");
const bundlePath = path.join(rootDir, "packages/verify-core/fixtures/mainnet-chain56-bundle.json");
const liveBundle: QuietmarkProofBundle = JSON.parse(fs.readFileSync(bundlePath, "utf8"));

test("verifyBundleOffline validates live BSC Mainnet Chain-56 bundle (witness + inclusion + R + EIP-712 TEE signers)", async () => {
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

test("Tamper modes (tier, merkle, proof) trigger exact failures when recomputed & paired", async () => {
  // 1. Merkle tamper fails inclusion immediately offline
  const rMerkle = await verifyBundleOffline(liveBundle, { tamper: "merkle" });
  assert.equal(rMerkle.checks.inclusion.status, "INVALID");
  assert.equal(rMerkle.checks.witness.status, "VALID");

  // 2. Tier tamper (T1 -> T4) changes minUnits public input AND breaks PaidRating EIP-712 signer match!
  const rTier = await verifyBundleOffline(liveBundle, { tamper: "tier" });
  assert.notEqual(rTier.recomputedPublicInputs[10], liveBundle.rating.publicInputs?.[10]);
  assert.equal(rTier.checks.bindingsAndEip712.status, "INVALID");

  // 3. Proof tamper mutates proof byte while keeping length 9536 -> requires real ZK verifier (honestly NOT_CHECKED without one)
  const tamperedProofBundle = applyTamper(liveBundle, "proof");
  assert.notEqual(tamperedProofBundle.rating.proof, liveBundle.rating.proof);
  const rProofNoZk = await verifyBundleOffline(liveBundle, { tamper: "proof" });
  assert.equal(rProofNoZk.checks.zkProof.status, "NOT_CHECKED");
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
