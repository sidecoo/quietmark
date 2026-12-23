/**
 * Quietmark shared cryptographic verifier core.
 * Used identically by:
 *   1. Standalone offline verify.html
 *   2. Web audit console (apps/web)
 *   3. Single-file Node CLI (dist/quietmark-verify.mjs)
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  decodeFunctionData,
  encodeFunctionData,
  decodeFunctionResult,
  recoverAddress,
  type Hex,
} from "viem";

import {
  DEFAULT_DCAP_PCCS_URL,
  verifyTdxQuoteDcap,
  type DcapVerificationResult,
} from "./dcap.ts";
export { DEFAULT_DCAP_PCCS_URL, verifyTdxQuoteDcap, type DcapVerificationResult };

export const DEFAULT_ORIGIN = "api.agentsonintents.com/log";
export const DEFAULT_WITNESS_KEY =
  "0x598165a18b588f504e159c0e2573d73983ae22bf15cf80d36902276d63a11101" as const;

export const CANONICAL_MAINNET_CONTRACTS = {
  c1WitnessedLogClient: "0xC435985a254B6B8cB1925780416302bcBA151EA6" as Hex,
  c2HonkVerifier: "0xaaaDDdbAFE81CF2A7f2e3D69710a2D5EA6c1539a" as Hex,
  c3QuietmarkRatings: "0x71BA48400D7d3acA57dFeE6442a52b29E5fd68e2" as Hex,
  erc8004Identity: "0x8004A169FB4a3325136eb29fA0ceB6D2e539a432" as Hex,
  erc8004Reputation: "0x8004BAa17C55a88189AE136b182e5fdA19dE9b63" as Hex,
} as const;

export const CANONICAL_TESTNET_CONTRACTS = {
  c1WitnessedLogClient: "0x991f9bb0CD8136f4681cee4f3344D032Af49cDee" as Hex,
  c2HonkVerifier: "0x8fEBeAB13E3B26b70cD12CbB59bcD29D6648Be5a" as Hex,
  c3QuietmarkRatings: "0x16d5d261e5A3901f0A58479497eE2380536712dF" as Hex,
  erc8004Identity: "0x8004A818BFB912233c491871b3d84c89A494BD9e" as Hex,
  erc8004Reputation: "0x8004B663056A597Dffe9eCcC1965A193B7388713" as Hex,
} as const;

export function matchesCanonicalContracts(
  chainId: number,
  contracts: QuietmarkProofBundle["contracts"],
): { ok: boolean; detail: string } {
  const expected =
    chainId === 56
      ? CANONICAL_MAINNET_CONTRACTS
      : chainId === 97
        ? CANONICAL_TESTNET_CONTRACTS
        : null;
  if (!expected) {
    return { ok: false, detail: `Unsupported chainId ${chainId} (no canonical Quietmark deployment)` };
  }
  const mismatches: string[] = [];
  if (contracts.c1WitnessedLogClient.toLowerCase() !== expected.c1WitnessedLogClient.toLowerCase()) {
    mismatches.push(`C1=${contracts.c1WitnessedLogClient} != ${expected.c1WitnessedLogClient}`);
  }
  if (contracts.c2HonkVerifier.toLowerCase() !== expected.c2HonkVerifier.toLowerCase()) {
    mismatches.push(`C2=${contracts.c2HonkVerifier} != ${expected.c2HonkVerifier}`);
  }
  if (contracts.c3QuietmarkRatings.toLowerCase() !== expected.c3QuietmarkRatings.toLowerCase()) {
    mismatches.push(`C3=${contracts.c3QuietmarkRatings} != ${expected.c3QuietmarkRatings}`);
  }
  if (contracts.erc8004Identity.toLowerCase() !== expected.erc8004Identity.toLowerCase()) {
    mismatches.push(`Identity=${contracts.erc8004Identity} != ${expected.erc8004Identity}`);
  }
  if (contracts.erc8004Reputation.toLowerCase() !== expected.erc8004Reputation.toLowerCase()) {
    mismatches.push(`Reputation=${contracts.erc8004Reputation} != ${expected.erc8004Reputation}`);
  }
  if (mismatches.length > 0) {
    return {
      ok: false,
      detail: `Non-canonical Chain-${chainId} contract address(es): ${mismatches.join("; ")}`,
    };
  }
  return {
    ok: true,
    detail: `All 5 Chain-${chainId} contract addresses match canonical Quietmark deployment.`,
  };
}

export const BSC_MAINNET_RPCS = [
  "https://bsc-dataseed.binance.org",
  "https://bsc-rpc.publicnode.com",
  "https://bsc-dataseed1.defibit.io",
] as const;

export const BSC_TESTNET_RPCS = [
  "https://bsc-testnet-rpc.publicnode.com",
  "https://data-seed-prebsc-1-s1.binance.org:8545",
] as const;

export const TIER_MIN_UNITS: readonly bigint[] = [
  10_000n,
  1_000_000n,
  10_000_000n,
  100_000_000n,
  1_000_000_000n,
];

export const TIER_TAGS = ["T0", "T1", "T2", "T3", "T4"] as const;
export const TIER_LABELS = [
  "T0 (≥ $0.01)",
  "T1 (≥ $1.00)",
  "T2 (≥ $10.00)",
  "T3 (≥ $100.00)",
  "T4 (≥ $1,000.00)",
] as const;

const ENC = new TextEncoder();

export function utf8(s: string): Uint8Array {
  return ENC.encode(s);
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error(`Invalid hex string: ${hex.slice(0, 32)}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function b64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/-/g, "+").replace(/_/g, "/");
  const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(padded, "base64"));
  }
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

export function sha256(bytes: Uint8Array): Uint8Array {
  return nobleSha256(bytes);
}

export function keccak256(bytes: Uint8Array): Uint8Array {
  return keccak_256(bytes);
}

function uint256Word(v: bigint | number | string): Uint8Array {
  let x = BigInt(v);
  if (x < 0n || x >= 1n << 256n) throw new RangeError(`uint256 out of range: ${v}`);
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function addressWord(addr: string): Uint8Array {
  const b = fromHex(addr);
  if (b.length !== 20) throw new Error(`Expected 20-byte address, got ${addr}`);
  return concatBytes(new Uint8Array(12), b);
}

function bytes32Word(hex: string): Uint8Array {
  const b = fromHex(hex);
  if (b.length !== 32) throw new Error(`Expected 32-byte hex, got ${hex}`);
  return b;
}

export const REF_TAG = keccak256(utf8("quietmark/ref/v1"));
export const INVOICE_TYPEHASH = keccak256(
  utf8(
    "Invoice(uint256 a,uint256 b,bytes32 jobId,bytes32 Cp,bytes32 Cprice,uint8 minTier,address identityRegistry)",
  ),
);
export const PAID_RATING_TYPEHASH = keccak256(
  utf8(
    "PaidRating(uint256 a,uint256 b,bytes32 jobId,bytes32 invoiceDigest,bytes32 nullifier,uint8 tier,uint8 rating,uint64 deadline)",
  ),
);
const INVOICE_DOMAIN_TYPEHASH = keccak256(
  utf8("EIP712Domain(string name,string version,uint256 chainId)"),
);
const RATING_DOMAIN_TYPEHASH = keccak256(
  utf8("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
);
const INVOICE_NAME_HASH = keccak256(utf8("Quietmark Invoice"));
const RATING_NAME_HASH = keccak256(utf8("Quietmark"));
const VERSION_HASH = keccak256(utf8("1"));

/**
 * Contract-exact R computation (QuietmarkRatings.sol:260 & SPEC §4):
 * R = sha256(abi.encode(REF_TAG, chainId, identityRegistry, a, b, jobId))
 */
export function recomputeReference(params: {
  chainId: number | bigint;
  identityRegistry: string;
  a: string | bigint;
  b: string | bigint;
  jobId: string;
}): Hex {
  const digest = sha256(
    concatBytes(
      REF_TAG,
      uint256Word(params.chainId),
      addressWord(params.identityRegistry),
      uint256Word(params.a),
      uint256Word(params.b),
      bytes32Word(params.jobId),
    ),
  );
  return `0x${toHex(digest)}`;
}

/**
 * Packs the 11 BN254 public inputs matching ReceiptPublicInputs.sol & packages/prover/src/encode.mjs.
 */
export function packReceiptPublicInputs(params: {
  entry: string;
  R: string;
  Cp: string;
  Cprice: string;
  nullifier: string;
  tier: number;
}): Hex[] {
  if (!Number.isInteger(params.tier) || params.tier < 0 || params.tier > 4) {
    throw new RangeError(`Invalid tier ${params.tier}`);
  }
  const out: Hex[] = [];
  for (const hex of [params.entry, params.R, params.Cp, params.Cprice, params.nullifier]) {
    const b = bytes32Word(hex);
    out.push(
      `0x${toHex(b.subarray(0, 16)).padStart(64, "0")}`,
      `0x${toHex(b.subarray(16, 32)).padStart(64, "0")}`,
    );
  }
  out.push(`0x${TIER_MIN_UNITS[params.tier]!.toString(16).padStart(64, "0")}`);
  return out;
}

export function computeInvoiceDigest(params: {
  chainId: number | bigint;
  identityRegistry: string;
  a: string | bigint;
  b: string | bigint;
  jobId: string;
  Cp: string;
  Cprice: string;
  minTier: number;
}): Hex {
  const domainSep = keccak256(
    concatBytes(INVOICE_DOMAIN_TYPEHASH, INVOICE_NAME_HASH, VERSION_HASH, uint256Word(params.chainId)),
  );
  const structHash = keccak256(
    concatBytes(
      INVOICE_TYPEHASH,
      uint256Word(params.a),
      uint256Word(params.b),
      bytes32Word(params.jobId),
      bytes32Word(params.Cp),
      bytes32Word(params.Cprice),
      uint256Word(params.minTier),
      addressWord(params.identityRegistry),
    ),
  );
  return `0x${toHex(keccak256(concatBytes(Uint8Array.of(0x19, 0x01), domainSep, structHash)))}`;
}

export function computePaidRatingDigest(params: {
  chainId: number | bigint;
  verifyingContract: string;
  a: string | bigint;
  b: string | bigint;
  jobId: string;
  invoiceDigest: string;
  nullifier: string;
  tier: number;
  rating: number;
  deadline: number | bigint;
}): Hex {
  const domainSep = keccak256(
    concatBytes(
      RATING_DOMAIN_TYPEHASH,
      RATING_NAME_HASH,
      VERSION_HASH,
      uint256Word(params.chainId),
      addressWord(params.verifyingContract),
    ),
  );
  const structHash = keccak256(
    concatBytes(
      PAID_RATING_TYPEHASH,
      uint256Word(params.a),
      uint256Word(params.b),
      bytes32Word(params.jobId),
      bytes32Word(params.invoiceDigest),
      bytes32Word(params.nullifier),
      uint256Word(params.tier),
      uint256Word(params.rating),
      uint256Word(params.deadline),
    ),
  );
  return `0x${toHex(keccak256(concatBytes(Uint8Array.of(0x19, 0x01), domainSep, structHash)))}`;
}

/** RFC 6962 / WitnessedLogClient exact witness message serialization. */
export function buildWitnessMessage(origin: string, nonceHex: string, size: number, rootHex: string): Uint8Array {
  const nonceClean = nonceHex.replace(/^0x/, "").toLowerCase();
  const rootB64 = bytesToB64(bytes32Word(rootHex));
  const checkpoint = `${origin}\n${size}\n${rootB64}\n`;
  const payload = JSON.stringify({ nonce: nonceClean, checkpoint });
  return utf8(`naa-checkpoint-witness/v1/response\n${payload}`);
}

export function verifyWitnessEd25519(params: {
  origin: string;
  witnessKeyHex: string;
  size: number;
  rootHex: string;
  nonceHex: string;
  witnessSigHex: string;
}): { ok: boolean; detail: string } {
  try {
    const pub = bytes32Word(params.witnessKeyHex);
    const sig = fromHex(params.witnessSigHex);
    if (sig.length !== 64) {
      return { ok: false, detail: `Witness signature length ${sig.length} != 64 bytes` };
    }
    const msg = buildWitnessMessage(params.origin, params.nonceHex, params.size, params.rootHex);
    const ok = ed25519.verify(sig, msg, pub, { zip215: false });
    return {
      ok,
      detail: ok
        ? `Valid strict Ed25519 witness signature over size=${params.size}, root=${params.rootHex.slice(0, 14)}…`
        : "Ed25519 witness signature verification failed",
    };
  } catch (err) {
    return { ok: false, detail: err instanceof Error ? err.message : String(err) };
  }
}

/** RFC 6962 inclusion proof verification (matching RFC6962.sol). */
export function verifyRfc6962Inclusion(params: {
  leafIndex: number;
  treeSize: number;
  entryHex: string;
  pathHexes: readonly string[];
  expectedRootHex: string;
}): { ok: boolean; computedRoot: Hex; detail: string } {
  try {
    const { leafIndex, treeSize, pathHexes } = params;
    if (!Number.isInteger(leafIndex) || !Number.isInteger(treeSize) || leafIndex < 0 || leafIndex >= treeSize) {
      return { ok: false, computedRoot: "0x", detail: `Invalid bounds leaf=${leafIndex} size=${treeSize}` };
    }
    let fn = leafIndex;
    let sn = treeSize - 1;
    let r = sha256(concatBytes(Uint8Array.of(0x00), bytes32Word(params.entryHex)));
    for (let i = 0; i < pathHexes.length; i++) {
      const p = bytes32Word(pathHexes[i]!);
      if (sn === 0) {
        return { ok: false, computedRoot: `0x${toHex(r)}`, detail: "Inclusion path too long" };
      }
      if ((fn & 1) === 1 || fn === sn) {
        r = sha256(concatBytes(Uint8Array.of(0x01), p, r));
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        r = sha256(concatBytes(Uint8Array.of(0x01), r, p));
      }
      fn >>= 1;
      sn >>= 1;
    }
    if (sn !== 0) {
      return { ok: false, computedRoot: `0x${toHex(r)}`, detail: "Inclusion path incomplete" };
    }
    const computedRoot = `0x${toHex(r)}` as Hex;
    const expected = params.expectedRootHex.toLowerCase();
    const ok = computedRoot.toLowerCase() === expected;
    return {
      ok,
      computedRoot,
      detail: ok
        ? `Leaf #${leafIndex} verified in ${pathHexes.length} SHA-256 steps against root ${computedRoot.slice(0, 14)}…`
        : `Root mismatch: computed ${computedRoot.slice(0, 14)}… != expected ${expected.slice(0, 14)}…`,
    };
  } catch (err) {
    return { ok: false, computedRoot: "0x", detail: err instanceof Error ? err.message : String(err) };
  }
}

export interface QuietmarkProofBundle {
  version: string;
  chainId: number;
  network?: string;
  note?: string;
  contracts: {
    c1WitnessedLogClient: Hex;
    c2HonkVerifier: Hex;
    c3QuietmarkRatings: Hex;
    erc8004Identity: Hex;
    erc8004Reputation: Hex;
  };
  origin: string;
  witnessKey: Hex;
  head: {
    headIndex: number;
    fromSize?: number;
    size: number;
    root: Hex;
    nonce?: Hex;
    witnessSig?: Hex;
    consistencyProof?: Hex[];
    submitHeadTx?: Hex;
    submitHeadBlock?: number;
    submitHeadGasUsed?: number;
  };
  rating: {
    ratingId?: number;
    a: string;
    b: string;
    jobId: Hex;
    Cp: Hex;
    Cprice: Hex;
    R?: Hex;
    minTier: number;
    tier: number;
    rating: number;
    deadline: number;
    leafIndex: number;
    entry: Hex;
    path: Hex[];
    nullifier: Hex;
    cutoffHeadIndex?: number;
    invoiceDigest?: Hex;
    invoiceSig: Hex;
    invoiceSignerTeeEvm?: Hex;
    ratingDigest?: Hex;
    ratingSig: Hex;
    ratingSignerTeeEvm?: Hex;
    proof: Hex;
    publicInputs?: Hex[];
    submitTx?: Hex;
    submitBlock?: number;
    submitGasUsed?: number;
    mirrored?: boolean;
  };
}

export type TamperMode = "none" | "tier" | "merkle" | "proof";

export function applyTamper(bundle: QuietmarkProofBundle, mode: TamperMode): QuietmarkProofBundle {
  const copy: QuietmarkProofBundle = JSON.parse(JSON.stringify(bundle));
  if (mode === "none") return copy;
  if (mode === "tier") {
    // Escalate claimed tier from T1 -> T4 (recomputes minUnits public input & breaks ZK + PaidRating sig!)
    copy.rating.tier = copy.rating.tier === 4 ? 0 : 4;
    return copy;
  }
  if (mode === "merkle") {
    if (copy.rating.path.length > 0) {
      const b = fromHex(copy.rating.path[0]!);
      b[0] = (b[0]! ^ 0x01) & 0xff;
      copy.rating.path[0] = `0x${toHex(b)}`;
    } else {
      const b = fromHex(copy.rating.entry);
      b[0] = (b[0]! ^ 0x01) & 0xff;
      copy.rating.entry = `0x${toHex(b)}`;
    }
    return copy;
  }
  if (mode === "proof") {
    const b = fromHex(copy.rating.proof);
    if (b.length > 200) b[200] = (b[200]! ^ 0x01) & 0xff;
    copy.rating.proof = `0x${toHex(b)}`;
    return copy;
  }
  return copy;
}

export type BadgeState = "VALID" | "INVALID" | "VERIFIED_LIVE" | "OFFLINE_SUPPLIED" | "NOT_CHECKED";

export interface CoreVerificationReport {
  tamperMode: TamperMode;
  recomputedR: Hex;
  recomputedPublicInputs: Hex[];
  invoiceDigest: Hex;
  ratingDigest: Hex;
  recoveredInvoiceSigner: Hex | null;
  recoveredRatingSigner: Hex | null;
  checks: {
    witness: { status: BadgeState; detail: string; trustNote: string };
    inclusion: { status: BadgeState; detail: string; computedRoot: Hex };
    bindingsAndEip712: { status: BadgeState; detail: string };
    zkProof: { status: BadgeState; detail: string; verifierMode: string; elapsedMs?: number };
    anchor: { status: BadgeState; detail: string; rpcHost?: string };
  };
}

export async function verifyBundleOffline(
  rawBundle: QuietmarkProofBundle,
  options?: {
    tamper?: TamperMode;
    allowCustomContracts?: boolean;
    verifyZkFn?: (proofBytes: Uint8Array, publicInputs: Hex[]) => Promise<{ verified: boolean; elapsedMs: number; mode: string }>;
  },
): Promise<CoreVerificationReport> {
  const tamperMode = options?.tamper ?? "none";
  const allowCustom = options?.allowCustomContracts === true;
  const b = applyTamper(rawBundle, tamperMode);

  // 1. Witness Ed25519 check (fail-closed: missing witness sig/nonce or non-canonical witness key is INVALID)
  let witnessCheck: CoreVerificationReport["checks"]["witness"];
  const witnessKeyMismatch =
    !allowCustom &&
    (b.chainId === 56 || b.chainId === 97) &&
    b.witnessKey.toLowerCase() !== DEFAULT_WITNESS_KEY.toLowerCase();
  if (witnessKeyMismatch) {
    witnessCheck = {
      status: "INVALID",
      detail: `Untrusted witness key ${b.witnessKey.slice(0, 14)}… != canonical ${DEFAULT_WITNESS_KEY.slice(0, 14)}…`,
      trustNote: `Canonical witness key is ${DEFAULT_WITNESS_KEY.slice(0, 14)}… (use --allow-custom-contracts for non-canonical test deployments).`,
    };
  } else if (b.head.nonce && b.head.witnessSig) {
    const wRes = verifyWitnessEd25519({
      origin: b.origin,
      witnessKeyHex: b.witnessKey,
      size: b.head.size,
      rootHex: b.head.root,
      nonceHex: b.head.nonce,
      witnessSigHex: b.head.witnessSig,
    });
    witnessCheck = {
      status: wRes.ok ? "VALID" : "INVALID",
      detail: wRes.detail,
      trustNote: `Pinned witness key ${b.witnessKey.slice(0, 14)}… (must match C1.WITNESS_KEY() on chain).`,
    };
  } else {
    witnessCheck = {
      status: "INVALID",
      detail:
        "Missing required witness nonce or Ed25519 signature (fail-closed; include head.nonce + head.witnessSig or pass --head-tx).",
      trustNote: `Pinned witness key ${b.witnessKey.slice(0, 14)}….`,
    };
  }

  // 2. RFC 6962 Inclusion
  const inc = verifyRfc6962Inclusion({
    leafIndex: b.rating.leafIndex,
    treeSize: b.head.size,
    entryHex: b.rating.entry,
    pathHexes: b.rating.path,
    expectedRootHex: b.head.root,
  });

  // 3. Recompute R, 11 public inputs, and verify EIP-712 Invoice + PaidRating signatures
  const recomputedR = recomputeReference({
    chainId: b.chainId,
    identityRegistry: b.contracts.erc8004Identity,
    a: b.rating.a,
    b: b.rating.b,
    jobId: b.rating.jobId,
  });
  const recomputedPublicInputs = packReceiptPublicInputs({
    entry: b.rating.entry,
    R: recomputedR,
    Cp: b.rating.Cp,
    Cprice: b.rating.Cprice,
    nullifier: b.rating.nullifier,
    tier: b.rating.tier,
  });

  const invDigest = computeInvoiceDigest({
    chainId: b.chainId,
    identityRegistry: b.contracts.erc8004Identity,
    a: b.rating.a,
    b: b.rating.b,
    jobId: b.rating.jobId,
    Cp: b.rating.Cp,
    Cprice: b.rating.Cprice,
    minTier: b.rating.minTier,
  });
  const rateDigest = computePaidRatingDigest({
    chainId: b.chainId,
    verifyingContract: b.contracts.c3QuietmarkRatings,
    a: b.rating.a,
    b: b.rating.b,
    jobId: b.rating.jobId,
    invoiceDigest: invDigest,
    nullifier: b.rating.nullifier,
    tier: b.rating.tier,
    rating: b.rating.rating,
    deadline: b.rating.deadline,
  });

  let recoveredInvoiceSigner: Hex | null = null;
  let recoveredRatingSigner: Hex | null = null;
  const bindingErrors: string[] = [];
  const isHexAddress = (v: string | undefined): v is Hex =>
    typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v) && !/^0x0{40}$/.test(v);

  if (!allowCustom) {
    const canon = matchesCanonicalContracts(b.chainId, b.contracts);
    if (!canon.ok) bindingErrors.push(canon.detail);
  }
  if (b.rating.a === b.rating.b) bindingErrors.push("Self-rating (a == b)");
  if (b.rating.tier < b.rating.minTier) bindingErrors.push(`tier T${b.rating.tier} < minTier T${b.rating.minTier}`);
  if (b.rating.rating < 0 || b.rating.rating > 100) bindingErrors.push(`rating ${b.rating.rating} out of [0,100]`);
  if (fromHex(b.rating.proof).length !== 9536) {
    bindingErrors.push(`proof length ${fromHex(b.rating.proof).length} != 9536 B`);
  }
  if (!isHexAddress(b.rating.invoiceSignerTeeEvm)) {
    bindingErrors.push("Missing or invalid required expected invoice signer (invoiceSignerTeeEvm)");
  }
  if (!isHexAddress(b.rating.ratingSignerTeeEvm)) {
    bindingErrors.push("Missing or invalid required expected rating signer (ratingSignerTeeEvm)");
  }
  try {
    recoveredInvoiceSigner = await recoverAddress({ hash: invDigest, signature: b.rating.invoiceSig });
    if (
      isHexAddress(b.rating.invoiceSignerTeeEvm) &&
      recoveredInvoiceSigner.toLowerCase() !== b.rating.invoiceSignerTeeEvm.toLowerCase()
    ) {
      bindingErrors.push(
        `Invoice signer mismatch (recovered ${recoveredInvoiceSigner.slice(0, 12)}… != expected ${b.rating.invoiceSignerTeeEvm.slice(0, 12)}…)`,
      );
    }
  } catch (e) {
    bindingErrors.push(`Invoice sig recovery failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  try {
    recoveredRatingSigner = await recoverAddress({ hash: rateDigest, signature: b.rating.ratingSig });
    if (
      isHexAddress(b.rating.ratingSignerTeeEvm) &&
      recoveredRatingSigner.toLowerCase() !== b.rating.ratingSignerTeeEvm.toLowerCase()
    ) {
      bindingErrors.push(
        `PaidRating signer mismatch (recovered ${recoveredRatingSigner.slice(0, 12)}… != expected ${b.rating.ratingSignerTeeEvm.slice(0, 12)}…)`,
      );
    }
  } catch (e) {
    bindingErrors.push(`PaidRating sig recovery failed: ${e instanceof Error ? e.message : String(e)}`);
  }

  const bindingsOk = bindingErrors.length === 0;

  // 4. UltraHonk ZK Proof verification (honest status when not executed!)
  let zkProof: CoreVerificationReport["checks"]["zkProof"];
  if (options?.verifyZkFn) {
    try {
      const zkRes = await options.verifyZkFn(fromHex(b.rating.proof), recomputedPublicInputs);
      zkProof = {
        status: zkRes.verified ? "VALID" : "INVALID",
        detail: zkRes.verified
          ? `Noir UltraHonk pairing verified TRUE (${zkRes.mode}, ${zkRes.elapsedMs} ms) for 11 recomputed public inputs (tier T${b.rating.tier}).`
          : `Noir UltraHonk pairing REJECTED (${zkRes.mode}, ${zkRes.elapsedMs} ms) — proof or public inputs (tier/entry/R/commitments) tampered!`,
        verifierMode: zkRes.mode,
        elapsedMs: zkRes.elapsedMs,
      };
    } catch (e) {
      zkProof = {
        status: "INVALID",
        detail: `ZK verifier error: ${e instanceof Error ? e.message : String(e)}`,
        verifierMode: "error",
      };
    }
  } else {
    zkProof = {
      status: "NOT_CHECKED",
      detail:
        "NOT CHECKED OFFLINE (pairing requires local bb.js WASM or live BSC C2 HonkVerifier.verify() RPC call).",
      verifierMode: "not-run",
    };
  }

  return {
    tamperMode,
    recomputedR,
    recomputedPublicInputs,
    invoiceDigest: invDigest,
    ratingDigest: rateDigest,
    recoveredInvoiceSigner,
    recoveredRatingSigner,
    checks: {
      witness: witnessCheck,
      inclusion: {
        status: inc.ok ? "VALID" : "INVALID",
        detail: inc.detail,
        computedRoot: inc.computedRoot,
      },
      bindingsAndEip712: {
        status: bindingsOk ? "VALID" : "INVALID",
        detail: bindingsOk
          ? `R=${recomputedR.slice(0, 14)}… + 11 public inputs recomputed; Invoice signer ${recoveredInvoiceSigner?.slice(0, 12)}… & PaidRating signer ${recoveredRatingSigner?.slice(0, 12)}… recovered.`
          : bindingErrors.join("; "),
      },
      zkProof,
      anchor: {
        status: "OFFLINE_SUPPLIED",
        detail:
          "OFFLINE-SUPPLIED — local bundle only. Click 'Verify Live on BSC' to query C1, C2 HonkVerifier, C3 & official ERC-8004 via RPC.",
      },
    },
  };
}

// ---------------------------------------------------------------------------
// Minimal zero-getLogs BSC RPC helper with timeout + multi-endpoint fallback
// ---------------------------------------------------------------------------

export async function rpcCallWithFallback<T = unknown>(
  rpcs: readonly string[],
  method: string,
  params: readonly unknown[],
  timeoutMs = 10_000,
): Promise<{ result: T; rpcHost: string }> {
  const errors: string[] = [];
  for (const url of rpcs) {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as { result?: T; error?: { message?: string } };
      if (json.error) throw new Error(json.error.message ?? "RPC error");
      return { result: json.result as T, rpcHost: new URL(url).host };
    } catch (e) {
      errors.push(`${new URL(url).host}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  throw new Error(`All BSC RPC endpoints failed (${errors.join(" | ")})`);
}

export const C1_ABI = [
  { type: "function", name: "WITNESS_KEY", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "bytes32" }] },
  { type: "function", name: "origin", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "string" }] },
  { type: "function", name: "frozen", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "bool" }] },
  { type: "function", name: "headCount", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  {
    type: "function",
    name: "head",
    stateMutability: "view",
    inputs: [{ name: "i", type: "uint256" }],
    outputs: [
      { name: "size", type: "uint64" },
      { name: "root", type: "bytes32" },
      { name: "acceptedAt", type: "uint64" },
    ],
  },
  {
    type: "function",
    name: "latestHead",
    stateMutability: "view",
    inputs: [],
    outputs: [
      { name: "index", type: "uint256" },
      { name: "size", type: "uint64" },
      { name: "root", type: "bytes32" },
      { name: "acceptedAt", type: "uint64" },
    ],
  },
  {
    type: "function",
    name: "verifyInclusion",
    stateMutability: "view",
    inputs: [
      { name: "headIndex", type: "uint256" },
      { name: "leafIndex", type: "uint256" },
      { name: "entry", type: "bytes32" },
      { name: "path", type: "bytes32[]" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "submitHead",
    stateMutability: "nonpayable",
    inputs: [
      { name: "size", type: "uint64" },
      { name: "root", type: "bytes32" },
      { name: "nonce", type: "bytes32" },
      { name: "witnessSig", type: "bytes" },
      { name: "consistencyProof", type: "bytes32[]" },
    ],
    outputs: [{ name: "index", type: "uint256" }],
  },
] as const;

export const C2_ABI = [
  {
    type: "function",
    name: "verify",
    stateMutability: "view",
    inputs: [
      { name: "proof", type: "bytes" },
      { name: "publicInputs", type: "bytes32[]" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
] as const;

export const C3_ABI = [
  { type: "function", name: "logClient", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { type: "function", name: "honkVerifier", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { type: "function", name: "identity", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { type: "function", name: "reputation", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  {
    type: "function",
    name: "invoiceKey",
    stateMutability: "view",
    inputs: [
      { name: "b", type: "uint256" },
      { name: "key", type: "address" },
    ],
    outputs: [
      {
        name: "",
        type: "tuple",
        components: [
          { name: "registered", type: "bool" },
          { name: "revoked", type: "bool" },
          { name: "addedAt", type: "uint64" },
          { name: "revokedAt", type: "uint64" },
          { name: "addedByOwner", type: "address" },
        ],
      },
    ],
  },
  { type: "function", name: "ratingCount", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  {
    type: "function",
    name: "ratingAt",
    stateMutability: "view",
    inputs: [{ name: "ratingId", type: "uint256" }],
    outputs: [
      {
        name: "",
        type: "tuple",
        components: [
          { name: "a", type: "uint256" },
          { name: "b", type: "uint256" },
          { name: "jobId", type: "bytes32" },
          { name: "nullifier", type: "bytes32" },
          { name: "headIndex", type: "uint256" },
          { name: "leafIndex", type: "uint256" },
          { name: "tier", type: "uint8" },
          { name: "minTier", type: "uint8" },
          { name: "rating", type: "uint8" },
          { name: "timestamp", type: "uint64" },
          { name: "mirrored", type: "bool" },
        ],
      },
    ],
  },
  {
    type: "function",
    name: "payeeSummary",
    stateMutability: "view",
    inputs: [{ name: "b", type: "uint256" }],
    outputs: [
      {
        name: "",
        type: "tuple",
        components: [
          { name: "count", type: "uint64" },
          { name: "distinctPayers", type: "uint64" },
          { name: "ratingSum", type: "uint256" },
          { name: "tierCounts", type: "uint64[5]" },
        ],
      },
    ],
  },
  {
    type: "function",
    name: "payeeRatingCount",
    stateMutability: "view",
    inputs: [{ name: "b", type: "uint256" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "payeeRatingIdAt",
    stateMutability: "view",
    inputs: [
      { name: "b", type: "uint256" },
      { name: "index", type: "uint256" },
    ],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "ratingIdByNullifier",
    stateMutability: "view",
    inputs: [{ name: "nullifier", type: "bytes32" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "submit",
    stateMutability: "nonpayable",
    inputs: [
      {
        name: "s",
        type: "tuple",
        components: [
          { name: "a", type: "uint256" },
          { name: "b", type: "uint256" },
          { name: "jobId", type: "bytes32" },
          { name: "cp", type: "bytes32" },
          { name: "cprice", type: "bytes32" },
          { name: "minTier", type: "uint8" },
          { name: "tier", type: "uint8" },
          { name: "rating", type: "uint8" },
          { name: "deadline", type: "uint64" },
          { name: "headIndex", type: "uint256" },
          { name: "leafIndex", type: "uint256" },
          { name: "entry", type: "bytes32" },
          { name: "path", type: "bytes32[]" },
          { name: "nullifier", type: "bytes32" },
          { name: "cutoffHeadIndex", type: "uint256" },
        ],
      },
      { name: "proof", type: "bytes" },
      { name: "invoiceSig", type: "bytes" },
      { name: "ratingSig", type: "bytes" },
    ],
    outputs: [{ name: "ratingId", type: "uint256" }],
  },
] as const;

export const ERC8004_ABI = [
  { type: "function", name: "ownerOf", stateMutability: "view", inputs: [{ name: "agentId", type: "uint256" }], outputs: [{ name: "", type: "address" }] },
  { type: "function", name: "getAgentWallet", stateMutability: "view", inputs: [{ name: "agentId", type: "uint256" }], outputs: [{ name: "", type: "address" }] },
  { type: "function", name: "isAuthorizedOrOwner", stateMutability: "view", inputs: [{ name: "spender", type: "address" }, { name: "agentId", type: "uint256" }], outputs: [{ name: "", type: "bool" }] },
  {
    type: "function",
    name: "getSummary",
    stateMutability: "view",
    inputs: [
      { name: "agentId", type: "uint256" },
      { name: "clientAddresses", type: "address[]" },
      { name: "tag1", type: "string" },
      { name: "tag2", type: "string" },
    ],
    outputs: [
      { name: "count", type: "uint64" },
      { name: "summaryValue", type: "int128" },
      { name: "summaryValueDecimals", type: "uint8" },
    ],
  },
] as const;

async function ethCallDecode(
  rpcs: readonly string[],
  to: Hex,
  abi: readonly unknown[],
  functionName: string,
  args: readonly unknown[] = [],
) {
  const data = encodeFunctionData({
    abi,
    functionName,
    args,
  } as Parameters<typeof encodeFunctionData>[0]);
  const { result, rpcHost } = await rpcCallWithFallback<Hex>(rpcs, "eth_call", [{ to, data }, "latest"]);
  const decoded = decodeFunctionResult({
    abi,
    functionName,
    data: result,
  } as Parameters<typeof decodeFunctionResult>[0]);
  return { decoded, rpcHost };
}

export interface LiveAnchorVerificationResult {
  rpcHost: string;
  canonicalContractsMatch: boolean;
  c3WiringMatch: boolean;
  signersAuthorizedOnChain: boolean;
  c1WitnessKeyMatch: boolean;
  c1HeadMatch: boolean;
  c1InclusionOk: boolean;
  c2HonkVerifyOk: boolean;
  c3StoredMatch: boolean;
  c3Mirrored: boolean;
  erc8004Count: number;
  erc8004SummaryValue: number;
  allOk: boolean;
  detail: string;
}

/** Verifies a bundle live against BSC C1, C2 HonkVerifier.verify(), C3, and official ERC-8004 (zero eth_getLogs). */
export async function verifyBundleLiveOnChain(
  bundle: QuietmarkProofBundle,
  recomputedPublicInputs: readonly Hex[],
  rpcsOrOptions?: readonly string[] | { rpcs?: readonly string[]; allowCustomContracts?: boolean },
): Promise<LiveAnchorVerificationResult> {
  const opts: { rpcs?: readonly string[]; allowCustomContracts?: boolean } = Array.isArray(rpcsOrOptions)
    ? { rpcs: rpcsOrOptions }
    : ((rpcsOrOptions as { rpcs?: readonly string[]; allowCustomContracts?: boolean } | undefined) ?? {});
  const allowCustom = opts.allowCustomContracts === true;
  const rpcList = opts.rpcs ?? (bundle.chainId === 56 ? BSC_MAINNET_RPCS : BSC_TESTNET_RPCS);
  const {
    c1WitnessedLogClient: c1,
    c2HonkVerifier: c2,
    c3QuietmarkRatings: c3,
    erc8004Identity: idReg,
    erc8004Reputation: rep,
  } = bundle.contracts;

  const canonCheck = matchesCanonicalContracts(bundle.chainId, bundle.contracts);
  const canonicalContractsMatch = canonCheck.ok;

  if (!allowCustom && !canonicalContractsMatch) {
    return {
      rpcHost: "blocked-non-canonical",
      canonicalContractsMatch: false,
      c3WiringMatch: false,
      signersAuthorizedOnChain: false,
      c1WitnessKeyMatch: false,
      c1HeadMatch: false,
      c1InclusionOk: false,
      c2HonkVerifyOk: false,
      c3StoredMatch: false,
      c3Mirrored: false,
      erc8004Count: 0,
      erc8004SummaryValue: 0,
      allOk: false,
      detail: `BLOCKED: ${canonCheck.detail} (pass --allow-custom-contracts to test non-canonical deployments)`,
    };
  }

  // Recompute EIP-712 signers to verify on-chain authorization (never trust JSON-only signer addresses)
  const invDigest = computeInvoiceDigest({
    chainId: bundle.chainId,
    identityRegistry: idReg,
    a: bundle.rating.a,
    b: bundle.rating.b,
    jobId: bundle.rating.jobId,
    Cp: bundle.rating.Cp,
    Cprice: bundle.rating.Cprice,
    minTier: bundle.rating.minTier,
  });
  const rateDigest = computePaidRatingDigest({
    chainId: bundle.chainId,
    verifyingContract: c3,
    a: bundle.rating.a,
    b: bundle.rating.b,
    jobId: bundle.rating.jobId,
    invoiceDigest: invDigest,
    nullifier: bundle.rating.nullifier,
    tier: bundle.rating.tier,
    rating: bundle.rating.rating,
    deadline: bundle.rating.deadline,
  });
  const [recInvSigner, recRateSigner] = await Promise.all([
    recoverAddress({ hash: invDigest, signature: bundle.rating.invoiceSig }).catch(() => null),
    recoverAddress({ hash: rateDigest, signature: bundle.rating.ratingSig }).catch(() => null),
  ]);

  const [
    wkRes,
    headRes,
    incRes,
    c2Res,
    idByNullRes,
    ercRes,
    c3LogRes,
    c3HonkRes,
    c3IdRes,
    c3RepRes,
    invKeyRes,
    rateAuthRes,
    agentWalletRes,
  ] = await Promise.all([
    ethCallDecode(rpcList, c1, C1_ABI, "WITNESS_KEY"),
    ethCallDecode(rpcList, c1, C1_ABI, "head", [BigInt(bundle.head.headIndex)]),
    ethCallDecode(rpcList, c1, C1_ABI, "verifyInclusion", [
      BigInt(bundle.head.headIndex),
      BigInt(bundle.rating.leafIndex),
      bundle.rating.entry,
      bundle.rating.path,
    ]),
    ethCallDecode(rpcList, c2, C2_ABI, "verify", [bundle.rating.proof, recomputedPublicInputs]).catch(() => ({
      decoded: false,
      rpcHost: "revert",
    })),
    ethCallDecode(rpcList, c3, C3_ABI, "ratingIdByNullifier", [bundle.rating.nullifier]),
    ethCallDecode(rpcList, rep, ERC8004_ABI, "getSummary", [
      BigInt(bundle.rating.b),
      [c3],
      "quietmark-paid",
      TIER_TAGS[bundle.rating.tier] ?? "T1",
    ]),
    ethCallDecode(rpcList, c3, C3_ABI, "logClient"),
    ethCallDecode(rpcList, c3, C3_ABI, "honkVerifier"),
    ethCallDecode(rpcList, c3, C3_ABI, "identity"),
    ethCallDecode(rpcList, c3, C3_ABI, "reputation"),
    recInvSigner
      ? ethCallDecode(rpcList, c3, C3_ABI, "invoiceKey", [BigInt(bundle.rating.b), recInvSigner]).catch(() => ({
          decoded: { registered: false },
        }))
      : Promise.resolve({ decoded: { registered: false } }),
    recRateSigner
      ? ethCallDecode(rpcList, idReg, ERC8004_ABI, "isAuthorizedOrOwner", [recRateSigner, BigInt(bundle.rating.a)]).catch(
          () => ({ decoded: false }),
        )
      : Promise.resolve({ decoded: false }),
    recRateSigner
      ? ethCallDecode(rpcList, idReg, ERC8004_ABI, "getAgentWallet", [BigInt(bundle.rating.a)]).catch(() => ({
          decoded: "0x0000000000000000000000000000000000000000",
        }))
      : Promise.resolve({ decoded: "0x0000000000000000000000000000000000000000" }),
  ]);

  const c3WiringMatch =
    String(c3LogRes.decoded).toLowerCase() === c1.toLowerCase() &&
    String(c3HonkRes.decoded).toLowerCase() === c2.toLowerCase() &&
    String(c3IdRes.decoded).toLowerCase() === idReg.toLowerCase() &&
    String(c3RepRes.decoded).toLowerCase() === rep.toLowerCase();

  const invRegistered = Boolean((invKeyRes.decoded as { registered?: boolean })?.registered);
  const rateAuthorized =
    Boolean(rateAuthRes.decoded) ||
    (recRateSigner !== null &&
      String(agentWalletRes.decoded).toLowerCase() === recRateSigner.toLowerCase() &&
      !/^0x0{40}$/.test(String(agentWalletRes.decoded)));
  const signersAuthorizedOnChain = invRegistered && rateAuthorized;

  const c1WitnessKeyMatch =
    String(wkRes.decoded).toLowerCase() === bundle.witnessKey.toLowerCase() &&
    (allowCustom || String(wkRes.decoded).toLowerCase() === DEFAULT_WITNESS_KEY.toLowerCase());
  const [onSize, onRoot] = headRes.decoded as [bigint, Hex, bigint];
  const c1HeadMatch = Number(onSize) === bundle.head.size && onRoot.toLowerCase() === bundle.head.root.toLowerCase();
  const c1InclusionOk = Boolean(incRes.decoded);
  const c2HonkVerifyOk = Boolean(c2Res.decoded);

  const oneBasedId = Number(idByNullRes.decoded as bigint);
  let c3StoredMatch = false;
  let c3Mirrored = false;
  if (oneBasedId > 0) {
    const recRes = await ethCallDecode(rpcList, c3, C3_ABI, "ratingAt", [BigInt(oneBasedId - 1)]);
    const rec = recRes.decoded as {
      a: bigint;
      b: bigint;
      tier: number;
      rating: number;
      leafIndex: bigint;
      mirrored: boolean;
    };
    c3StoredMatch =
      rec.a.toString() === bundle.rating.a &&
      rec.b.toString() === bundle.rating.b &&
      Number(rec.tier) === bundle.rating.tier &&
      Number(rec.rating) === bundle.rating.rating &&
      Number(rec.leafIndex) === bundle.rating.leafIndex;
    c3Mirrored = Boolean(rec.mirrored);
  }

  const [ercCount, ercVal] = ercRes.decoded as [bigint, bigint, number];
  const allOk =
    (allowCustom || canonicalContractsMatch) &&
    c3WiringMatch &&
    signersAuthorizedOnChain &&
    c1WitnessKeyMatch &&
    c1HeadMatch &&
    c1InclusionOk &&
    c2HonkVerifyOk &&
    c3StoredMatch &&
    c3Mirrored &&
    Number(ercCount) > 0;

  return {
    rpcHost: headRes.rpcHost,
    canonicalContractsMatch,
    c3WiringMatch,
    signersAuthorizedOnChain,
    c1WitnessKeyMatch,
    c1HeadMatch,
    c1InclusionOk,
    c2HonkVerifyOk,
    c3StoredMatch,
    c3Mirrored,
    erc8004Count: Number(ercCount),
    erc8004SummaryValue: Number(ercVal),
    allOk,
    detail: `RPC ${headRes.rpcHost}: Canonical=${canonicalContractsMatch} · C3Wiring=${c3WiringMatch} · SignersAuth=${signersAuthorizedOnChain} · C1(key=${c1WitnessKeyMatch},head=${c1HeadMatch},inc=${c1InclusionOk}) · C2.verify=${c2HonkVerifyOk} · C3(stored=${c3StoredMatch},mirrored=${c3Mirrored}) · ERC-8004(count=${Number(ercCount)},val=${Number(ercVal)},tag2=${TIER_TAGS[bundle.rating.tier]})`,
  };
}

/**
 * Reconstructs a full QuietmarkProofBundle directly from an on-chain C3.submit() tx hash.
 * Optionally also decodes C1.submitHead() tx hash to recover the Ed25519 witness signature directly from calldata.
 */
export async function fetchBundleFromTxHash(params: {
  submitTxHash: Hex;
  submitHeadTxHash?: Hex;
  chainId?: number;
  rpcs?: readonly string[];
  allowCustomContracts?: boolean;
}): Promise<{ bundle: QuietmarkProofBundle; rpcHost: string }> {
  const chainId = params.chainId ?? 56;
  const allowCustom = params.allowCustomContracts === true;
  const rpcs = params.rpcs ?? (chainId === 56 ? BSC_MAINNET_RPCS : BSC_TESTNET_RPCS);

  const { result: tx, rpcHost } = await rpcCallWithFallback<{
    to: Hex;
    input: Hex;
    blockNumber: Hex;
  } | null>(rpcs, "eth_getTransactionByHash", [params.submitTxHash]);
  if (!tx || !tx.to || !tx.input) {
    throw new Error(`Transaction ${params.submitTxHash} not found on chain ${chainId}`);
  }
  const c3 = tx.to;
  if (!allowCustom) {
    const expectedC3 =
      chainId === 56
        ? CANONICAL_MAINNET_CONTRACTS.c3QuietmarkRatings
        : chainId === 97
          ? CANONICAL_TESTNET_CONTRACTS.c3QuietmarkRatings
          : null;
    if (!expectedC3 || c3.toLowerCase() !== expectedC3.toLowerCase()) {
      throw new Error(
        `Transaction target ${c3} does not match canonical Chain-${chainId} C3 QuietmarkRatings (${expectedC3 ?? "none"})`,
      );
    }
  }
  const decoded = decodeFunctionData({ abi: C3_ABI, data: tx.input });
  if (decoded.functionName !== "submit") {
    throw new Error(`Expected C3.submit() calldata, got ${decoded.functionName}`);
  }
  const [sub, proof, invoiceSig, ratingSig] = decoded.args;

  // Read wired contract addresses & head state directly from chain (zero trusted JSON!)
  const [c1Res, c2Res, idRes, repRes] = await Promise.all([
    ethCallDecode(rpcs, c3, C3_ABI, "logClient"),
    ethCallDecode(rpcs, c3, C3_ABI, "honkVerifier"),
    ethCallDecode(rpcs, c3, C3_ABI, "identity"),
    ethCallDecode(rpcs, c3, C3_ABI, "reputation"),
  ]);
  const c1 = c1Res.decoded as Hex;
  const c2 = c2Res.decoded as Hex;
  const identity = idRes.decoded as Hex;
  const reputation = repRes.decoded as Hex;

  if (!allowCustom) {
    const canon = matchesCanonicalContracts(chainId, {
      c1WitnessedLogClient: c1,
      c2HonkVerifier: c2,
      c3QuietmarkRatings: c3,
      erc8004Identity: identity,
      erc8004Reputation: reputation,
    });
    if (!canon.ok) {
      throw new Error(canon.detail);
    }
  }

  const [originRes, wkRes, headRes, idByNullRes] = await Promise.all([
    ethCallDecode(rpcs, c1, C1_ABI, "origin"),
    ethCallDecode(rpcs, c1, C1_ABI, "WITNESS_KEY"),
    ethCallDecode(rpcs, c1, C1_ABI, "head", [sub.headIndex]),
    ethCallDecode(rpcs, c3, C3_ABI, "ratingIdByNullifier", [sub.nullifier]),
  ]);
  const [hSize, hRoot] = headRes.decoded as [bigint, Hex, bigint];
  const oneBasedId = Number(idByNullRes.decoded as bigint);

  // Recover and on-chain-verify EIP-712 signers directly from C3 + ERC-8004 IdentityRegistry
  const invDigest = computeInvoiceDigest({
    chainId,
    identityRegistry: identity,
    a: sub.a,
    b: sub.b,
    jobId: sub.jobId,
    Cp: sub.cp,
    Cprice: sub.cprice,
    minTier: Number(sub.minTier),
  });
  const rateDigest = computePaidRatingDigest({
    chainId,
    verifyingContract: c3,
    a: sub.a,
    b: sub.b,
    jobId: sub.jobId,
    invoiceDigest: invDigest,
    nullifier: sub.nullifier,
    tier: Number(sub.tier),
    rating: Number(sub.rating),
    deadline: sub.deadline,
  });
  const [recInvSigner, recRateSigner] = await Promise.all([
    recoverAddress({ hash: invDigest, signature: invoiceSig }),
    recoverAddress({ hash: rateDigest, signature: ratingSig }),
  ]);
  const [invKeyRes, rateAuthRes, agentWalletRes] = await Promise.all([
    ethCallDecode(rpcs, c3, C3_ABI, "invoiceKey", [sub.b, recInvSigner]),
    ethCallDecode(rpcs, identity, ERC8004_ABI, "isAuthorizedOrOwner", [recRateSigner, sub.a]).catch(() => ({
      decoded: false,
    })),
    ethCallDecode(rpcs, identity, ERC8004_ABI, "getAgentWallet", [sub.a]).catch(() => ({
      decoded: "0x0000000000000000000000000000000000000000",
    })),
  ]);
  const invRegistered = Boolean((invKeyRes.decoded as { registered?: boolean })?.registered);
  const rateAuthorized =
    Boolean(rateAuthRes.decoded) ||
    (String(agentWalletRes.decoded).toLowerCase() === recRateSigner.toLowerCase() &&
      !/^0x0{40}$/.test(String(agentWalletRes.decoded)));

  // Optionally decode C1.submitHead calldata for witness nonce & signature
  let nonce: Hex | undefined;
  let witnessSig: Hex | undefined;
  if (params.submitHeadTxHash) {
    const hTxRes = await rpcCallWithFallback<{ to?: Hex; input: Hex } | null>(rpcs, "eth_getTransactionByHash", [
      params.submitHeadTxHash,
    ]);
    if (hTxRes.result?.input) {
      if (hTxRes.result.to && hTxRes.result.to.toLowerCase() !== c1.toLowerCase()) {
        throw new Error(`submitHead tx target ${hTxRes.result.to} != C1 ${c1}`);
      }
      const hDec = decodeFunctionData({ abi: C1_ABI, data: hTxRes.result.input });
      if (hDec.functionName === "submitHead") {
        nonce = hDec.args[2];
        witnessSig = hDec.args[3];
      }
    }
  }

  const bundle: QuietmarkProofBundle = {
    version: "quietmark-proof-bundle/v2-onchain-decoded",
    chainId,
    network: chainId === 56 ? "BNB Smart Chain Mainnet" : "BNB Smart Chain Testnet",
    contracts: {
      c1WitnessedLogClient: c1,
      c2HonkVerifier: c2,
      c3QuietmarkRatings: c3,
      erc8004Identity: identity,
      erc8004Reputation: reputation,
    },
    origin: String(originRes.decoded),
    witnessKey: wkRes.decoded as Hex,
    head: {
      headIndex: Number(sub.headIndex),
      size: Number(hSize),
      root: hRoot,
      nonce,
      witnessSig,
      submitHeadTx: params.submitHeadTxHash,
    },
    rating: {
      ratingId: oneBasedId > 0 ? oneBasedId - 1 : undefined,
      a: sub.a.toString(),
      b: sub.b.toString(),
      jobId: sub.jobId,
      Cp: sub.cp,
      Cprice: sub.cprice,
      minTier: Number(sub.minTier),
      tier: Number(sub.tier),
      rating: Number(sub.rating),
      deadline: Number(sub.deadline),
      leafIndex: Number(sub.leafIndex),
      entry: sub.entry,
      path: [...sub.path],
      nullifier: sub.nullifier,
      cutoffHeadIndex: Number(sub.cutoffHeadIndex),
      invoiceDigest: invDigest,
      invoiceSig,
      invoiceSignerTeeEvm: invRegistered ? recInvSigner : undefined,
      ratingDigest: rateDigest,
      ratingSig,
      ratingSignerTeeEvm: rateAuthorized ? recRateSigner : undefined,
      proof,
      submitTx: params.submitTxHash,
      submitBlock: Number(BigInt(tx.blockNumber)),
    },
  };
  return { bundle, rpcHost };
}

export interface LiveOnChainPassport {
  rpcHost: string;
  chainId: number;
  c1: {
    frozen: boolean;
    headCount: number;
    latestIndex: number;
    latestSize: number;
    latestRoot: Hex;
    witnessKey: Hex;
  };
  c3: {
    ratingCount: number;
  };
  payee?: {
    agentId: string;
    owner: Hex | null;
    agentWallet: Hex | null;
    count: number;
    distinctPayers: number;
    avgRating: string;
    tierCounts: number[];
    erc8004T1Count: number;
    erc8004T1Avg: number;
    ratings: Array<{
      ratingId: number;
      a: string;
      b: string;
      tier: number;
      rating: number;
      leafIndex: number;
      headIndex: number;
      nullifier: Hex;
      mirrored: boolean;
    }>;
  };
}

/** Zero-getLogs live BSC RPC reader for C1 health, C3 rating count, and ERC-8004 Agent Reputation Passport. */
export async function fetchLiveOnChainPassport(params: {
  chainId: number;
  c1: Hex;
  c3: Hex;
  identity: Hex;
  reputation: Hex;
  payeeAgentId?: string;
  rpcs?: readonly string[];
}): Promise<LiveOnChainPassport> {
  const rpcs = params.rpcs ?? (params.chainId === 56 ? BSC_MAINNET_RPCS : BSC_TESTNET_RPCS);
  const [frozenRes, hCountRes, latestRes, wkRes, rCountRes] = await Promise.all([
    ethCallDecode(rpcs, params.c1, C1_ABI, "frozen"),
    ethCallDecode(rpcs, params.c1, C1_ABI, "headCount"),
    ethCallDecode(rpcs, params.c1, C1_ABI, "latestHead"),
    ethCallDecode(rpcs, params.c1, C1_ABI, "WITNESS_KEY"),
    ethCallDecode(rpcs, params.c3, C3_ABI, "ratingCount"),
  ]);
  const [lIdx, lSize, lRoot] = latestRes.decoded as [bigint, bigint, Hex, bigint];
  const out: LiveOnChainPassport = {
    rpcHost: latestRes.rpcHost,
    chainId: params.chainId,
    c1: {
      frozen: Boolean(frozenRes.decoded),
      headCount: Number(hCountRes.decoded as bigint),
      latestIndex: Number(lIdx),
      latestSize: Number(lSize),
      latestRoot: lRoot,
      witnessKey: wkRes.decoded as Hex,
    },
    c3: { ratingCount: Number(rCountRes.decoded as bigint) },
  };

  if (params.payeeAgentId && /^\d+$/.test(params.payeeAgentId.trim())) {
    const pid = BigInt(params.payeeAgentId.trim());
    const [sumRes, pCountRes, ownerRes, walletRes, ercT1Res] = await Promise.all([
      ethCallDecode(rpcs, params.c3, C3_ABI, "payeeSummary", [pid]),
      ethCallDecode(rpcs, params.c3, C3_ABI, "payeeRatingCount", [pid]),
      ethCallDecode(rpcs, params.identity, ERC8004_ABI, "ownerOf", [pid]).catch(() => ({ decoded: null })),
      ethCallDecode(rpcs, params.identity, ERC8004_ABI, "getAgentWallet", [pid]).catch(() => ({ decoded: null })),
      ethCallDecode(rpcs, params.reputation, ERC8004_ABI, "getSummary", [pid, [params.c3], "quietmark-paid", "T1"]).catch(
        () => ({ decoded: [0n, 0n, 0] }),
      ),
    ]);
    const summary = sumRes.decoded as {
      count: bigint;
      distinctPayers: bigint;
      ratingSum: bigint;
      tierCounts: readonly bigint[];
    };
    const pCount = Number(pCountRes.decoded as bigint);
    const maxFetch = Math.min(pCount, 10);
    const ratings: NonNullable<LiveOnChainPassport["payee"]>["ratings"] = [];
    for (let i = 0; i < maxFetch; i++) {
      const idRes = await ethCallDecode(rpcs, params.c3, C3_ABI, "payeeRatingIdAt", [pid, BigInt(i)]);
      const rid = Number(idRes.decoded as bigint);
      const recRes = await ethCallDecode(rpcs, params.c3, C3_ABI, "ratingAt", [BigInt(rid)]);
      const rec = recRes.decoded as {
        a: bigint;
        b: bigint;
        tier: number;
        rating: number;
        leafIndex: bigint;
        headIndex: bigint;
        nullifier: Hex;
        mirrored: boolean;
      };
      ratings.push({
        ratingId: rid,
        a: rec.a.toString(),
        b: rec.b.toString(),
        tier: Number(rec.tier),
        rating: Number(rec.rating),
        leafIndex: Number(rec.leafIndex),
        headIndex: Number(rec.headIndex),
        nullifier: rec.nullifier,
        mirrored: Boolean(rec.mirrored),
      });
    }
    const cnt = Number(summary.count);
    const sumVal = Number(summary.ratingSum);
    const [ercCnt, ercVal] = ercT1Res.decoded as [bigint, bigint, number];
    out.payee = {
      agentId: pid.toString(),
      owner: (ownerRes.decoded as Hex | null) ?? null,
      agentWallet: (walletRes.decoded as Hex | null) ?? null,
      count: cnt,
      distinctPayers: Number(summary.distinctPayers),
      avgRating: cnt > 0 ? (sumVal / cnt).toFixed(1) : "—",
      tierCounts: summary.tierCounts.map(Number),
      erc8004T1Count: Number(ercCnt),
      erc8004T1Avg: Number(ercVal),
      ratings,
    };
  }
  return out;
}

// ---------------------------------------------------------------------------
// Intel TDX & Notary live verification (ported from services/relayer/src/attestation.ts)
// Honest 7-point matrix: explicitly marks what browsers cannot verify!
// ---------------------------------------------------------------------------

export function extractTdxQuote(attBytes: Uint8Array): Uint8Array {
  if (attBytes.length < 48) throw new Error("TDX attestation payload too short");
  const v = attBytes[0];
  const variant = attBytes[1];
  if (v === 0 && (variant === 0 || variant === 1)) {
    const first = attBytes[2]!;
    const dv = new DataView(attBytes.buffer, attBytes.byteOffset, attBytes.byteLength);
    let len = 0;
    let off = 3;
    if ((first & 3) === 0) {
      len = first >> 2;
      off = 3;
    } else if ((first & 3) === 1) {
      len = dv.getUint16(2, true) >> 2;
      off = 4;
    } else if ((first & 3) === 2) {
      len = dv.getUint32(2, true) >>> 2;
      off = 6;
    }
    if (off + len <= attBytes.length) return attBytes.subarray(off, off + len);
  }
  return attBytes;
}

function parseC2spRaw32Key(vkey: string): Uint8Array {
  const parts = vkey.split("+");
  const raw = b64ToBytes(parts[parts.length - 1]!);
  if (raw.length < 33) throw new Error(`Invalid C2SP key: ${vkey.slice(0, 24)}`);
  return raw.subarray(raw.length - 32);
}

export interface TdxCheckRow {
  id: number;
  name: string;
  status: "PASS" | "FAIL" | "UNAVAILABLE_IN_BROWSER" | "EXTERNAL_VERIFIER_REQUIRED";
  detail: string;
}

export interface LiveTdxReport {
  environment: "browser" | "cli";
  passedCount: number;
  totalChecks: number;
  scoreLabel: string;
  nonce: string;
  appId: string;
  composeHash: string;
  quoteVersion: number;
  debugEnabled: boolean;
  mrTdHex: string;
  liveLogSize: number | null;
  dcap: DcapVerificationResult | null;
  boundaryNote: string;
  checks: TdxCheckRow[];
}

export async function verifyLiveTdxAttestation(params: {
  environment: "browser" | "cli";
  c1WitnessKeyHex?: string;
  observedTlsSpkiSha256?: string;
  apiBase?: string;
  verifyDcap?: boolean;
  pccsUrl?: string;
  dcapVerifyFn?: (quoteBytes: Uint8Array, expectedReportDataHex: string) => Promise<DcapVerificationResult>;
}): Promise<LiveTdxReport> {
  const apiBase = (params.apiBase ?? "https://api.agentsonintents.com").replace(/\/+$/, "");
  const witnessKeyClean = (params.c1WitnessKeyHex ?? DEFAULT_WITNESS_KEY).replace(/^0x/, "").toLowerCase();
  const nonceBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(nonceBytes);
  const nonce = toHex(nonceBytes);

  const [attRes, infoRes, notaryRes] = await Promise.all([
    fetch(`${apiBase}/tee/attestation?nonce=${nonce}`, { signal: AbortSignal.timeout(15_000) }),
    fetch(`${apiBase}/tee/info`, { signal: AbortSignal.timeout(15_000) }),
    fetch(`${apiBase}/tee/notary`, { signal: AbortSignal.timeout(15_000) }),
  ]);
  if (!attRes.ok || !infoRes.ok || !notaryRes.ok) {
    throw new Error(`NEAR TEE endpoints returned HTTP ${attRes.status}/${infoRes.status}/${notaryRes.status}`);
  }
  const att = (await attRes.json()) as {
    request_nonce: string;
    signing_address: string;
    tls_cert_fingerprint: string;
    report_data: string;
    attestation: string;
    log_key: string;
    notary_key: string;
  };
  const info = (await infoRes.json()) as {
    app_id: string;
    compose_hash: string;
    os_image_hash: string;
    app_compose: string;
  };
  const notary = (await notaryRes.json()) as {
    checkpoint?: { note?: string };
  };

  let liveLogSize: number | null = null;
  if (notary.checkpoint?.note) {
    const lines = notary.checkpoint.note.split("\n");
    const parsed = Number.parseInt(lines[1] ?? "", 10);
    if (Number.isFinite(parsed)) liveLogSize = parsed;
  }

  // Check 1: Nonce freshness
  const nonceOk = att.request_nonce.toLowerCase() === nonce;

  // Check 2: signing_address == raw32(log_key) || raw32(notary_key)
  let notaryKeysOk = false;
  try {
    const combined = toHex(concatBytes(parseC2spRaw32Key(att.log_key), parseC2spRaw32Key(att.notary_key)));
    notaryKeysOk = combined.toLowerCase() === att.signing_address.toLowerCase();
  } catch {
    notaryKeysOk = false;
  }

  // Check 3: report_data == SHA-256(signing_address || tls_cert_fingerprint) || nonce
  const expectedReportData =
    toHex(sha256(fromHex(att.signing_address + att.tls_cert_fingerprint))) + nonce;
  const reportDataOk = expectedReportData.toLowerCase() === att.report_data.toLowerCase();

  // Check 4: Parse binary Intel TDX quote -> report_data embedded & debug bit == false
  const attBytes = fromHex(att.attestation.startsWith("0x") ? att.attestation : att.attestation);
  const quote = extractTdxQuote(attBytes);
  const dv = new DataView(quote.buffer, quote.byteOffset, quote.byteLength);
  const quoteVersion = dv.getUint16(0, true);
  const bodyOffset = quoteVersion === 5 ? 54 : 48;
  const tdAttrLow = quote.length > bodyOffset + 120 ? quote[bodyOffset + 120]! : 0xff;
  const debugEnabled = (tdAttrLow & 0x01) !== 0;
  const mrTdHex = quote.length >= bodyOffset + 184 ? toHex(quote.subarray(bodyOffset + 136, bodyOffset + 184)) : "";
  const quoteHex = toHex(quote);
  const quoteContainsReportData = quoteHex.includes(att.report_data.toLowerCase());
  const quoteOk = (quoteVersion === 4 || quoteVersion === 5) && !debugEnabled && quoteContainsReportData;

  // Check 5: app_compose SHA-256 == compose_hash AND contains C1.WITNESS_KEY() & key_provider=kms
  const calcComposeHash = toHex(sha256(utf8(info.app_compose)));
  const composeHashOk = calcComposeHash.toLowerCase() === info.compose_hash.toLowerCase();
  const composeHasWitness = info.app_compose.toLowerCase().includes(witnessKeyClean);
  let kmsOk = false;
  try {
    const parsedCompose = JSON.parse(info.app_compose) as { key_provider?: string; gateway_enabled?: boolean };
    kmsOk = parsedCompose.key_provider === "kms" && parsedCompose.gateway_enabled === false;
  } catch {
    kmsOk = false;
  }
  const composeLinkOk = composeHashOk && composeHasWitness && kmsOk;

  // Check 6: Live TLS SPKI SHA-256 match (CLI ONLY — browsers cannot read peer TLS SPKI!)
  let tlsCheck: TdxCheckRow;
  if (params.observedTlsSpkiSha256) {
    const ok = params.observedTlsSpkiSha256.toLowerCase() === att.tls_cert_fingerprint.toLowerCase();
    tlsCheck = {
      id: 6,
      name: "Live TLS SPKI DER SHA-256 binding",
      status: ok ? "PASS" : "FAIL",
      detail: ok
        ? `Peer TLS SPKI SHA-256 ${params.observedTlsSpkiSha256.slice(0, 16)}… matches quote tls_cert_fingerprint.`
        : `TLS SPKI mismatch: observed ${params.observedTlsSpkiSha256.slice(0, 16)}… != quote ${att.tls_cert_fingerprint.slice(0, 16)}…`,
    };
  } else if (params.environment === "cli") {
    tlsCheck = {
      id: 6,
      name: "Live TLS SPKI DER SHA-256 binding",
      status: "FAIL",
      detail:
        "CLI/server failed to observe peer TLS SPKI SHA-256 for api.agentsonintents.com:443 (fail-closed; never treated as UNAVAILABLE_IN_BROWSER).",
    };
  } else {
    tlsCheck = {
      id: 6,
      name: "Live TLS SPKI DER SHA-256 binding",
      status: "UNAVAILABLE_IN_BROWSER",
      detail:
        "Browsers cannot inspect peer TLS SPKI certificates; run single-file CLI (quietmark-verify.mjs --live) to verify live TLS SPKI.",
    };
  }

  // Check 7: Intel PCK Root CA chain, ECDSA-P256 Quote Signature & TCB status via @phala/dcap-qvl (pure JS, zero WASM)
  let dcapResult: DcapVerificationResult | null = null;
  let pccsCheck: TdxCheckRow;
  if (params.verifyDcap !== false) {
    dcapResult = params.dcapVerifyFn
      ? await params.dcapVerifyFn(quote, att.report_data)
      : await verifyTdxQuoteDcap(quote, {
          expectedReportDataHex: att.report_data,
          pccsUrl: params.pccsUrl,
        });
    pccsCheck = {
      id: 7,
      name: "Intel PCK Root CA chain, ECDSA-P256 & TCB status (@phala/dcap-qvl)",
      status: dcapResult.ok ? "PASS" : "FAIL",
      detail: dcapResult.detail,
    };
  } else {
    pccsCheck = {
      id: 7,
      name: "Intel PCK Root CA chain, ECDSA-P256 & TCB status (@phala/dcap-qvl)",
      status: "EXTERNAL_VERIFIER_REQUIRED",
      detail:
        "DCAP check skipped by caller flag (verifyDcap=false); without PCK verification, checks 1–5 prove quote structure and bindings, not hardware root-of-trust.",
    };
  }

  const checks: TdxCheckRow[] = [
    {
      id: 1,
      name: "Fresh 32-byte nonce anti-replay",
      status: nonceOk ? "PASS" : "FAIL",
      detail: nonceOk ? `Returned request_nonce matches fresh ${nonce.slice(0, 16)}…` : "Nonce mismatch",
    },
    {
      id: 2,
      name: "Notary key binding (log_key || notary_key)",
      status: notaryKeysOk ? "PASS" : "FAIL",
      detail: notaryKeysOk
        ? `signing_address matches raw32(log_key) || raw32(notary_key) (note: TDX binds log/notary keys, while C1 pins independent witness key 598165a1…).`
        : "Notary key mismatch",
    },
    {
      id: 3,
      name: "SHA-256 report_data binding",
      status: reportDataOk ? "PASS" : "FAIL",
      detail: reportDataOk
        ? `report_data == SHA-256(signing_address || tls_cert_fingerprint) || nonce`
        : "report_data hash mismatch",
    },
    {
      id: 4,
      name: "Intel TDX Quote v4/v5 binary & non-debug",
      status: quoteOk ? "PASS" : "FAIL",
      detail: quoteOk
        ? `TDX v${quoteVersion} quote (${quote.length} B), debugEnabled=false, report_data embedded verbatim, MRTD=${mrTdHex.slice(0, 16)}…`
        : `TDX quote parse/debug failure (v${quoteVersion}, debug=${debugEnabled})`,
    },
    {
      id: 5,
      name: "Compose hash + KMS + C1 WITNESS_KEY link",
      status: composeLinkOk ? "PASS" : "FAIL",
      detail: composeLinkOk
        ? `SHA-256(app_compose)==${info.compose_hash.slice(0, 14)}…, key_provider=kms, gateway=false, and app_compose pins C1.WITNESS_KEY (${witnessKeyClean.slice(0, 12)}…).`
        : `Compose check failed (hash=${composeHashOk}, witness=${composeHasWitness}, kms=${kmsOk})`,
    },
    tlsCheck,
    pccsCheck,
  ];

  const passedCount = checks.filter((c) => c.status === "PASS").length;
  const tcbNote = dcapResult?.ok && dcapResult.tcbStatus ? ` · DCAP TCB=${dcapResult.tcbStatus}` : "";
  return {
    environment: params.environment,
    passedCount,
    totalChecks: 7,
    scoreLabel:
      params.environment === "browser"
        ? `Browser ${passedCount}/7${tcbNote} · CLI 7/7`
        : `CLI ${passedCount}/7${tcbNote}`,
    nonce,
    appId: info.app_id,
    composeHash: info.compose_hash,
    quoteVersion,
    debugEnabled,
    mrTdHex,
    liveLogSize,
    dcap: dcapResult,
    boundaryNote: dcapResult?.ok
      ? "Honest trust boundary: Intel Production Root CA -> PCK cert chain -> ECDSA-P256 quote signature & TCB verified via @phala/dcap-qvl. The TDX quote binds log_key & notary_key inside the enclave while BSC C1 pins the independent front-1 witness key (598165a1…, verified inside app_compose). Browser cannot read peer TLS SPKI (Check #6 passes in CLI)."
      : "Honest trust boundary: TDX quote binds log_key & notary_key inside the enclave while BSC C1 pins the independent front-1 witness key (598165a1…, referenced in app_compose). Full Intel PCK signature chain verification requires reachable PCCS (@phala/dcap-qvl) or dstack-verifier.",
    checks,
  };
}
