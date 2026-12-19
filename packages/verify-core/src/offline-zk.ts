/**
 * Air-gapped offline UltraHonk ZK verifier for Node / CLI (zero network CRS download).
 * Embeds the canonical 1,888-byte receipt verification key (SHA-256: 9f8898e2…6e6954)
 * and the 192-byte BN254 G1/G2 SRS verification points matching contracts/src/verifier/HonkVerifier.sol.
 * Dynamically loads @aztec-foundation/bb.js when present in node_modules.
 */
import type { Hex } from "viem";
import { b64ToBytes, fromHex, sha256, toHex } from "./index.ts";

export const CANONICAL_RECEIPT_VK_SHA256 =
  "9f8898e2782efc77c92dcd27f3b79724d18dee5cedc6d9a1a78f6fe1667e6954" as const;

/** Canonical packages/prover/circuit/quietmark_receipt.vk (1,888 B, bb 6.0.0 -t evm). */
const CANONICAL_RECEIPT_VK_B64 =
  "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";

/** Standard BN254 G1 generator (1, 2) in 64-byte uncompressed big-endian form. */
const BN254_G1_GENERATOR_HEX =
  "00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000002";

/** Standard Aztec/Ignition BN254 G2 SRS verification point (128 B, matches HonkVerifier.sol). */
const BN254_G2_SRS_HEX =
  "0118c4d5b837bcc2bc89b5b398b5974e9f5944073b32078b7e231fec938883b0260e01b251f6f1c7e7ff4e580791dee8ea51d87a358e038b4efe30fac09383c122febda3c0c0632a56475b4214e5615e11e6dd3f96e6cea2854a87d4dacc5e5504fc6369f7110fe3d25156c1bb9a72859cf2a04641f99ba4ee413c80da6a5fe4";

let cachedVk: Uint8Array | null = null;

export function getCanonicalReceiptVk(): Uint8Array {
  if (!cachedVk) {
    const vk = b64ToBytes(CANONICAL_RECEIPT_VK_B64);
    const digest = toHex(sha256(vk));
    if (digest !== CANONICAL_RECEIPT_VK_SHA256) {
      throw new Error(`Embedded VK checksum mismatch: ${digest} != ${CANONICAL_RECEIPT_VK_SHA256}`);
    }
    cachedVk = vk;
  }
  return cachedVk;
}

export type OfflineZkProbeResult =
  | {
      available: true;
      verified: boolean;
      elapsedMs: number;
      mode: string;
    }
  | {
      available: false;
      reason: string;
    };

/**
 * Verifies a 9,536-byte Quietmark UltraHonk ZK proof completely offline via @aztec-foundation/bb.js WASM.
 * Uses only the embedded 1,888 B canonical VK and 192 B BN254 G1/G2 SRS points (zero network calls).
 */
export async function verifyUltraHonkOffline(
  proofBytes: Uint8Array,
  publicInputs: readonly Hex[],
): Promise<OfflineZkProbeResult> {
  let bbMod: {
    Barretenberg: {
      "new": (options?: Record<string, unknown>) => Promise<{
        srsInitSrs(args: { pointsBuf: Uint8Array; numPoints: number; g2Point: Uint8Array }): Promise<unknown>;
        destroy(): Promise<void>;
      }>;
    };
    BackendType: { Wasm: unknown };
    UltraHonkVerifierBackend: new (api: unknown) => {
      verifyProof(
        proofData: { proof: Uint8Array; publicInputs: string[]; verificationKey: Uint8Array },
        options?: { verifierTarget?: string },
      ): Promise<boolean>;
    };
  };

  try {
    const modName = "@aztec-foundation/bb.js";
    bbMod = (await import(modName)) as typeof bbMod;
  } catch (err) {
    return {
      available: false,
      reason: `@aztec-foundation/bb.js not installed (${err instanceof Error ? err.message : String(err)})`,
    };
  }

  const vk = getCanonicalReceiptVk();
  const g1 = fromHex(BN254_G1_GENERATOR_HEX);
  const g2 = fromHex(BN254_G2_SRS_HEX);
  const t0 = Date.now();
  const api = await bbMod.Barretenberg.new({
    backend: bbMod.BackendType.Wasm,
    threads: 1,
    skipSrsInit: true,
  });
  try {
    await api.srsInitSrs({ pointsBuf: g1, numPoints: 1, g2Point: g2 });
    const backend = new bbMod.UltraHonkVerifierBackend(api);
    const verified = await backend.verifyProof(
      {
        proof: proofBytes,
        publicInputs: [...publicInputs],
        verificationKey: vk,
      },
      { verifierTarget: "evm" },
    );
    return {
      available: true,
      verified: Boolean(verified),
      elapsedMs: Date.now() - t0,
      mode: `bb.js-wasm-offline (air-gapped VK ${CANONICAL_RECEIPT_VK_SHA256.slice(0, 8)}…)`,
    };
  } finally {
    await api.destroy();
  }
}
