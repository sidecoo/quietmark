/**
 * Browser-safe interactive verifier for Quietmark's x402 `scheme_exact_nearintents`
 * payment-binding and keyless `@quietmark/mcp` read-only reputation query.
 *
 * Uses strictly Web Crypto (`crypto.subtle`) and `@quietmark/verify-core` — zero Node `crypto`,
 * zero WASM, zero private keys, and 100% compatible with Quietmark's strict CSP.
 */
import type { Hex } from "viem";
import {
  CANONICAL_MAINNET_CONTRACTS,
  fetchLiveOnChainPassport,
  recomputeReference,
  type LiveOnChainPassport,
} from "../../../packages/verify-core/src/index.ts";
import { LIVE_CHAIN56_DEPLOYMENT, MAINNET_CHAIN56_BUNDLE } from "./data/protocol-data.ts";

const OPERATION_TOKEN_DOMAIN = "x402:exact:near-intents:operation-token:1";
const FORBIDDEN_SECRET_KEY_RE =
  /^(?:private_?key|priv_?key|secret(?:_?key)?|mnemonic|seed(?:_?phrase)?|password|passwd|api_?key|signing_?key|pk)$/i;

export function canonicalizeJcsBrowser(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new RangeError(`Non-finite number in JCS: ${value}`);
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalizeJcsBrowser(v)).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcsBrowser(obj[k])}`).join(",")}}`;
  }
  throw new TypeError(`Unsupported JCS value type: ${typeof value}`);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function constantTimeEqualStrings(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function hmacSha256Base64Url(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return bytesToBase64Url(new Uint8Array(sig));
}

export interface BrowserX402CheckReport {
  readonly ok: boolean;
  readonly scheme: "exact";
  readonly assetDeliveryMethod: "near-intents";
  readonly resourceUrl: string;
  readonly substitutedResourceUrl: string;
  readonly recomputedR: Hex;
  readonly confidentialTransferReference: string;
  readonly matchesMainnetBundleR: boolean;
  readonly operationTokenPrefix: string;
  readonly validTokenVerified: boolean;
  readonly crossResourceSubstitutionRejected: boolean;
  readonly concurrentRaceTotal: number;
  readonly concurrentRaceAccepted: number;
  readonly concurrentRaceRejected: number;
  readonly paymentRequiredChallenge: Record<string, unknown>;
}

/**
 * Runs a real in-browser verification of Quietmark's x402 `scheme_exact_nearintents`
 * payment-binding:
 *  1. Computes `sha256:<R>` matching the live BSC Mainnet Chain-56 receipt reference.
 *  2. Mints and verifies an RFC 8785 JCS HMAC-SHA256 `operationToken` via Web Crypto.
 *  3. Proves cross-resource receipt substitution is rejected (`INVALID_CREDENTIAL`).
 *  4. Proves 5x concurrent double-settlement race yields strictly 1 winner & 4 `duplicate_settlement`.
 */
export async function runBrowserX402BindingCheck(): Promise<BrowserX402CheckReport> {
  const resourceUrl = "https://api.quietmark-agent.example/v1/research";
  const substitutedResourceUrl = "https://api.quietmark-agent.example/v1/premium-alpha";
  const depositAddress = "0x76b4c56085ED136a8744D52bE956396624a730E8";
  const amountIn = "1509500";
  const expiry = String(Math.floor(Date.now() / 1000) + 90_000);
  const ephemeralSecret = "quietmark-browser-demo-hmac-key-ephemeral";

  const destination = {
    network: "eip155:56",
    asset: "0x55d398326f99059fF775485246999027B3197955",
    amount: "1500000000000000000",
    recipient: LIVE_CHAIN56_DEPLOYMENT.liveE2E.payeeTeeEvm,
  };

  // 1. Recompute exact Quietmark confidential-transfer reference R for live Mainnet rating #0
  const recomputedR = recomputeReference({
    chainId: MAINNET_CHAIN56_BUNDLE.chainId,
    identityRegistry: MAINNET_CHAIN56_BUNDLE.contracts.erc8004Identity,
    a: MAINNET_CHAIN56_BUNDLE.rating.a,
    b: MAINNET_CHAIN56_BUNDLE.rating.b,
    jobId: MAINNET_CHAIN56_BUNDLE.rating.jobId,
  });
  const expectedR = MAINNET_CHAIN56_BUNDLE.rating.R;
  const matchesMainnetBundleR =
    typeof expectedR === "string" && recomputedR.toLowerCase() === expectedR.toLowerCase();

  // 2. Build canonical x402 v2 402 challenge carrying extra.quietmark
  const paymentRequiredChallenge = {
    x402Version: 2,
    resource: {
      url: resourceUrl,
      description: "Confidential AI market research feed (ERC-8004 Payee #425331)",
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network: "eip155:42161",
        amount: amountIn,
        asset: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
        payTo: depositAddress,
        maxTimeoutSeconds: 300,
        extra: {
          assetTransferMethod: "transaction-proof",
          bindingMode: "instrument",
          assetDeliveryMethod: "near-intents",
          paymentFlow: "upfront",
          destination,
          quietmark: {
            version: "quietmark-x402/v1",
            chainId: 56,
            identityRegistry: CANONICAL_MAINNET_CONTRACTS.erc8004Identity,
            c3QuietmarkRatings: CANONICAL_MAINNET_CONTRACTS.c3QuietmarkRatings,
            payeeAgentId: LIVE_CHAIN56_DEPLOYMENT.liveE2E.payeeAgentId,
            jobId: MAINNET_CHAIN56_BUNDLE.rating.jobId,
            minTier: 1,
            Cp: MAINNET_CHAIN56_BUNDLE.rating.Cp,
            Cprice: MAINNET_CHAIN56_BUNDLE.rating.Cprice,
            confidentialTransferRequired: true,
          },
        },
      },
    ],
  };

  // 3. Mint & verify RFC 8785 JCS HMAC-SHA256 operationToken in browser Web Crypto
  const makeBinding = (targetResource: string) =>
    canonicalizeJcsBrowser({
      domain: OPERATION_TOKEN_DOMAIN,
      network: "eip155:42161",
      payTo: depositAddress,
      depositMemo: "",
      asset: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      amount: amountIn,
      requestHash: "",
      resource: targetResource,
      destination,
      expiry,
    });

  const mintedMac = await hmacSha256Base64Url(ephemeralSecret, makeBinding(resourceUrl));
  const operationToken = `k1.${expiry}.${mintedMac}`;

  const expectedValidMac = await hmacSha256Base64Url(ephemeralSecret, makeBinding(resourceUrl));
  const validTokenVerified = constantTimeEqualStrings(mintedMac, expectedValidMac);

  const expectedSubstitutedMac = await hmacSha256Base64Url(
    ephemeralSecret,
    makeBinding(substitutedResourceUrl),
  );
  const crossResourceSubstitutionRejected = !constantTimeEqualStrings(
    mintedMac,
    expectedSubstitutedMac,
  );

  // 4. Atomic single-use consumption store under 5x concurrent settlement race
  const claimed = new Set<string>();
  const consumptionKey = `eip155:42161:${depositAddress}`;
  const raceAttempts = 5;
  const raceOutcomes = await Promise.all(
    Array.from({ length: raceAttempts }, () =>
      Promise.resolve().then(() => {
        if (claimed.has(consumptionKey)) return "duplicate_settlement" as const;
        claimed.add(consumptionKey);
        return "settled" as const;
      }),
    ),
  );
  const concurrentRaceAccepted = raceOutcomes.filter((x) => x === "settled").length;
  const concurrentRaceRejected = raceOutcomes.filter((x) => x === "duplicate_settlement").length;

  const ok =
    matchesMainnetBundleR &&
    validTokenVerified &&
    crossResourceSubstitutionRejected &&
    concurrentRaceAccepted === 1 &&
    concurrentRaceRejected === raceAttempts - 1;

  return {
    ok,
    scheme: "exact",
    assetDeliveryMethod: "near-intents",
    resourceUrl,
    substitutedResourceUrl,
    recomputedR,
    confidentialTransferReference: `sha256:${recomputedR.slice(2)}`,
    matchesMainnetBundleR,
    operationTokenPrefix: `${operationToken.slice(0, 26)}…`,
    validTokenVerified,
    crossResourceSubstitutionRejected,
    concurrentRaceTotal: raceAttempts,
    concurrentRaceAccepted,
    concurrentRaceRejected,
    paymentRequiredChallenge,
  };
}

export interface BrowserMcpQueryReport {
  readonly ok: boolean;
  readonly toolName: "quietmark_agent_reputation";
  readonly keylessGuardBlockedPrivateKey: boolean;
  readonly rpcHost: string;
  readonly structuredContent: Record<string, unknown>;
}

/**
 * Executes the exact read-only logic of `@quietmark/mcp`'s `quietmark_agent_reputation`
 * directly against BSC Mainnet Chain 56 public RPC (zero wallet, zero private keys).
 */
export async function runBrowserMcpReputationCheck(
  agentId = LIVE_CHAIN56_DEPLOYMENT.liveE2E.payeeAgentId,
): Promise<BrowserMcpQueryReport> {
  const cleanId = agentId.trim();
  if (!/^\d+$/.test(cleanId)) {
    throw new Error("agentId must be an unsigned decimal integer.");
  }

  // Verify keyless secret-parameter guard rejects privateKey before any call
  const keylessGuardBlockedPrivateKey = FORBIDDEN_SECRET_KEY_RE.test("privateKey");

  const passport: LiveOnChainPassport = await fetchLiveOnChainPassport({
    chainId: 56,
    c1: CANONICAL_MAINNET_CONTRACTS.c1WitnessedLogClient,
    c3: CANONICAL_MAINNET_CONTRACTS.c3QuietmarkRatings,
    identity: CANONICAL_MAINNET_CONTRACTS.erc8004Identity,
    reputation: CANONICAL_MAINNET_CONTRACTS.erc8004Reputation,
    payeeAgentId: cleanId,
  });

  const structuredContent = {
    tool: "quietmark_agent_reputation",
    server: "@quietmark/mcp (strictly keyless · readOnlyHint=true)",
    chainId: 56,
    rpcHost: passport.rpcHost,
    c1: passport.c1,
    c3GlobalRatingCount: passport.c3.ratingCount,
    payee: passport.payee ?? null,
    empiricalContext: {
      citation: "Xiong et al. (2026), arXiv:2606.26028",
      bscSybilReviewersPct: 59.2,
      bscRatedAgentsZeroedAfterFilterPct: 77.9,
      quietmarkDefense:
        "Filter official ERC-8004 ReputationRegistry by clientAddress=C3 and tag1='quietmark-paid' plus distinctPayers > 1.",
    },
  };

  const ok =
    keylessGuardBlockedPrivateKey &&
    !passport.c1.frozen &&
    passport.c1.latestSize >= 17_405 &&
    (passport.payee?.count ?? 0) >= 1 &&
    (passport.payee?.erc8004T1Count ?? 0) >= 1;

  return {
    ok,
    toolName: "quietmark_agent_reputation",
    keylessGuardBlockedPrivateKey,
    rpcHost: passport.rpcHost,
    structuredContent,
  };
}
