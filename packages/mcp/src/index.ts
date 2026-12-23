/**
 * Keyless, Read-Only & Verification MCP Server Core for Quietmark (@quietmark/mcp).
 *
 * Security invariant:
 *   - NEVER accepts, reads, stores, or signs with private keys, mnemonics, or API secrets.
 *   - NEVER broadcasts transactions or mutates on-chain state.
 *   - Exposes 4 read-only / verification / x402-challenge tools over MCP JSON-RPC 2.0.
 */
import crypto from "node:crypto";
import tls from "node:tls";
import type { Hex } from "viem";
import {
  CANONICAL_MAINNET_CONTRACTS,
  CANONICAL_TESTNET_CONTRACTS,
  DEFAULT_WITNESS_KEY,
  fetchBundleFromTxHash,
  fetchLiveOnChainPassport,
  fromHex,
  recomputeReference,
  verifyBundleLiveOnChain,
  verifyBundleOffline,
  verifyLiveTdxAttestation,
  type LiveOnChainPassport,
  type LiveTdxReport,
  type QuietmarkProofBundle,
  type TamperMode,
} from "@quietmark/verify-core";
import { verifyUltraHonkOffline } from "../../verify-core/src/offline-zk.ts";
import mainnetBundleJson from "../../verify-core/fixtures/mainnet-chain56-bundle.json" with { type: "json" };
import {
  buildUnquotedPaymentRequired,
  type NearIntentsDestination,
  type UnquotedOriginOffer,
} from "@quietmark/x402-adapter";

export const MCP_SERVER_INFO = {
  name: "@quietmark/mcp",
  version: "0.1.0",
} as const;

export const MCP_SUPPORTED_PROTOCOL_VERSIONS = ["2025-03-26", "2024-11-05"] as const;

const FORBIDDEN_SECRET_KEY_RE =
  /^(?:private_?key|priv_?key|secret(?:_?key)?|mnemonic|seed(?:_?phrase)?|password|passwd|api_?key|signing_?key|pk)$/i;

const ALLOWED_PCCS_HOSTS = new Set([
  "pccs.phala.network",
  "api.trustedservices.intel.com",
]);

function validateAllowedPccsUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid pccsUrl: '${rawUrl}'`);
  }
  if (parsed.protocol !== "https:" || !ALLOWED_PCCS_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error(
      `Refused untrusted pccsUrl host '${parsed.hostname}': only HTTPS hosts in [${Array.from(ALLOWED_PCCS_HOSTS).join(", ")}] are allowed.`,
    );
  }
  return parsed.toString();
}

function assertNoSecretFields(obj: unknown, path = "arguments"): void {
  if (!obj || typeof obj !== "object") return;
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => assertNoSecretFields(item, `${path}[${idx}]`));
    return;
  }
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (FORBIDDEN_SECRET_KEY_RE.test(k)) {
      throw new Error(
        `Refused forbidden secret parameter '${path}.${k}': @quietmark/mcp is strictly keyless and never accepts private keys, API keys, passwords, or mnemonics.`,
      );
    }
    assertNoSecretFields(v, `${path}.${k}`);
  }
}

export interface McpToolDefinition {
  name: string;
  description: string;
  annotations: {
    readOnlyHint: true;
    destructiveHint: false;
    idempotentHint: boolean;
    openWorldHint: boolean;
  };
  inputSchema: Record<string, unknown>;
}

export const QUIETMARK_MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "quietmark_agent_reputation",
    description:
      "Read-only BSC Mainnet (56) or Testnet (97) ERC-8004 agent reputation lookup via Quietmark C3 + official ERC-8004 ReputationRegistry (filtered by tag1='quietmark-paid' to defeat the 59.2% BSC Sybil reviewer baseline measured in arXiv:2606.26028). Keyless; zero gas.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["agentId"],
      properties: {
        agentId: {
          type: "string",
          pattern: "^[0-9]+$",
          description: "ERC-8004 agentId on BSC (e.g. '425331' on Mainnet Chain 56).",
        },
        chainId: {
          type: "integer",
          enum: [56, 97],
          default: 56,
          description: "Target BSC chain ID (56 = Mainnet, 97 = Testnet).",
        },
      },
    },
  },
  {
    name: "quietmark_verify_receipt",
    description:
      "Fail-closed cryptographic verifier for a Quietmark proof bundle or live BSC C3.submit() tx hash. Offline mode verifies Witness Ed25519, RFC 6962 inclusion, recomputed R & NEAR TEE EIP-712 signers, and air-gapped Noir UltraHonk pairing via bb.js WASM. Live mode also verifies C1/C2/C3 & official ERC-8004 directly via BSC RPC.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        mode: {
          type: "string",
          enum: ["offline", "live"],
          default: "offline",
          description: "offline = local cryptography + air-gapped bb.js UltraHonk; live = also query BSC C1/C2/C3 & ERC-8004.",
        },
        useBundledMainnetSample: {
          type: "boolean",
          default: false,
          description: "Set true to verify the embedded BSC Mainnet leaf #17,394 proof bundle.",
        },
        bundle: {
          type: "object",
          description: "Optional QuietmarkProofBundle JSON object to verify.",
        },
        submitTxHash: {
          type: "string",
          pattern: "^0x[0-9a-fA-F]{64}$",
          description: "Optional live BSC C3.submit() tx hash to decode directly from calldata (live mode).",
        },
        submitHeadTxHash: {
          type: "string",
          pattern: "^0x[0-9a-fA-F]{64}$",
          description: "Optional C1.submitHead() tx hash to also decode witness nonce & Ed25519 signature.",
        },
        chainId: {
          type: "integer",
          enum: [56, 97],
          default: 56,
        },
        tamper: {
          type: "string",
          enum: ["none", "tier", "merkle", "proof"],
          default: "none",
          description: "Optional 1-byte tamper simulation to test fail-closed cryptographic rejection.",
        },
      },
    },
  },
  {
    name: "quietmark_tdx_status",
    description:
      "Live NEAR Intents Intel TDX enclave attestation verifier: generates a fresh 32-byte nonce, checks /tee/attestation + /tee/info + /tee/notary, verifies live TLS SPKI SHA-256, and verifies Intel Production Root CA -> PCK cert chain -> ECDSA-P256 quote signature -> TCB status via @phala/dcap-qvl (up to 7/7).",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        verifyDcap: {
          type: "boolean",
          default: true,
          description: "Run full Intel DCAP PCK Root CA & TCB collateral verification via @phala/dcap-qvl.",
        },
        pccsUrl: {
          type: "string",
          description: "Optional custom PCCS URL (defaults to https://pccs.phala.network).",
        },
      },
    },
  },
  {
    name: "quietmark_build_x402_challenge",
    description:
      "Keyless HTTP 402 challenge builder conforming to x402 v2 scheme_exact_nearintents (merged 2026-12-21). Emits the unquoted PAYMENT-REQUIRED JSON + Base64 header and optional Quietmark EIP-712 Invoice commitment skeleton + confidential transfer reference sha256:<R> without holding any private key.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["resourceUrl", "destination", "origins"],
      properties: {
        resourceUrl: { type: "string", description: "Protected HTTP(S) resource URL." },
        description: { type: "string", description: "Optional human-readable description of the resource." },
        mimeType: { type: "string", default: "application/json" },
        destination: {
          type: "object",
          required: ["network", "asset", "amount", "recipient"],
          properties: {
            network: { type: "string", description: "Destination CAIP-2 network (e.g. 'eip155:56')." },
            asset: { type: "string", description: "Destination asset address/identifier." },
            amount: { type: "string", pattern: "^[1-9][0-9]{0,37}$", description: "Exact destination amount in base units." },
            recipient: { type: "string", description: "Merchant recipient address on destination network." },
          },
        },
        origins: {
          type: "array",
          minItems: 1,
          items: {
            type: "object",
            required: ["network", "indicativeAmount", "asset"],
            properties: {
              network: { type: "string" },
              indicativeAmount: { type: "string", pattern: "^[1-9][0-9]{0,37}$" },
              asset: { type: "string" },
              maxTimeoutSeconds: { type: "integer", minimum: 30, default: 300 },
              requestHash: { type: "string" },
            },
          },
        },
        quietmark: {
          type: "object",
          description: "Optional Quietmark ERC-8004 invoice commitments (zero private keys; merchant signs Invoice externally in NEAR TEE).",
          required: ["payeeAgentId", "jobId", "minTier", "Cp", "Cprice"],
          properties: {
            chainId: { type: "integer", enum: [56, 97], default: 56 },
            payeeAgentId: { type: "string", pattern: "^[0-9]+$" },
            payerAgentId: { type: "string", pattern: "^[0-9]+$", description: "Optional buyer agentId to precompute confidential transfer reference sha256:<R>." },
            jobId: { type: "string", pattern: "^0x[0-9a-fA-F]{64}$" },
            minTier: { type: "integer", minimum: 0, maximum: 4 },
            Cp: { type: "string", pattern: "^0x[0-9a-fA-F]{64}$" },
            Cprice: { type: "string", pattern: "^0x[0-9a-fA-F]{64}$" },
          },
        },
      },
    },
  },
];

export interface QuietmarkMcpDeps {
  fetchPassport?: typeof fetchLiveOnChainPassport;
  verifyTdx?: typeof verifyLiveTdxAttestation;
  measureTlsSpki?: (host?: string, port?: number) => Promise<string>;
}

async function defaultMeasureTlsSpki(host = "api.agentsonintents.com", port = 443): Promise<string> {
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

export async function executeQuietmarkTool(
  name: string,
  rawArgs: Record<string, unknown> | undefined,
  deps: QuietmarkMcpDeps = {},
): Promise<{ isError?: boolean; structuredContent: Record<string, unknown>; text: string }> {
  const args = rawArgs ?? {};
  assertNoSecretFields(args);

  if (name === "quietmark_agent_reputation") {
    const agentId = String(args.agentId ?? "").trim();
    if (!/^\d+$/.test(agentId)) {
      throw new Error("agentId must be an unsigned decimal integer string.");
    }
    const chainId = args.chainId === 97 ? 97 : 56;
    const contracts = chainId === 56 ? CANONICAL_MAINNET_CONTRACTS : CANONICAL_TESTNET_CONTRACTS;
    const fetchPassport = deps.fetchPassport ?? fetchLiveOnChainPassport;
    const passport: LiveOnChainPassport = await fetchPassport({
      chainId,
      c1: contracts.c1WitnessedLogClient,
      c3: contracts.c3QuietmarkRatings,
      identity: contracts.erc8004Identity,
      reputation: contracts.erc8004Reputation,
      payeeAgentId: agentId,
    });
    const out = {
      chainId,
      rpcHost: passport.rpcHost,
      contracts,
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
    return { structuredContent: out, text: JSON.stringify(out, null, 2) };
  }

  if (name === "quietmark_verify_receipt") {
    const mode = args.mode === "live" ? "live" : "offline";
    const tamper = (["none", "tier", "merkle", "proof"].includes(String(args.tamper))
      ? String(args.tamper)
      : "none") as TamperMode;
    const chainId = args.chainId === 97 ? 97 : 56;

    let bundle: QuietmarkProofBundle;
    let source: string;
    if (typeof args.submitTxHash === "string" && args.submitTxHash.trim().length > 0) {
      const fetched = await fetchBundleFromTxHash({
        submitTxHash: args.submitTxHash.trim() as Hex,
        submitHeadTxHash:
          typeof args.submitHeadTxHash === "string" ? (args.submitHeadTxHash.trim() as Hex) : undefined,
        chainId,
      });
      bundle = fetched.bundle;
      source = `onchain-calldata:${args.submitTxHash.trim()} (${fetched.rpcHost})`;
    } else if (args.bundle && typeof args.bundle === "object") {
      bundle = args.bundle as QuietmarkProofBundle;
      source = "caller-supplied-bundle";
    } else if (args.useBundledMainnetSample === true) {
      bundle = mainnetBundleJson as unknown as QuietmarkProofBundle;
      source = "embedded-mainnet-chain56-leaf-17394";
    } else {
      throw new Error("Provide one of: bundle, submitTxHash, or useBundledMainnetSample=true.");
    }

    const offline = await verifyBundleOffline(bundle, {
      tamper,
      verifyZkFn:
        mode === "offline"
          ? async (proofBytes, publicInputs) => {
              const res = await verifyUltraHonkOffline(proofBytes, publicInputs);
              if (!res.available) {
                throw new Error(res.reason);
              }
              return { verified: res.verified, elapsedMs: res.elapsedMs, mode: res.mode };
            }
          : undefined,
    });

    const liveAnchor =
      mode === "live"
        ? await verifyBundleLiveOnChain(bundle, offline.recomputedPublicInputs)
        : null;
    if (liveAnchor) {
      offline.checks.zkProof = {
        status: liveAnchor.c2HonkVerifyOk ? "VERIFIED_LIVE" : "INVALID",
        detail: liveAnchor.c2HonkVerifyOk
          ? `Verified TRUE by live BSC C2 HonkVerifier via ${liveAnchor.rpcHost}.`
          : `REJECTED by live BSC C2 HonkVerifier via ${liveAnchor.rpcHost}.`,
        verifierMode: "bsc-live-c2",
      };
    }

    const witnessOk = offline.checks.witness.status === "VALID";
    const inclusionOk = offline.checks.inclusion.status === "VALID";
    const bindingsOk = offline.checks.bindingsAndEip712.status === "VALID";
    const zkOk =
      offline.checks.zkProof.status === "VALID" || offline.checks.zkProof.status === "VERIFIED_LIVE";
    const anchorOk = !liveAnchor || liveAnchor.allOk;
    const ok = witnessOk && inclusionOk && bindingsOk && zkOk && anchorOk;

    const out = {
      ok,
      verdict: ok ? (mode === "live" ? "PASS" : "PASS (OFFLINE)") : "FAIL",
      mode,
      source,
      tamperMode: tamper,
      chainId: bundle.chainId,
      checks: offline.checks,
      liveAnchor,
      recomputedR: offline.recomputedR,
      recoveredInvoiceSigner: offline.recoveredInvoiceSigner,
      recoveredRatingSigner: offline.recoveredRatingSigner,
    };
    return { isError: false, structuredContent: out, text: JSON.stringify(out, null, 2) };
  }

  if (name === "quietmark_tdx_status") {
    const verifyDcap = args.verifyDcap !== false;
    const pccsUrl =
      typeof args.pccsUrl === "string" && args.pccsUrl.trim()
        ? validateAllowedPccsUrl(args.pccsUrl.trim())
        : undefined;
    const measureTls = deps.measureTlsSpki ?? defaultMeasureTlsSpki;
    const runTdx = deps.verifyTdx ?? verifyLiveTdxAttestation;
    let tlsSpki: string | undefined;
    try {
      tlsSpki = await measureTls("api.agentsonintents.com", 443);
    } catch {
      tlsSpki = undefined;
    }
    const report: LiveTdxReport = await runTdx({
      environment: "cli",
      c1WitnessKeyHex: DEFAULT_WITNESS_KEY,
      observedTlsSpkiSha256: tlsSpki,
      verifyDcap,
      pccsUrl,
    });
    const out = report as unknown as Record<string, unknown>;
    return { structuredContent: out, text: JSON.stringify(out, null, 2) };
  }

  if (name === "quietmark_build_x402_challenge") {
    const resourceUrl = String(args.resourceUrl ?? "");
    const description = typeof args.description === "string" ? args.description : undefined;
    const mimeType = typeof args.mimeType === "string" ? args.mimeType : "application/json";
    const destination = args.destination as NearIntentsDestination;
    const origins = args.origins as UnquotedOriginOffer[];
    const qmIn = args.quietmark as
      | {
          chainId?: 56 | 97;
          payeeAgentId: string;
          payerAgentId?: string;
          jobId: Hex;
          minTier: number;
          Cp: Hex;
          Cprice: Hex;
        }
      | undefined;

    let quietmarkArg:
      | {
          chainId: number;
          identityRegistry: Hex;
          c3QuietmarkRatings: Hex;
          payeeAgentId: string;
          jobId: Hex;
          minTier: number;
          Cp: Hex;
          Cprice: Hex;
        }
      | undefined;
    let precomputedReference: { R: Hex; confidentialTransferReference: string } | null = null;

    if (qmIn) {
      const chainId = qmIn.chainId === 97 ? 97 : 56;
      const contracts = chainId === 56 ? CANONICAL_MAINNET_CONTRACTS : CANONICAL_TESTNET_CONTRACTS;
      quietmarkArg = {
        chainId,
        identityRegistry: contracts.erc8004Identity,
        c3QuietmarkRatings: contracts.c3QuietmarkRatings,
        payeeAgentId: qmIn.payeeAgentId,
        jobId: qmIn.jobId,
        minTier: qmIn.minTier,
        Cp: qmIn.Cp,
        Cprice: qmIn.Cprice,
      };
      if (qmIn.payerAgentId) {
        if (qmIn.payerAgentId === qmIn.payeeAgentId) {
          throw new Error("Self-rating forbidden: payerAgentId must differ from payeeAgentId.");
        }
        const R = recomputeReference({
          chainId,
          identityRegistry: contracts.erc8004Identity,
          a: qmIn.payerAgentId,
          b: qmIn.payeeAgentId,
          jobId: qmIn.jobId,
        });
        precomputedReference = { R, confidentialTransferReference: `sha256:${R.slice(2)}` };
      }
    }

    const built = buildUnquotedPaymentRequired({
      resource: { url: resourceUrl, ...(description ? { description } : {}), mimeType },
      destination,
      origins,
      ...(quietmarkArg ? { quietmark: quietmarkArg } : {}),
    });

    const out = {
      keylessNote:
        "Challenge built without private keys. If using Quietmark Invoice signing, sign the EIP-712 Invoice externally inside your NEAR TEE enclave.",
      httpStatus: built.status,
      headers: built.headers,
      paymentRequired: built.paymentRequired,
      precomputedReference,
    };
    return { structuredContent: out, text: JSON.stringify(out, null, 2) };
  }

  throw new Error(`Unknown tool '${name}'`);
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

/** Handles one MCP JSON-RPC 2.0 request/notification. Returns null for notifications. */
export async function handleMcpRequest(
  req: unknown,
  deps: QuietmarkMcpDeps = {},
): Promise<JsonRpcResponse | null> {
  if (!req || typeof req !== "object" || Array.isArray(req)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request (expected JSON object)." },
    };
  }
  const typed = req as JsonRpcRequest;
  const isNotification = typed.id === undefined;
  const id = typed.id ?? null;

  if (typed.jsonrpc !== "2.0" || typeof typed.method !== "string") {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request." },
    };
  }

  if (typed.method === "notifications/initialized" || typed.method === "notifications/cancelled") {
    return null;
  }

  if (typed.method === "initialize") {
    const requested = typeof typed.params?.protocolVersion === "string" ? typed.params.protocolVersion : "2025-03-26";
    const protocolVersion = (MCP_SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
      ? requested
      : MCP_SUPPORTED_PROTOCOL_VERSIONS[0];
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: MCP_SERVER_INFO,
        instructions:
          "Keyless read-only & verification MCP server for Quietmark (BSC Mainnet ERC-8004 reputation, offline/live UltraHonk receipt verification, live NEAR Intel TDX DCAP check, and x402 scheme_exact_nearintents challenge builder). Never pass private keys.",
      },
    };
  }

  if (typed.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (typed.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: QUIETMARK_MCP_TOOLS },
    };
  }

  if (typed.method === "tools/call") {
    const toolName = typeof typed.params?.name === "string" ? typed.params.name : "";
    const toolArgs = (typed.params?.arguments ?? {}) as Record<string, unknown>;
    try {
      const res = await executeQuietmarkTool(toolName, toolArgs, deps);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: res.text }],
          structuredContent: res.structuredContent,
          isError: Boolean(res.isError),
        },
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: `Error: ${message}` }],
          isError: true,
        },
      };
    }
  }

  if (isNotification) return null;
  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${typed.method}` },
  };
}

export { fromHex };
