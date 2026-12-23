/**
 * Quietmark x402 v2 Protocol Adapter for `scheme_exact_nearintents`
 * Implements `x402-foundation/x402/specs/schemes/exact/scheme_exact_nearintents.md`
 * (merged 2026-12-21) with optional Quietmark confidential-receipt + ERC-8004 reputation bridge.
 *
 * Strictly keyless: never holds private keys or broadcasts on-chain transactions.
 */
import crypto from "node:crypto";
import { recoverAddress, type Hex } from "viem";
import {
  CANONICAL_MAINNET_CONTRACTS,
  CANONICAL_TESTNET_CONTRACTS,
  TIER_LABELS,
  TIER_MIN_UNITS,
  TIER_TAGS,
  computeInvoiceDigest,
  fetchLiveOnChainPassport,
  recomputeReference,
  type LiveOnChainPassport,
} from "@quietmark/verify-core";

export const X402_VERSION = 2 as const;
export const X402_SCHEME_EXACT = "exact" as const;
export const X402_PAY_TO_UNRESOLVED = "x402:unresolved" as const;
export const X402_ASSET_TRANSFER_METHOD = "transaction-proof" as const;
export const X402_BINDING_MODE = "instrument" as const;
export const X402_ASSET_DELIVERY_METHOD = "near-intents" as const;
export const X402_PAYMENT_FLOW = "upfront" as const;
export const OPERATION_TOKEN_DOMAIN = "x402:exact:near-intents:operation-token:1" as const;
export const MIN_OPERATION_TOKEN_GRACE_SECS = 86_400; // 24 hours per Timing section

export const X402_HEADERS = {
  PAYMENT_REQUIRED: "PAYMENT-REQUIRED",
  PAYMENT_SIGNATURE: "PAYMENT-SIGNATURE",
  PAYMENT_RESPONSE: "PAYMENT-RESPONSE",
} as const;

export const X402_ERROR_CODES = {
  REQUIREMENTS_UNRESOLVED: "requirements_unresolved",
  SETTLEMENT_PENDING: "settlement_pending",
  DUPLICATE_SETTLEMENT: "duplicate_settlement",
  INVALID_CREDENTIAL: "invalid_exact_transaction_proof_credential",
  INSUFFICIENT_AMOUNT: "invalid_exact_transaction_proof_insufficient_amount",
  INVALID_QUOTE_REQUEST: "invalid_exact_near_intents_quote_request",
  QUOTE_UNAVAILABLE: "invalid_exact_near_intents_quote_unavailable",
  QUOTE_MISMATCH: "invalid_exact_near_intents_quote_mismatch",
  PAYMENT_FAILED: "invalid_exact_near_intents_payment_failed",
} as const;

export type X402ErrorCode = (typeof X402_ERROR_CODES)[keyof typeof X402_ERROR_CODES];

export type OneClickStatus =
  | "KNOWN_DEPOSIT_TX"
  | "PENDING_DEPOSIT"
  | "PROCESSING"
  | "INCOMPLETE_DEPOSIT"
  | "SUCCESS"
  | "REFUNDED"
  | "FAILED"
  | "KYT_BLOCKED";

export const ONECLICK_PENDING_STATUSES: ReadonlySet<OneClickStatus> = new Set([
  "KNOWN_DEPOSIT_TX",
  "PENDING_DEPOSIT",
  "PROCESSING",
  "INCOMPLETE_DEPOSIT",
]);

export const ONECLICK_TERMINAL_FAILURE_STATUSES: ReadonlySet<OneClickStatus> = new Set([
  "REFUNDED",
  "FAILED",
  "KYT_BLOCKED",
]);

/** Canonical Quietmark 5 USD stablecoins allowlist (matches SPEC §6 & Noir receipt circuit). */
export const QUIETMARK_SUPPORTED_STABLECOINS = [
  { index: 0, assetId: "nep141:bsc-0x55d398326f99059ff775485246999027b3197955.omft.near", symbol: "USDT", network: "eip155:56", decimals: 18 },
  { index: 1, assetId: "nep141:bsc-0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d.omft.near", symbol: "USDC", network: "eip155:56", decimals: 18 },
  { index: 2, assetId: "nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1", symbol: "USDC", network: "near:mainnet", decimals: 6 },
  { index: 3, assetId: "nep141:usdt.tether-token.near", symbol: "USDT", network: "near:mainnet", decimals: 6 },
  { index: 4, assetId: "nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near", symbol: "USDC", network: "eip155:8453", decimals: 6 },
] as const;

export interface X402Resource {
  url: string;
  description?: string;
  mimeType?: string;
}

export interface NearIntentsDestination {
  network: string;
  asset: string;
  amount: string;
  recipient: string;
}

/**
 * Optional Quietmark extension inside `accepts[].extra.quietmark`.
 * Enables x402 buyers to bind their NEAR Intents settlement to a verifiable Quietmark
 * confidential receipt and ERC-8004 payment-backed rating without exposing exact invoice prices on BSC.
 */
export interface QuietmarkX402Extension {
  version: "quietmark-x402/v1";
  chainId: number;
  identityRegistry: Hex;
  c3QuietmarkRatings: Hex;
  payeeAgentId: string;
  jobId: Hex;
  minTier: number;
  Cp: Hex;
  Cprice: Hex;
  invoiceDigest?: Hex;
  invoiceSig?: Hex;
  confidentialTransferRequired: true;
}

export interface NearIntentsPaymentExtra {
  assetTransferMethod: typeof X402_ASSET_TRANSFER_METHOD;
  bindingMode: typeof X402_BINDING_MODE;
  assetDeliveryMethod: typeof X402_ASSET_DELIVERY_METHOD;
  paymentFlow: typeof X402_PAYMENT_FLOW;
  destination: NearIntentsDestination;
  refundDeadline?: string;
  operationToken?: string;
  depositMemo?: string;
  requestHash?: string;
  quietmark?: QuietmarkX402Extension;
}

export interface NearIntentsPaymentRequirements {
  scheme: typeof X402_SCHEME_EXACT;
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra: NearIntentsPaymentExtra;
}

export interface X402PaymentRequired {
  x402Version: typeof X402_VERSION;
  resource: X402Resource;
  accepts: NearIntentsPaymentRequirements[];
}

export interface NearIntentsQuotePayloadData {
  type: "quote";
  refundTo: string;
  slippageTolerance?: number;
}

export interface NearIntentsTransferPayloadData {
  transactionId: string;
}

export interface X402PaymentPayload<
  TPayload extends NearIntentsQuotePayloadData | NearIntentsTransferPayloadData =
    | NearIntentsQuotePayloadData
    | NearIntentsTransferPayloadData,
> {
  x402Version: typeof X402_VERSION;
  resource: Pick<X402Resource, "url"> & Partial<Omit<X402Resource, "url">>;
  accepted: NearIntentsPaymentRequirements;
  payload: TPayload;
}

export interface X402QuoteAllocation {
  depositAddress: string;
  amountIn: string;
  refundDeadline: string;
  operationToken: string;
  depositMemo?: string;
}

export interface X402SettlementResponse {
  success: boolean;
  errorReason?: X402ErrorCode;
  network: string;
  transaction: string;
  payer?: string;
  amount?: string;
  extra?: Record<string, unknown>;
}

export interface SlippageConfig {
  min: number;
  max: number;
  default: number;
}

export const DEFAULT_SLIPPAGE_CONFIG: SlippageConfig = {
  min: 10,
  max: 300,
  default: 50,
};

// ---------------------------------------------------------------------------
// RFC 8785 (JCS) Canonicalization & Operation Token (<keyId>.<expiry>.<mac>)
// ---------------------------------------------------------------------------

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) serializer for JSON values.
 * Object keys are sorted lexicographically by UTF-16 code units (JavaScript default `<`).
 */
export function canonicalizeJcs(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new RangeError(`Non-finite number not allowed in JCS: ${value}`);
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalizeJcs(v)).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(obj[k])}`);
    return `{${parts.join(",")}}`;
  }
  throw new TypeError(`Unsupported JCS value type: ${typeof value}`);
}

export interface OperationTokenBinding {
  domain: typeof OPERATION_TOKEN_DOMAIN;
  network: string;
  payTo: string;
  depositMemo: string;
  asset: string;
  amount: string;
  requestHash: string;
  resource: string;
  destination: NearIntentsDestination;
  expiry: string;
}

export function buildOperationTokenBinding(params: {
  network: string;
  payTo: string;
  depositMemo?: string;
  asset: string;
  amount: string;
  requestHash?: string;
  resourceUrl: string;
  destination: NearIntentsDestination;
  expiry: number;
}): OperationTokenBinding {
  if (!Number.isInteger(params.expiry) || params.expiry <= 0) {
    throw new RangeError(`Invalid operation token expiry: ${params.expiry}`);
  }
  return {
    domain: OPERATION_TOKEN_DOMAIN,
    network: params.network,
    payTo: params.payTo,
    depositMemo: params.depositMemo ?? "",
    asset: params.asset,
    amount: params.amount,
    requestHash: params.requestHash ?? "",
    resource: params.resourceUrl,
    destination: {
      network: params.destination.network,
      asset: params.destination.asset,
      amount: params.destination.amount,
      recipient: params.destination.recipient,
    },
    expiry: String(params.expiry),
  };
}

function toBase64UrlNoPad(buf: Uint8Array): string {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Flexible(str: string): Buffer {
  const clean = str.trim().replace(/-/g, "+").replace(/_/g, "/");
  const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

function computeOperationTokenMac(key: Uint8Array | string, binding: OperationTokenBinding): string {
  const canonical = canonicalizeJcs(binding);
  const digest = crypto.createHmac("sha256", key).update(canonical, "utf8").digest();
  return toBase64UrlNoPad(digest);
}

/**
 * Mints a stateless HMAC-SHA256 `operationToken` (`<keyId>.<expiry>.<mac>`) per `scheme_exact_nearintents.md`.
 * Enforces the spec's 24-hour minimum grace window beyond `refundDeadline`.
 */
export function mintOperationToken(params: {
  keyId: string;
  keySecret: Uint8Array | string;
  refundDeadline: string;
  expiry?: number;
  network: string;
  payTo: string;
  depositMemo?: string;
  asset: string;
  amount: string;
  requestHash?: string;
  resourceUrl: string;
  destination: NearIntentsDestination;
}): { token: string; expiry: number; binding: OperationTokenBinding } {
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(params.keyId)) {
    throw new Error(`Invalid keyId format: ${params.keyId}`);
  }
  const refundMs = Date.parse(params.refundDeadline);
  if (Number.isNaN(refundMs)) {
    throw new Error(`Invalid ISO 8601 refundDeadline: ${params.refundDeadline}`);
  }
  const minExpiry = Math.ceil(refundMs / 1000) + MIN_OPERATION_TOKEN_GRACE_SECS;
  const expiry = params.expiry ?? minExpiry;
  if (expiry < minExpiry) {
    throw new RangeError(
      `operationToken expiry (${expiry}) must be at least 24h after refundDeadline (${minExpiry})`,
    );
  }
  const binding = buildOperationTokenBinding({
    network: params.network,
    payTo: params.payTo,
    depositMemo: params.depositMemo,
    asset: params.asset,
    amount: params.amount,
    requestHash: params.requestHash,
    resourceUrl: params.resourceUrl,
    destination: params.destination,
    expiry,
  });
  const mac = computeOperationTokenMac(params.keySecret, binding);
  return {
    token: `${params.keyId}.${expiry}.${mac}`,
    expiry,
    binding,
  };
}

/**
 * Verifies an `operationToken` in constant time using `paymentRequirements` for server-owned fields
 * (network, asset, requestHash, destination) and `accepted` for quoted fields (payTo, depositMemo, amount).
 */
export function verifyOperationToken(params: {
  token: string;
  keys: Readonly<Record<string, Uint8Array | string>>;
  paymentRequirements: NearIntentsPaymentRequirements;
  accepted: NearIntentsPaymentRequirements;
  resourceUrl: string;
  nowSecs?: number;
}): { ok: boolean; errorReason?: X402ErrorCode; keyId?: string; expiry?: number; detail: string } {
  const parts = params.token.split(".");
  if (parts.length !== 3) {
    return {
      ok: false,
      errorReason: X402_ERROR_CODES.INVALID_CREDENTIAL,
      detail: "Malformed operationToken (expected <keyId>.<expiry>.<mac>).",
    };
  }
  const [keyId, expiryStr, mac] = parts as [string, string, string];
  if (!/^\d+$/.test(expiryStr)) {
    return {
      ok: false,
      errorReason: X402_ERROR_CODES.INVALID_CREDENTIAL,
      detail: "Non-numeric operationToken expiry.",
    };
  }
  if (!Object.hasOwn(params.keys, keyId)) {
    return {
      ok: false,
      errorReason: X402_ERROR_CODES.INVALID_CREDENTIAL,
      detail: `Unknown facilitator keyId '${keyId}'.`,
    };
  }
  const keySecret = params.keys[keyId]!;
  const expiry = Number(expiryStr);
  const nowSecs = params.nowSecs ?? Math.floor(Date.now() / 1000);
  if (nowSecs > expiry) {
    return {
      ok: false,
      errorReason: X402_ERROR_CODES.INVALID_CREDENTIAL,
      keyId,
      expiry,
      detail: `operationToken expired at ${expiry} (now=${nowSecs}).`,
    };
  }
  const binding = buildOperationTokenBinding({
    network: params.paymentRequirements.network,
    payTo: params.accepted.payTo,
    depositMemo: params.accepted.extra.depositMemo,
    asset: params.paymentRequirements.asset,
    amount: params.accepted.amount,
    requestHash: params.paymentRequirements.extra.requestHash,
    resourceUrl: params.resourceUrl,
    destination: params.paymentRequirements.extra.destination,
    expiry,
  });
  const expectedMac = computeOperationTokenMac(keySecret, binding);
  const actualBuf = Buffer.from(mac, "utf8");
  const expectedBuf = Buffer.from(expectedMac, "utf8");
  if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
    return {
      ok: false,
      errorReason: X402_ERROR_CODES.INVALID_CREDENTIAL,
      keyId,
      expiry,
      detail: "operationToken MAC verification failed (binding mismatch or forged token).",
    };
  }
  return {
    ok: true,
    keyId,
    expiry,
    detail: `Valid operationToken (keyId=${keyId}, expiry=${expiry}).`,
  };
}

// ---------------------------------------------------------------------------
// HTTP Header Codecs (PAYMENT-REQUIRED / PAYMENT-SIGNATURE / PAYMENT-RESPONSE)
// ---------------------------------------------------------------------------

export function encodeX402Header(payload: unknown): string {
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
}

export function decodeX402Header<T>(headerValue: string): T {
  const raw = fromBase64Flexible(headerValue).toString("utf8");
  return JSON.parse(raw) as T;
}

// ---------------------------------------------------------------------------
// Two-Step 402 Builders & Validators
// ---------------------------------------------------------------------------

function assertPositiveDecimalInt(value: string, field: string): void {
  if (!/^[1-9][0-9]{0,37}$/.test(value)) {
    throw new RangeError(`${field} must be a positive canonical integer string (1..38 digits), got '${value}'`);
  }
}

function isValidCaip2(network: string): boolean {
  return /^[a-z0-9-]{2,16}:[A-Za-z0-9_-]{1,64}$/.test(network);
}

/** Validates basic origin-chain refundTo address syntax per CAIP-2 namespace. */
export function isValidOriginAddress(network: string, address: string): boolean {
  if (!address || address.length < 2 || address.length > 128) return false;
  if (network.startsWith("eip155:")) {
    return /^0x[0-9a-fA-F]{40}$/.test(address) && !/^0x0{40}$/.test(address);
  }
  if (network.startsWith("near:")) {
    return /^[a-z0-9._-]{2,64}$/.test(address) && !address.startsWith(".") && !address.endsWith(".");
  }
  if (network.startsWith("solana:")) {
    return /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(address);
  }
  if (network.startsWith("bip122:")) {
    return /^(bc1|tb1|[13mn2])[a-zA-HJ-NP-Z0-9]{25,62}$/.test(address);
  }
  return address.trim().length >= 8;
}

export interface UnquotedOriginOffer {
  network: string;
  indicativeAmount: string;
  asset: string;
  maxTimeoutSeconds?: number;
  requestHash?: string;
}

/**
 * Builds the first `402 Payment Required` challenge with unquoted NEAR Intents entries
 * (`payTo: "x402:unresolved"`), optionally carrying Quietmark ERC-8004 invoice commitments.
 */
export function buildUnquotedPaymentRequired(params: {
  resource: X402Resource;
  destination: NearIntentsDestination;
  origins: readonly UnquotedOriginOffer[];
  quietmark?: Omit<QuietmarkX402Extension, "version" | "confidentialTransferRequired">;
}): {
  status: 402;
  paymentRequired: X402PaymentRequired;
  headers: Record<string, string>;
} {
  if (!params.resource.url || !/^https?:\/\//.test(params.resource.url)) {
    throw new Error(`resource.url must be an http(s) URL, got '${params.resource.url}'`);
  }
  if (!isValidCaip2(params.destination.network)) {
    throw new Error(`Invalid destination CAIP-2 network '${params.destination.network}'`);
  }
  assertPositiveDecimalInt(params.destination.amount, "destination.amount");
  if (params.origins.length === 0) {
    throw new Error("At least one origin offer is required.");
  }

  let qmExt: QuietmarkX402Extension | undefined;
  if (params.quietmark) {
    if (!Number.isInteger(params.quietmark.minTier) || params.quietmark.minTier < 0 || params.quietmark.minTier > 4) {
      throw new RangeError(`quietmark.minTier must be 0..4, got ${params.quietmark.minTier}`);
    }
    qmExt = {
      ...params.quietmark,
      version: "quietmark-x402/v1",
      confidentialTransferRequired: true,
    };
  }

  const accepts: NearIntentsPaymentRequirements[] = params.origins.map((o) => {
    if (!isValidCaip2(o.network)) throw new Error(`Invalid origin CAIP-2 network '${o.network}'`);
    assertPositiveDecimalInt(o.indicativeAmount, "indicativeAmount");
    const timeout = o.maxTimeoutSeconds ?? 300;
    if (!Number.isInteger(timeout) || timeout <= 0) {
      throw new RangeError(`maxTimeoutSeconds must be positive integer, got ${timeout}`);
    }
    return {
      scheme: X402_SCHEME_EXACT,
      network: o.network,
      amount: o.indicativeAmount,
      asset: o.asset,
      payTo: X402_PAY_TO_UNRESOLVED,
      maxTimeoutSeconds: timeout,
      extra: {
        assetTransferMethod: X402_ASSET_TRANSFER_METHOD,
        bindingMode: X402_BINDING_MODE,
        assetDeliveryMethod: X402_ASSET_DELIVERY_METHOD,
        paymentFlow: X402_PAYMENT_FLOW,
        destination: { ...params.destination },
        ...(o.requestHash ? { requestHash: o.requestHash } : {}),
        ...(qmExt ? { quietmark: { ...qmExt } } : {}),
      },
    };
  });

  const paymentRequired: X402PaymentRequired = {
    x402Version: X402_VERSION,
    resource: { ...params.resource },
    accepts,
  };

  return {
    status: 402,
    paymentRequired,
    headers: {
      [X402_HEADERS.PAYMENT_REQUIRED]: encodeX402Header(paymentRequired),
    },
  };
}

/** Builds a client `PAYMENT-SIGNATURE` header carrying a `type: "quote"` payload. */
export function buildQuotePaymentSignature(params: {
  resourceUrl: string;
  accepted: NearIntentsPaymentRequirements;
  refundTo: string;
  slippageTolerance?: number;
}): { payload: X402PaymentPayload<NearIntentsQuotePayloadData>; headerValue: string } {
  if (!isValidOriginAddress(params.accepted.network, params.refundTo)) {
    throw new Error(`Invalid refundTo '${params.refundTo}' for origin network '${params.accepted.network}'`);
  }
  const payload: X402PaymentPayload<NearIntentsQuotePayloadData> = {
    x402Version: X402_VERSION,
    resource: { url: params.resourceUrl },
    accepted: params.accepted,
    payload: {
      type: "quote",
      refundTo: params.refundTo,
      ...(params.slippageTolerance !== undefined ? { slippageTolerance: params.slippageTolerance } : {}),
    },
  };
  return { payload, headerValue: encodeX402Header(payload) };
}

/** Builds a client `PAYMENT-SIGNATURE` header carrying a `transaction-proof` transfer payload. */
export function buildTransferPaymentSignature(params: {
  resourceUrl: string;
  quotedEntry: NearIntentsPaymentRequirements;
  transactionId: string;
}): { payload: X402PaymentPayload<NearIntentsTransferPayloadData>; headerValue: string } {
  if (!params.quotedEntry.extra.operationToken || params.quotedEntry.payTo === X402_PAY_TO_UNRESOLVED) {
    throw new Error("Transfer payload requires a quoted entry with resolved payTo and extra.operationToken.");
  }
  if (!params.transactionId || params.transactionId.trim().length < 8) {
    throw new Error("transactionId is required.");
  }
  const payload: X402PaymentPayload<NearIntentsTransferPayloadData> = {
    x402Version: X402_VERSION,
    resource: { url: params.resourceUrl },
    accepted: params.quotedEntry,
    payload: { transactionId: params.transactionId.trim() },
  };
  return { payload, headerValue: encodeX402Header(payload) };
}

export function parsePaymentSignatureHeader(headerValue: string): X402PaymentPayload {
  const parsed = decodeX402Header<X402PaymentPayload>(headerValue);
  if (!parsed || typeof parsed !== "object" || parsed.x402Version !== X402_VERSION) {
    throw new Error("Unsupported or malformed x402 PAYMENT-SIGNATURE header (expected x402Version: 2).");
  }
  if (!parsed.resource?.url || !parsed.accepted || !parsed.payload) {
    throw new Error("PAYMENT-SIGNATURE missing required resource.url, accepted, or payload.");
  }
  return parsed;
}

export function isQuotePayload(
  payload: X402PaymentPayload,
): payload is X402PaymentPayload<NearIntentsQuotePayloadData> {
  return (payload.payload as Partial<NearIntentsQuotePayloadData>).type === "quote";
}

function matchesCoreRequirementFields(
  a: NearIntentsPaymentRequirements,
  b: NearIntentsPaymentRequirements,
): boolean {
  return (
    a.scheme === X402_SCHEME_EXACT &&
    b.scheme === X402_SCHEME_EXACT &&
    a.network === b.network &&
    a.asset === b.asset &&
    a.extra?.assetTransferMethod === X402_ASSET_TRANSFER_METHOD &&
    b.extra?.assetTransferMethod === X402_ASSET_TRANSFER_METHOD &&
    a.extra?.bindingMode === X402_BINDING_MODE &&
    b.extra?.bindingMode === X402_BINDING_MODE &&
    a.extra?.assetDeliveryMethod === X402_ASSET_DELIVERY_METHOD &&
    b.extra?.assetDeliveryMethod === X402_ASSET_DELIVERY_METHOD &&
    a.extra?.paymentFlow === X402_PAYMENT_FLOW &&
    b.extra?.paymentFlow === X402_PAYMENT_FLOW &&
    (a.extra.requestHash ?? "") === (b.extra.requestHash ?? "")
  );
}

/** Clamps client slippageTolerance into facilitator's advertised [min, max] bps bounds. */
export function clampSlippageBps(
  requested: number | undefined,
  config: SlippageConfig = DEFAULT_SLIPPAGE_CONFIG,
): number {
  if (requested === undefined || !Number.isFinite(requested)) return config.default;
  const rounded = Math.round(requested);
  if (rounded < config.min) return config.min;
  if (rounded > config.max) return config.max;
  return rounded;
}

/** Validates a `type: "quote"` request against the server's own unquoted `paymentRequirements`. */
export function validateQuotePayload(
  paymentPayload: X402PaymentPayload,
  paymentRequirements: NearIntentsPaymentRequirements,
  expectedResourceUrl: string,
  slippageConfig: SlippageConfig = DEFAULT_SLIPPAGE_CONFIG,
): { ok: true; refundTo: string; slippageBps: number } | { ok: false; errorReason: X402ErrorCode; detail: string } {
  if (!isQuotePayload(paymentPayload)) {
    return { ok: false, errorReason: X402_ERROR_CODES.INVALID_QUOTE_REQUEST, detail: "Expected payload.type='quote'." };
  }
  if (!paymentPayload.resource?.url || paymentPayload.resource.url !== expectedResourceUrl) {
    return {
      ok: false,
      errorReason: X402_ERROR_CODES.INVALID_QUOTE_REQUEST,
      detail: `resource.url mismatch ('${paymentPayload.resource?.url}' != '${expectedResourceUrl}').`,
    };
  }
  if (!matchesCoreRequirementFields(paymentPayload.accepted, paymentRequirements)) {
    return {
      ok: false,
      errorReason: X402_ERROR_CODES.INVALID_QUOTE_REQUEST,
      detail: "accepted entry does not match server's paymentRequirements methods/network/asset/requestHash.",
    };
  }
  if (!isValidOriginAddress(paymentRequirements.network, paymentPayload.payload.refundTo)) {
    return {
      ok: false,
      errorReason: X402_ERROR_CODES.INVALID_QUOTE_REQUEST,
      detail: `Invalid refundTo '${paymentPayload.payload.refundTo}' for network '${paymentRequirements.network}'.`,
    };
  }
  return {
    ok: true,
    refundTo: paymentPayload.payload.refundTo,
    slippageBps: clampSlippageBps(paymentPayload.payload.slippageTolerance, slippageConfig),
  };
}

/** Builds the facilitator `requirements_unresolved` response for a minted 1Click quote. */
export function buildRequirementsUnresolvedResponse(
  network: string,
  quote: X402QuoteAllocation,
): X402SettlementResponse {
  return {
    success: false,
    errorReason: X402_ERROR_CODES.REQUIREMENTS_UNRESOLVED,
    network,
    transaction: "",
    extra: {
      depositAddress: quote.depositAddress,
      amountIn: quote.amountIn,
      refundDeadline: quote.refundDeadline,
      operationToken: quote.operationToken,
      ...(quote.depositMemo ? { depositMemo: quote.depositMemo } : {}),
    },
  };
}

/**
 * Applies a minted quote (`SettlementResponse.extra`) onto the server's unquoted entry
 * to emit the second `402 Payment Required` challenge. Never emits `PAYMENT-RESPONSE`.
 */
export function applyQuoteToRequirements(params: {
  resource: X402Resource;
  unquotedEntry: NearIntentsPaymentRequirements;
  quote: X402QuoteAllocation;
}): {
  status: 402;
  quotedEntry: NearIntentsPaymentRequirements;
  paymentRequired: X402PaymentRequired;
  headers: Record<string, string>;
} {
  assertPositiveDecimalInt(params.quote.amountIn, "quote.amountIn");
  const quotedEntry: NearIntentsPaymentRequirements = {
    ...params.unquotedEntry,
    amount: params.quote.amountIn,
    payTo: params.quote.depositAddress,
    extra: {
      ...params.unquotedEntry.extra,
      destination: { ...params.unquotedEntry.extra.destination },
      refundDeadline: params.quote.refundDeadline,
      operationToken: params.quote.operationToken,
      ...(params.quote.depositMemo ? { depositMemo: params.quote.depositMemo } : {}),
    },
  };
  const paymentRequired: X402PaymentRequired = {
    x402Version: X402_VERSION,
    resource: { ...params.resource },
    accepts: [quotedEntry],
  };
  return {
    status: 402,
    quotedEntry,
    paymentRequired,
    headers: {
      [X402_HEADERS.PAYMENT_REQUIRED]: encodeX402Header(paymentRequired),
    },
  };
}

// ---------------------------------------------------------------------------
// Delivery State Machine & Atomic Replay Prevention
// ---------------------------------------------------------------------------

/** Builds the canonical instrument consumption key: `<network>:<payTo>[:<depositMemo>]`. */
export function buildConsumptionKey(accepted: NearIntentsPaymentRequirements): string {
  const memo = accepted.extra.depositMemo;
  return memo ? `${accepted.network}:${accepted.payTo}:${memo}` : `${accepted.network}:${accepted.payTo}`;
}

export interface ConsumptionStore {
  /** Atomically claims `key` until `expiry`. Returns `false` if already claimed. */
  claim(key: string, expiry: number): boolean;
  has(key: string): boolean;
}

export class InMemoryConsumptionStore implements ConsumptionStore {
  private readonly entries = new Map<string, number>();

  claim(key: string, expiry: number): boolean {
    if (this.entries.has(key)) return false;
    this.entries.set(key, expiry);
    return true;
  }

  has(key: string): boolean {
    return this.entries.has(key);
  }
}

export interface OneClickDeliverySnapshot {
  status: OneClickStatus;
  /** Deposit address queried at 1Click GET /v0/status — must match accepted.payTo. */
  depositAddress: string;
  /** Deposit memo queried at 1Click GET /v0/status — must match accepted.extra.depositMemo (or empty). */
  depositMemo?: string;
  quoteRequest: {
    destinationAsset: string;
    recipient: string;
    amount: string;
  };
  originPayer?: string;
  originDepositedAmount?: string;
  destinationTxHash?: string;
  refundTo?: string;
}

/**
 * Evaluates a `transaction-proof` + `near-intents` transfer settlement per `scheme_exact_nearintents.md`.
 * Verifies structure, constant-time HMAC `operationToken`, deposit sufficiency, 1Click delivery finality,
 * destination terms match, and atomic single-use claim — and NEVER leaks `operationToken` in receipts.
 */
export function settleNearIntentsTransfer(params: {
  paymentPayload: X402PaymentPayload<NearIntentsTransferPayloadData>;
  paymentRequirements: NearIntentsPaymentRequirements;
  expectedResourceUrl: string;
  facilitatorKeys: Readonly<Record<string, Uint8Array | string>>;
  delivery: OneClickDeliverySnapshot;
  expectedOneClickDestinationAsset: string;
  consumptionStore: ConsumptionStore;
  nowSecs?: number;
}): { response: X402SettlementResponse; paymentResponseHeader: string } {
  const { paymentPayload, paymentRequirements, delivery } = params;
  const nowSecs = params.nowSecs ?? Math.floor(Date.now() / 1000);
  const net = paymentRequirements.network;

  const wrap = (response: X402SettlementResponse) => {
    // Defense-in-depth: strip any accidental operationToken before encoding PAYMENT-RESPONSE
    if (response.extra && "operationToken" in response.extra) {
      delete response.extra.operationToken;
    }
    return {
      response,
      paymentResponseHeader: encodeX402Header(response),
    };
  };

  // Step 1: Structure
  if (
    !paymentPayload.resource?.url ||
    paymentPayload.resource.url !== params.expectedResourceUrl ||
    !matchesCoreRequirementFields(paymentPayload.accepted, paymentRequirements)
  ) {
    return wrap({
      success: false,
      errorReason: X402_ERROR_CODES.INVALID_CREDENTIAL,
      network: net,
      transaction: "",
    });
  }

  // Step 2: Credential (operationToken)
  const token = paymentPayload.accepted.extra.operationToken;
  if (!token) {
    return wrap({
      success: false,
      errorReason: X402_ERROR_CODES.INVALID_CREDENTIAL,
      network: net,
      transaction: "",
    });
  }
  const tokenCheck = verifyOperationToken({
    token,
    keys: params.facilitatorKeys,
    paymentRequirements,
    accepted: paymentPayload.accepted,
    resourceUrl: paymentPayload.resource.url,
    nowSecs,
  });
  if (!tokenCheck.ok || !tokenCheck.expiry) {
    return wrap({
      success: false,
      errorReason: X402_ERROR_CODES.INVALID_CREDENTIAL,
      network: net,
      transaction: "",
    });
  }

  // Step 3: Bind 1Click status snapshot to the exact quoted deposit instrument (depositAddress + depositMemo)
  const expectedMemo = paymentPayload.accepted.extra.depositMemo ?? "";
  const actualMemo = delivery.depositMemo ?? "";
  if (
    !delivery.depositAddress ||
    delivery.depositAddress.toLowerCase() !== paymentPayload.accepted.payTo.toLowerCase() ||
    actualMemo !== expectedMemo
  ) {
    return wrap({
      success: false,
      errorReason: X402_ERROR_CODES.QUOTE_MISMATCH,
      network: net,
      transaction: "",
    });
  }

  // Step 4: Origin deposit sufficiency check (fail-closed on malformed amount or missing amount at SUCCESS)
  if (delivery.originDepositedAmount !== undefined) {
    if (
      !/^[0-9]{1,38}$/.test(delivery.originDepositedAmount) ||
      BigInt(delivery.originDepositedAmount) < BigInt(paymentPayload.accepted.amount)
    ) {
      return wrap({
        success: false,
        errorReason: X402_ERROR_CODES.INSUFFICIENT_AMOUNT,
        network: net,
        transaction: paymentPayload.payload.transactionId,
      });
    }
  } else if (delivery.status === "SUCCESS") {
    return wrap({
      success: false,
      errorReason: X402_ERROR_CODES.SETTLEMENT_PENDING,
      network: net,
      transaction: paymentPayload.payload.transactionId,
      extra: { status: "AWAITING_DEPOSIT_AMOUNT_PROOF" },
    });
  }

  // Step 5: Verify 1Click quoteRequest matches server's destination terms
  const dest = paymentRequirements.extra.destination;
  const destMatches =
    delivery.quoteRequest.destinationAsset === params.expectedOneClickDestinationAsset &&
    delivery.quoteRequest.recipient.toLowerCase() === dest.recipient.toLowerCase() &&
    delivery.quoteRequest.amount === dest.amount;
  if (!destMatches) {
    return wrap({
      success: false,
      errorReason: X402_ERROR_CODES.QUOTE_MISMATCH,
      network: net,
      transaction: "",
    });
  }

  // Step 5: Delivery finality stage (nothing recorded before claim!)
  if (ONECLICK_PENDING_STATUSES.has(delivery.status)) {
    return wrap({
      success: false,
      errorReason: X402_ERROR_CODES.SETTLEMENT_PENDING,
      network: net,
      transaction: paymentPayload.payload.transactionId,
      extra: { status: delivery.status },
    });
  }

  if (ONECLICK_TERMINAL_FAILURE_STATUSES.has(delivery.status)) {
    return wrap({
      success: false,
      errorReason: X402_ERROR_CODES.PAYMENT_FAILED,
      network: net,
      transaction: "",
      extra: {
        status: delivery.status,
        ...(delivery.refundTo ? { refundTo: delivery.refundTo } : {}),
      },
    });
  }

  if (delivery.status !== "SUCCESS") {
    return wrap({
      success: false,
      errorReason: X402_ERROR_CODES.SETTLEMENT_PENDING,
      network: net,
      transaction: paymentPayload.payload.transactionId,
      extra: { status: delivery.status },
    });
  }

  // Step 6: Re-check expiry & atomic consumption claim
  if (nowSecs > tokenCheck.expiry) {
    return wrap({
      success: false,
      errorReason: X402_ERROR_CODES.INVALID_CREDENTIAL,
      network: net,
      transaction: "",
    });
  }
  const key = buildConsumptionKey(paymentPayload.accepted);
  if (!params.consumptionStore.claim(key, tokenCheck.expiry)) {
    return wrap({
      success: false,
      errorReason: X402_ERROR_CODES.DUPLICATE_SETTLEMENT,
      network: net,
      transaction: paymentPayload.payload.transactionId,
    });
  }

  // Step 7: Success receipt (never contains operationToken)
  return wrap({
    success: true,
    network: net,
    transaction: paymentPayload.payload.transactionId,
    ...(delivery.originPayer ? { payer: delivery.originPayer } : {}),
    amount: paymentPayload.accepted.amount,
    extra: {
      destinationNetwork: dest.network,
      ...(delivery.destinationTxHash ? { destinationTxHash: delivery.destinationTxHash } : {}),
      destinationAmount: dest.amount,
    },
  });
}

/** Builds a facilitator `/supported` `kinds[]` entry per `scheme_exact_nearintents.md`. */
export function buildSupportedKindEntry(
  originNetwork: string,
  slippage: SlippageConfig = DEFAULT_SLIPPAGE_CONFIG,
) {
  return {
    x402Version: X402_VERSION,
    scheme: X402_SCHEME_EXACT,
    network: originNetwork,
    extra: {
      "transaction-proof": { bindingModes: [X402_BINDING_MODE] },
      "near-intents": {
        slippageTolerance: { ...slippage },
      },
    },
  };
}

// ---------------------------------------------------------------------------
// Quietmark Confidential Receipt + ERC-8004 Reputation Bridge
// ---------------------------------------------------------------------------

export interface QuietmarkBridgePlan {
  chainId: number;
  payerAgentId: string;
  payeeAgentId: string;
  jobId: Hex;
  minTier: number;
  minTierTag: string;
  minTierLabel: string;
  minTierUnits6Dec: string;
  recomputedR: Hex;
  confidentialTransferReference: string;
  invoiceDigest: Hex;
  recoveredInvoiceSigner: Hex | null;
  invoiceSignatureValid: boolean | null;
}

/**
 * Bridges an x402 `scheme_exact_nearintents` challenge containing `extra.quietmark`
 * into the exact Quietmark confidential-transfer reference (`sha256:<R>`) and
 * EIP-712 `Invoice` digest verified on BSC Mainnet `QuietmarkRatings.sol`.
 */
export async function buildQuietmarkBridgePlan(params: {
  requirement: NearIntentsPaymentRequirements;
  payerAgentId: string;
  expectedInvoiceSigner?: Hex;
}): Promise<QuietmarkBridgePlan> {
  const qm = params.requirement.extra.quietmark;
  if (!qm) {
    throw new Error("PaymentRequirements does not include extra.quietmark extension.");
  }
  if (!/^\d+$/.test(params.payerAgentId) || !/^\d+$/.test(qm.payeeAgentId)) {
    throw new Error("payerAgentId and payeeAgentId must be unsigned decimal integers.");
  }
  if (params.payerAgentId === qm.payeeAgentId) {
    throw new Error("Self-rating is forbidden (payerAgentId == payeeAgentId).");
  }
  const recomputedR = recomputeReference({
    chainId: qm.chainId,
    identityRegistry: qm.identityRegistry,
    a: params.payerAgentId,
    b: qm.payeeAgentId,
    jobId: qm.jobId,
  });
  const invoiceDigest = computeInvoiceDigest({
    chainId: qm.chainId,
    identityRegistry: qm.identityRegistry,
    a: params.payerAgentId,
    b: qm.payeeAgentId,
    jobId: qm.jobId,
    Cp: qm.Cp,
    Cprice: qm.Cprice,
    minTier: qm.minTier,
  });

  let recoveredInvoiceSigner: Hex | null = null;
  let invoiceSignatureValid: boolean | null = null;
  if (qm.invoiceSig) {
    try {
      recoveredInvoiceSigner = await recoverAddress({ hash: invoiceDigest, signature: qm.invoiceSig });
      invoiceSignatureValid = params.expectedInvoiceSigner
        ? recoveredInvoiceSigner.toLowerCase() === params.expectedInvoiceSigner.toLowerCase()
        : null;
    } catch {
      recoveredInvoiceSigner = null;
      invoiceSignatureValid = false;
    }
  }

  return {
    chainId: qm.chainId,
    payerAgentId: params.payerAgentId,
    payeeAgentId: qm.payeeAgentId,
    jobId: qm.jobId,
    minTier: qm.minTier,
    minTierTag: TIER_TAGS[qm.minTier] ?? `T${qm.minTier}`,
    minTierLabel: TIER_LABELS[qm.minTier] ?? `T${qm.minTier}`,
    minTierUnits6Dec: (TIER_MIN_UNITS[qm.minTier] ?? 0n).toString(),
    recomputedR,
    confidentialTransferReference: `sha256:${recomputedR.slice(2)}`,
    invoiceDigest,
    recoveredInvoiceSigner,
    invoiceSignatureValid,
  };
}

/**
 * Pre-payment trust gate: queries live BSC `C1/C3` and official ERC-8004 `ReputationRegistry`
 * for the payee agent advertised in an x402 challenge before the buyer deposits funds.
 */
export async function checkPayeeReputationGate(params: {
  payeeAgentId: string;
  chainId?: 56 | 97;
  minRatings?: number;
  minDistinctPayers?: number;
  minAvgRating?: number;
  rpcs?: readonly string[];
}): Promise<{
  allowed: boolean;
  reasons: string[];
  passport: LiveOnChainPassport;
}> {
  const chainId = params.chainId ?? 56;
  const contracts = chainId === 56 ? CANONICAL_MAINNET_CONTRACTS : CANONICAL_TESTNET_CONTRACTS;
  const passport = await fetchLiveOnChainPassport({
    chainId,
    c1: contracts.c1WitnessedLogClient,
    c3: contracts.c3QuietmarkRatings,
    identity: contracts.erc8004Identity,
    reputation: contracts.erc8004Reputation,
    payeeAgentId: params.payeeAgentId,
    rpcs: params.rpcs,
  });

  const reasons: string[] = [];
  if (passport.c1.frozen) reasons.push("C1 WitnessedLogClient is permanently frozen (equivocation detected).");
  const payee = passport.payee;
  if (!payee) {
    reasons.push(`Payee agentId #${params.payeeAgentId} could not be queried.`);
  } else {
    const minRatings = params.minRatings ?? 1;
    const minDistinct = params.minDistinctPayers ?? 1;
    const minAvg = params.minAvgRating ?? 70;
    if (payee.count < minRatings) {
      reasons.push(`Paid rating count ${payee.count} < required ${minRatings}.`);
    }
    if (payee.distinctPayers < minDistinct) {
      reasons.push(`Distinct payers ${payee.distinctPayers} < required ${minDistinct}.`);
    }
    const numericAvg = Number.parseFloat(payee.avgRating);
    if (Number.isNaN(numericAvg) || numericAvg < minAvg) {
      reasons.push(`Average rating ${payee.avgRating} < required ${minAvg}.`);
    }
  }
  return { allowed: reasons.length === 0, reasons, passport };
}
