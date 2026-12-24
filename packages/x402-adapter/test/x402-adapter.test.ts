import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { privateKeyToAccount } from "viem/accounts";
import { getAddress, type Hex } from "viem";
import { CANONICAL_MAINNET_CONTRACTS } from "@quietmark/verify-core";
import { invoiceTypedData, referenceString } from "@quietmark/sdk";
import {
  InMemoryConsumptionStore,
  X402_ERROR_CODES,
  X402_HEADERS,
  X402_PAY_TO_UNRESOLVED,
  applyQuoteToRequirements,
  buildConsumptionKey,
  buildQuietmarkBridgePlan,
  buildQuotePaymentSignature,
  buildRequirementsUnresolvedResponse,
  buildSupportedKindEntry,
  buildTransferPaymentSignature,
  buildUnquotedPaymentRequired,
  canonicalizeJcs,
  clampSlippageBps,
  decodeX402Header,
  mintOperationToken,
  parsePaymentSignatureHeader,
  settleNearIntentsTransfer,
  validateQuotePayload,
  verifyOperationToken,
  type X402PaymentRequired,
  type X402SettlementResponse,
} from "../src/index.ts";

const RESOURCE = {
  url: "https://api.quietmark-agent.example/v1/research",
  description: "Confidential AI market research feed",
  mimeType: "application/json",
};

const DESTINATION = {
  network: "eip155:56",
  asset: "0x55d398326f99059fF775485246999027B3197955",
  amount: "1500000000000000000",
  recipient: "0x93cb7ecac93725db7e7980238f4570e94ce8215a",
};

const ORIGIN_ARB = {
  network: "eip155:42161",
  indicativeAmount: "1508000",
  asset: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
  maxTimeoutSeconds: 300,
};

const FACILITATOR_KEYS = {
  k1: "quietmark-test-facilitator-hmac-secret-32b",
};

describe("@quietmark/x402-adapter (scheme_exact_nearintents v2)", () => {
  it("completes the full two-step 402 flow (unquoted -> quote -> quoted -> transfer -> settlement) and prevents replay", () => {
    // 1. First 402: unquoted entry
    const step1 = buildUnquotedPaymentRequired({
      resource: RESOURCE,
      destination: DESTINATION,
      origins: [ORIGIN_ARB],
    });
    assert.equal(step1.status, 402);
    const decoded402 = decodeX402Header<X402PaymentRequired>(step1.headers[X402_HEADERS.PAYMENT_REQUIRED]!);
    assert.equal(decoded402.x402Version, 2);
    assert.equal(decoded402.accepts[0]!.payTo, X402_PAY_TO_UNRESOLVED);
    assert.equal(decoded402.accepts[0]!.extra.assetDeliveryMethod, "near-intents");
    assert.equal(decoded402.accepts[0]!.extra.bindingMode, "instrument");

    const unquoted = decoded402.accepts[0]!;

    // 2. Client requests quote via PAYMENT-SIGNATURE { type: "quote", refundTo }
    const quoteReq = buildQuotePaymentSignature({
      resourceUrl: RESOURCE.url,
      accepted: unquoted,
      refundTo: "0x2527D02599Ba641c19Fea793Cd0f9A6e8457c317",
      slippageTolerance: 75,
    });
    const parsedQuoteReq = parsePaymentSignatureHeader(quoteReq.headerValue);
    const validated = validateQuotePayload(parsedQuoteReq, unquoted, RESOURCE.url);
    assert.equal(validated.ok, true);
    if (validated.ok) {
      assert.equal(validated.slippageBps, 75);
    }

    // 3. Facilitator mints 1Click deposit address + stateless HMAC operationToken
    const refundDeadline = "2026-12-23T18:00:00Z";
    const nowSecs = Math.floor(Date.parse("2026-12-23T17:55:00Z") / 1000);
    const depositAddress = "0x76b4c56085ED136a8744D52bE956396624a730E8";
    const amountIn = "1509500";
    const minted = mintOperationToken({
      keyId: "k1",
      keySecret: FACILITATOR_KEYS.k1,
      refundDeadline,
      network: unquoted.network,
      payTo: depositAddress,
      asset: unquoted.asset,
      amount: amountIn,
      resourceUrl: RESOURCE.url,
      destination: DESTINATION,
    });
    const unresolved = buildRequirementsUnresolvedResponse(unquoted.network, {
      depositAddress,
      amountIn,
      refundDeadline,
      operationToken: minted.token,
    });
    assert.equal(unresolved.success, false);
    assert.equal(unresolved.errorReason, X402_ERROR_CODES.REQUIREMENTS_UNRESOLVED);

    // 4. Resource server emits second 402 with quoted entry
    const step2 = applyQuoteToRequirements({
      resource: RESOURCE,
      unquotedEntry: unquoted,
      quote: {
        depositAddress,
        amountIn,
        refundDeadline,
        operationToken: minted.token,
      },
    });
    assert.equal(step2.status, 402);
    assert.equal(step2.quotedEntry.payTo, depositAddress);
    assert.equal(step2.quotedEntry.amount, amountIn);
    assert.equal(step2.quotedEntry.extra.operationToken, minted.token);

    // 5. Client deposits on origin chain & retries with transfer payload
    const txId = "0x9bcff372aee89b648c922b850573b22387c31d693079f5e37cd255814e2d615a";
    const transferSig = buildTransferPaymentSignature({
      resourceUrl: RESOURCE.url,
      quotedEntry: step2.quotedEntry,
      transactionId: txId,
    });

    const store = new InMemoryConsumptionStore();
    const expectedDestAsset = "nep141:bsc-0x55d398326f99059ff775485246999027b3197955.omft.near";

    // 5a. Pending status returns settlement_pending and does NOT consume the instrument
    const pendingRes = settleNearIntentsTransfer({
      paymentPayload: transferSig.payload,
      paymentRequirements: unquoted,
      expectedResourceUrl: RESOURCE.url,
      facilitatorKeys: FACILITATOR_KEYS,
      expectedOneClickDestinationAsset: expectedDestAsset,
      consumptionStore: store,
      nowSecs,
      delivery: {
        status: "PROCESSING",
        depositAddress,
        quoteRequest: {
          destinationAsset: expectedDestAsset,
          recipient: DESTINATION.recipient,
          amount: DESTINATION.amount,
        },
      },
    });
    assert.equal(pendingRes.response.success, false);
    assert.equal(pendingRes.response.errorReason, X402_ERROR_CODES.SETTLEMENT_PENDING);
    assert.equal(pendingRes.response.transaction, txId);
    assert.equal(store.has(buildConsumptionKey(step2.quotedEntry)), false);

    // 5b. Final SUCCESS settles atomically and NEVER leaks operationToken in PAYMENT-RESPONSE
    const successRes = settleNearIntentsTransfer({
      paymentPayload: transferSig.payload,
      paymentRequirements: unquoted,
      expectedResourceUrl: RESOURCE.url,
      facilitatorKeys: FACILITATOR_KEYS,
      expectedOneClickDestinationAsset: expectedDestAsset,
      consumptionStore: store,
      nowSecs,
      delivery: {
        status: "SUCCESS",
        depositAddress,
        originPayer: "0x2527D02599Ba641c19Fea793Cd0f9A6e8457c317",
        originDepositedAmount: amountIn,
        destinationTxHash: "0x76bfa242f20f3fee432f2ce774341143f4bfbdf924aefd575b8d752b3aec7e9c",
        quoteRequest: {
          destinationAsset: expectedDestAsset,
          recipient: DESTINATION.recipient,
          amount: DESTINATION.amount,
        },
      },
    });
    assert.equal(successRes.response.success, true);
    assert.equal(successRes.response.amount, amountIn);
    assert.equal(successRes.response.extra?.destinationAmount, DESTINATION.amount);
    const decodedReceipt = decodeX402Header<X402SettlementResponse>(successRes.paymentResponseHeader);
    assert.equal(JSON.stringify(decodedReceipt).includes("operationToken"), false);
    assert.equal(JSON.stringify(decodedReceipt).includes(minted.token), false);

    // 5c. Replay attempt returns duplicate_settlement
    const replayRes = settleNearIntentsTransfer({
      paymentPayload: transferSig.payload,
      paymentRequirements: unquoted,
      expectedResourceUrl: RESOURCE.url,
      facilitatorKeys: FACILITATOR_KEYS,
      expectedOneClickDestinationAsset: expectedDestAsset,
      consumptionStore: store,
      nowSecs,
      delivery: {
        status: "SUCCESS",
        depositAddress,
        originDepositedAmount: amountIn,
        quoteRequest: {
          destinationAsset: expectedDestAsset,
          recipient: DESTINATION.recipient,
          amount: DESTINATION.amount,
        },
      },
    });
    assert.equal(replayRes.response.success, false);
    assert.equal(replayRes.response.errorReason, X402_ERROR_CODES.DUPLICATE_SETTLEMENT);
  });

  it("enforces RFC 8785 JCS canonicalization, 24h token grace window, and constant-time HMAC rejection on tampering", () => {
    assert.equal(canonicalizeJcs({ b: 2, a: { d: 4, c: 3 } }), '{"a":{"c":3,"d":4},"b":2}');

    const step1 = buildUnquotedPaymentRequired({
      resource: RESOURCE,
      destination: DESTINATION,
      origins: [ORIGIN_ARB],
    });
    const unquoted = step1.paymentRequired.accepts[0]!;
    const refundDeadline = "2026-12-23T18:00:00Z";
    const tooEarlyExpiry = Math.floor(Date.parse(refundDeadline) / 1000) + 3600;

    assert.throws(() =>
      mintOperationToken({
        keyId: "k1",
        keySecret: FACILITATOR_KEYS.k1,
        refundDeadline,
        expiry: tooEarlyExpiry,
        network: unquoted.network,
        payTo: "0x76b4c56085ED136a8744D52bE956396624a730E8",
        asset: unquoted.asset,
        amount: "1509500",
        resourceUrl: RESOURCE.url,
        destination: DESTINATION,
      }),
    );

    const minted = mintOperationToken({
      keyId: "k1",
      keySecret: FACILITATOR_KEYS.k1,
      refundDeadline,
      network: unquoted.network,
      payTo: "0x76b4c56085ED136a8744D52bE956396624a730E8",
      asset: unquoted.asset,
      amount: "1509500",
      resourceUrl: RESOURCE.url,
      destination: DESTINATION,
    });
    const quoted = applyQuoteToRequirements({
      resource: RESOURCE,
      unquotedEntry: unquoted,
      quote: {
        depositAddress: "0x76b4c56085ED136a8744D52bE956396624a730E8",
        amountIn: "1509500",
        refundDeadline,
        operationToken: minted.token,
      },
    }).quotedEntry;

    // Cross-resource replay must fail
    const wrongResource = verifyOperationToken({
      token: minted.token,
      keys: FACILITATOR_KEYS,
      paymentRequirements: unquoted,
      accepted: quoted,
      resourceUrl: "https://api.quietmark-agent.example/v1/other",
      nowSecs: minted.expiry - 10,
    });
    assert.equal(wrongResource.ok, false);
    assert.equal(wrongResource.errorReason, X402_ERROR_CODES.INVALID_CREDENTIAL);

    // Amount tampering must fail
    const wrongAmount = verifyOperationToken({
      token: minted.token,
      keys: FACILITATOR_KEYS,
      paymentRequirements: unquoted,
      accepted: { ...quoted, amount: "100" },
      resourceUrl: RESOURCE.url,
      nowSecs: minted.expiry - 10,
    });
    assert.equal(wrongAmount.ok, false);

    // Expired token must fail
    const expired = verifyOperationToken({
      token: minted.token,
      keys: FACILITATOR_KEYS,
      paymentRequirements: unquoted,
      accepted: quoted,
      resourceUrl: RESOURCE.url,
      nowSecs: minted.expiry + 1,
    });
    assert.equal(expired.ok, false);

    // Prototype-pollution keyId ('constructor', '__proto__', 'toString') must fail cleanly without throwing
    for (const badKeyId of ["constructor", "__proto__", "toString"]) {
      const protoRes = verifyOperationToken({
        token: `${badKeyId}.${minted.expiry}.fakeMac`,
        keys: FACILITATOR_KEYS,
        paymentRequirements: unquoted,
        accepted: quoted,
        resourceUrl: RESOURCE.url,
        nowSecs: minted.expiry - 10,
      });
      assert.equal(protoRes.ok, false);
      assert.equal(protoRes.errorReason, X402_ERROR_CODES.INVALID_CREDENTIAL);
    }
  });

  it("handles terminal 1Click failures, quote mismatch, insufficient deposit, slippage clamping, and /supported", () => {
    assert.equal(clampSlippageBps(undefined), 50);
    assert.equal(clampSlippageBps(1), 10);
    assert.equal(clampSlippageBps(999), 300);

    const supported = buildSupportedKindEntry("eip155:56");
    assert.equal(supported.x402Version, 2);
    assert.deepEqual(supported.extra["transaction-proof"].bindingModes, ["instrument"]);

    const step1 = buildUnquotedPaymentRequired({
      resource: RESOURCE,
      destination: DESTINATION,
      origins: [ORIGIN_ARB],
    });
    const unquoted = step1.paymentRequired.accepts[0]!;
    const refundDeadline = "2026-12-23T18:00:00Z";
    const nowSecs = Math.floor(Date.parse("2026-12-23T17:55:00Z") / 1000);
    const depositAddress = "0x76b4c56085ED136a8744D52bE956396624a730E8";
    const minted = mintOperationToken({
      keyId: "k1",
      keySecret: FACILITATOR_KEYS.k1,
      refundDeadline,
      network: unquoted.network,
      payTo: depositAddress,
      asset: unquoted.asset,
      amount: "1509500",
      resourceUrl: RESOURCE.url,
      destination: DESTINATION,
    });
    const quoted = applyQuoteToRequirements({
      resource: RESOURCE,
      unquotedEntry: unquoted,
      quote: { depositAddress, amountIn: "1509500", refundDeadline, operationToken: minted.token },
    }).quotedEntry;
    const transfer = buildTransferPaymentSignature({
      resourceUrl: RESOURCE.url,
      quotedEntry: quoted,
      transactionId: "0x1111111111111111111111111111111111111111111111111111111111111111",
    }).payload;

    const store = new InMemoryConsumptionStore();
    const expectedAsset = "nep141:bsc-0x55d398326f99059ff775485246999027b3197955.omft.near";

    // Insufficient origin deposit
    const insuff = settleNearIntentsTransfer({
      paymentPayload: transfer,
      paymentRequirements: unquoted,
      expectedResourceUrl: RESOURCE.url,
      facilitatorKeys: FACILITATOR_KEYS,
      expectedOneClickDestinationAsset: expectedAsset,
      consumptionStore: store,
      nowSecs,
      delivery: {
        status: "SUCCESS",
        depositAddress,
        originDepositedAmount: "1509499",
        quoteRequest: { destinationAsset: expectedAsset, recipient: DESTINATION.recipient, amount: DESTINATION.amount },
      },
    });
    assert.equal(insuff.response.errorReason, X402_ERROR_CODES.INSUFFICIENT_AMOUNT);

    // Non-numeric originDepositedAmount must fail-closed with INSUFFICIENT_AMOUNT (never throw)
    const nonNum = settleNearIntentsTransfer({
      paymentPayload: transfer,
      paymentRequirements: unquoted,
      expectedResourceUrl: RESOURCE.url,
      facilitatorKeys: FACILITATOR_KEYS,
      expectedOneClickDestinationAsset: expectedAsset,
      consumptionStore: store,
      nowSecs,
      delivery: {
        status: "SUCCESS",
        depositAddress,
        originDepositedAmount: "not-a-number",
        quoteRequest: { destinationAsset: expectedAsset, recipient: DESTINATION.recipient, amount: DESTINATION.amount },
      },
    });
    assert.equal(nonNum.response.errorReason, X402_ERROR_CODES.INSUFFICIENT_AMOUNT);

    // Missing originDepositedAmount on SUCCESS must fail-closed as SETTLEMENT_PENDING
    const missingAmt = settleNearIntentsTransfer({
      paymentPayload: transfer,
      paymentRequirements: unquoted,
      expectedResourceUrl: RESOURCE.url,
      facilitatorKeys: FACILITATOR_KEYS,
      expectedOneClickDestinationAsset: expectedAsset,
      consumptionStore: store,
      nowSecs,
      delivery: {
        status: "SUCCESS",
        depositAddress,
        quoteRequest: { destinationAsset: expectedAsset, recipient: DESTINATION.recipient, amount: DESTINATION.amount },
      },
    });
    assert.equal(missingAmt.response.errorReason, X402_ERROR_CODES.SETTLEMENT_PENDING);

    // Snapshot bound to a DIFFERENT depositAddress must fail with QUOTE_MISMATCH
    const wrongDepositAddr = settleNearIntentsTransfer({
      paymentPayload: transfer,
      paymentRequirements: unquoted,
      expectedResourceUrl: RESOURCE.url,
      facilitatorKeys: FACILITATOR_KEYS,
      expectedOneClickDestinationAsset: expectedAsset,
      consumptionStore: store,
      nowSecs,
      delivery: {
        status: "SUCCESS",
        depositAddress: "0x000000000000000000000000000000000000beef",
        originDepositedAmount: "1509500",
        quoteRequest: { destinationAsset: expectedAsset, recipient: DESTINATION.recipient, amount: DESTINATION.amount },
      },
    });
    assert.equal(wrongDepositAddr.response.errorReason, X402_ERROR_CODES.QUOTE_MISMATCH);

    // Quote destination mismatch
    const mismatch = settleNearIntentsTransfer({
      paymentPayload: transfer,
      paymentRequirements: unquoted,
      expectedResourceUrl: RESOURCE.url,
      facilitatorKeys: FACILITATOR_KEYS,
      expectedOneClickDestinationAsset: expectedAsset,
      consumptionStore: store,
      nowSecs,
      delivery: {
        status: "SUCCESS",
        depositAddress,
        originDepositedAmount: "1509500",
        quoteRequest: {
          destinationAsset: expectedAsset,
          recipient: "0x000000000000000000000000000000000000dead",
          amount: DESTINATION.amount,
        },
      },
    });
    assert.equal(mismatch.response.errorReason, X402_ERROR_CODES.QUOTE_MISMATCH);

    // Terminal failure (REFUNDED / FAILED / KYT_BLOCKED)
    for (const terminal of ["REFUNDED", "FAILED", "KYT_BLOCKED"] as const) {
      const failed = settleNearIntentsTransfer({
        paymentPayload: transfer,
        paymentRequirements: unquoted,
        expectedResourceUrl: RESOURCE.url,
        facilitatorKeys: FACILITATOR_KEYS,
        expectedOneClickDestinationAsset: expectedAsset,
        consumptionStore: store,
        nowSecs,
        delivery: {
          status: terminal,
          depositAddress,
          refundTo: "0x2527D02599Ba641c19Fea793Cd0f9A6e8457c317",
          quoteRequest: { destinationAsset: expectedAsset, recipient: DESTINATION.recipient, amount: DESTINATION.amount },
        },
      });
      assert.equal(failed.response.success, false);
      assert.equal(failed.response.errorReason, X402_ERROR_CODES.PAYMENT_FAILED);
      assert.equal(failed.response.extra?.status, terminal);
    }
  });

  it("bridges x402 challenge to Quietmark EIP-712 Invoice and exact SDK reference R", async () => {
    // Ephemeral throwaway test key (Anvil account #1, never holds funds)
    const testSigner = privateKeyToAccount(
      "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    );
    const jobId = ("0x" + "ab".repeat(32)) as Hex;
    const Cp = ("0x" + "11".repeat(32)) as Hex;
    const Cprice = ("0x" + "22".repeat(32)) as Hex;

    const identityChecksum = getAddress(CANONICAL_MAINNET_CONTRACTS.erc8004Identity.toLowerCase());
    const td = invoiceTypedData(56, {
      a: 425330n,
      b: 425331n,
      jobId,
      Cp,
      Cprice,
      minTier: 1,
      identityRegistry: identityChecksum,
    });
    const invoiceSig = await testSigner.signTypedData(td);

    const challenge = buildUnquotedPaymentRequired({
      resource: RESOURCE,
      destination: DESTINATION,
      origins: [ORIGIN_ARB],
      quietmark: {
        chainId: 56,
        identityRegistry: identityChecksum,
        c3QuietmarkRatings: CANONICAL_MAINNET_CONTRACTS.c3QuietmarkRatings,
        payeeAgentId: "425331",
        jobId,
        minTier: 1,
        Cp,
        Cprice,
        invoiceSig,
      },
    });

    const plan = await buildQuietmarkBridgePlan({
      requirement: challenge.paymentRequired.accepts[0]!,
      payerAgentId: "425330",
      expectedInvoiceSigner: testSigner.address,
    });

    // Must match @quietmark/sdk referenceString byte-for-byte
    const sdkRef = referenceString({
      chainId: 56n,
      identityRegistry: identityChecksum,
      a: 425330n,
      b: 425331n,
      jobId,
    });
    assert.equal(plan.confidentialTransferReference, sdkRef);
    assert.equal(plan.invoiceSignatureValid, true);
    assert.equal(plan.recoveredInvoiceSigner?.toLowerCase(), testSigner.address.toLowerCase());
    assert.equal(plan.minTierTag, "T1");

    // Without expectedInvoiceSigner, invoiceSignatureValid MUST stay null (never silently trust arbitrary signer)
    const planNoExpected = await buildQuietmarkBridgePlan({
      requirement: challenge.paymentRequired.accepts[0]!,
      payerAgentId: "425330",
    });
    assert.equal(planNoExpected.recoveredInvoiceSigner?.toLowerCase(), testSigner.address.toLowerCase());
    assert.equal(planNoExpected.invoiceSignatureValid, null);
  });

  it("blocks cross-resource receipt substitution even when destination amount and recipient match", () => {
    const resourceCheap = {
      url: "https://api.quietmark-agent.example/v1/cheap-ping",
      description: "Basic ping endpoint",
      mimeType: "application/json",
    };
    const resourcePremium = {
      url: "https://api.quietmark-agent.example/v1/premium-research",
      description: "High-value alpha research endpoint",
      mimeType: "application/json",
    };

    const cheapUnquoted = buildUnquotedPaymentRequired({
      resource: resourceCheap,
      destination: DESTINATION,
      origins: [ORIGIN_ARB],
    }).paymentRequired.accepts[0]!;

    const premiumUnquoted = buildUnquotedPaymentRequired({
      resource: resourcePremium,
      destination: DESTINATION,
      origins: [ORIGIN_ARB],
    }).paymentRequired.accepts[0]!;

    const refundDeadline = "2026-12-25T18:00:00Z";
    const nowSecs = Math.floor(Date.parse("2026-12-25T17:55:00Z") / 1000);
    const depositAddress = "0x3a64c56085ED136a8744D52bE956396624a730F1";
    const amountIn = "1509500";
    const expectedDestAsset = "nep141:bsc-0x55d398326f99059ff775485246999027b3197955.omft.near";

    // Legitimate quote minted strictly for resourceCheap
    const cheapToken = mintOperationToken({
      keyId: "k1",
      keySecret: FACILITATOR_KEYS.k1,
      refundDeadline,
      network: cheapUnquoted.network,
      payTo: depositAddress,
      asset: cheapUnquoted.asset,
      amount: amountIn,
      resourceUrl: resourceCheap.url,
      destination: DESTINATION,
    });

    const cheapQuoted = applyQuoteToRequirements({
      resource: resourceCheap,
      unquotedEntry: cheapUnquoted,
      quote: { depositAddress, amountIn, refundDeadline, operationToken: cheapToken.token },
    }).quotedEntry;

    const cheapTransfer = buildTransferPaymentSignature({
      resourceUrl: resourceCheap.url,
      quotedEntry: cheapQuoted,
      transactionId: "0x2222222222222222222222222222222222222222222222222222222222222222",
    }).payload;

    const delivery = {
      status: "SUCCESS" as const,
      depositAddress,
      originPayer: "0x2527D02599Ba641c19Fea793Cd0f9A6e8457c317",
      originDepositedAmount: amountIn,
      quoteRequest: {
        destinationAsset: expectedDestAsset,
        recipient: DESTINATION.recipient,
        amount: DESTINATION.amount,
      },
    };

    const store = new InMemoryConsumptionStore();

    // Attack A1: replay original cheapTransfer verbatim against resourcePremium
    const subVerbatim = settleNearIntentsTransfer({
      paymentPayload: cheapTransfer,
      paymentRequirements: premiumUnquoted,
      expectedResourceUrl: resourcePremium.url,
      facilitatorKeys: FACILITATOR_KEYS,
      expectedOneClickDestinationAsset: expectedDestAsset,
      consumptionStore: store,
      nowSecs,
      delivery,
    });
    assert.equal(subVerbatim.response.success, false);
    assert.equal(subVerbatim.response.errorReason, X402_ERROR_CODES.INVALID_CREDENTIAL);
    assert.equal(store.has(buildConsumptionKey(cheapQuoted)), false);

    // Attack A2: attacker rewrites payload.resource.url to resourcePremium while keeping cheapToken
    const forgedResourceTransfer = buildTransferPaymentSignature({
      resourceUrl: resourcePremium.url,
      quotedEntry: cheapQuoted,
      transactionId: "0x2222222222222222222222222222222222222222222222222222222222222222",
    }).payload;
    const subRewritten = settleNearIntentsTransfer({
      paymentPayload: forgedResourceTransfer,
      paymentRequirements: premiumUnquoted,
      expectedResourceUrl: resourcePremium.url,
      facilitatorKeys: FACILITATOR_KEYS,
      expectedOneClickDestinationAsset: expectedDestAsset,
      consumptionStore: store,
      nowSecs,
      delivery,
    });
    assert.equal(subRewritten.response.success, false);
    assert.equal(subRewritten.response.errorReason, X402_ERROR_CODES.INVALID_CREDENTIAL);
    assert.equal(store.has(buildConsumptionKey(cheapQuoted)), false);

    // Legitimate settlement on resourceCheap still succeeds exactly once
    const legit = settleNearIntentsTransfer({
      paymentPayload: cheapTransfer,
      paymentRequirements: cheapUnquoted,
      expectedResourceUrl: resourceCheap.url,
      facilitatorKeys: FACILITATOR_KEYS,
      expectedOneClickDestinationAsset: expectedDestAsset,
      consumptionStore: store,
      nowSecs,
      delivery,
    });
    assert.equal(legit.response.success, true);
    assert.equal(store.has(buildConsumptionKey(cheapQuoted)), true);
  });

  it("defeats concurrent double-settlement race: strictly 1 winner and N-1 duplicate_settlement rejections", async () => {
    const unquoted = buildUnquotedPaymentRequired({
      resource: RESOURCE,
      destination: DESTINATION,
      origins: [ORIGIN_ARB],
    }).paymentRequired.accepts[0]!;

    const refundDeadline = "2026-12-25T18:00:00Z";
    const nowSecs = Math.floor(Date.parse("2026-12-25T17:55:00Z") / 1000);
    const depositAddress = "0x9f14c56085ED136a8744D52bE956396624a730A9";
    const depositMemo = "qm-race-memo-01";
    const amountIn = "1509500";
    const expectedDestAsset = "nep141:bsc-0x55d398326f99059ff775485246999027b3197955.omft.near";

    const minted = mintOperationToken({
      keyId: "k1",
      keySecret: FACILITATOR_KEYS.k1,
      refundDeadline,
      network: unquoted.network,
      payTo: depositAddress,
      depositMemo,
      asset: unquoted.asset,
      amount: amountIn,
      resourceUrl: RESOURCE.url,
      destination: DESTINATION,
    });

    const quoted = applyQuoteToRequirements({
      resource: RESOURCE,
      unquotedEntry: unquoted,
      quote: { depositAddress, depositMemo, amountIn, refundDeadline, operationToken: minted.token },
    }).quotedEntry;

    const transferPayload = buildTransferPaymentSignature({
      resourceUrl: RESOURCE.url,
      quotedEntry: quoted,
      transactionId: "0x3333333333333333333333333333333333333333333333333333333333333333",
    }).payload;

    const delivery = {
      status: "SUCCESS" as const,
      depositAddress,
      depositMemo,
      originPayer: "0x2527D02599Ba641c19Fea793Cd0f9A6e8457c317",
      originDepositedAmount: amountIn,
      destinationTxHash: "0x76bfa242f20f3fee432f2ce774341143f4bfbdf924aefd575b8d752b3aec7e9c",
      quoteRequest: {
        destinationAsset: expectedDestAsset,
        recipient: DESTINATION.recipient,
        amount: DESTINATION.amount,
      },
    };

    const store = new InMemoryConsumptionStore();
    const CONCURRENCY = 10;

    // Simulate 10 parallel HTTP handlers racing on the same payment instrument
    const results = await Promise.all(
      Array.from({ length: CONCURRENCY }, () =>
        Promise.resolve().then(() =>
          settleNearIntentsTransfer({
            paymentPayload: transferPayload,
            paymentRequirements: unquoted,
            expectedResourceUrl: RESOURCE.url,
            facilitatorKeys: FACILITATOR_KEYS,
            expectedOneClickDestinationAsset: expectedDestAsset,
            consumptionStore: store,
            nowSecs,
            delivery,
          }),
        ),
      ),
    );

    const winners = results.filter((r) => r.response.success);
    const duplicates = results.filter(
      (r) => !r.response.success && r.response.errorReason === X402_ERROR_CODES.DUPLICATE_SETTLEMENT,
    );

    assert.equal(winners.length, 1);
    assert.equal(duplicates.length, CONCURRENCY - 1);
    assert.equal(store.has(buildConsumptionKey(quoted)), true);
  });
});
