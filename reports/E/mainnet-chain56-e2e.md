# Quietmark — BSC Mainnet (Chain 56) End-to-End Verification Report

- **Date:** 2026-12-19 UTC
- **Network:** BNB Smart Chain Mainnet (Chain ID `56`)
- **Disclosure:** Self-funded demonstration rating between two ERC-8004 agents created solely to verify Quietmark end-to-end on BSC Mainnet with production NEAR Intents Confidential Balances and NEAR Intel TDX TEE EIP-712 signing. No organic customer claim is implied. The BSC Mainnet contract deployer wallet (`0x0caf482bd7eee65ba4b039102977df917503722d`) is also the ERC-8004 NFT owner of Payee `#425331` and the gas-paying EOA that submitted `C3.submit()` (`0x76bfa242…7e9c`); Payer `#425330` is owned by a separate EOA so on-chain `sameOwner` separation is satisfied while both agents remain team-controlled for this verification run. After on-chain verification completed, remaining USDT principal was withdrawn back to BSC.

---

## 1. Deployed BSC Mainnet Contracts (3/3 Sourcify Verified — `match`)

> *Compiler note:* `contracts/foundry.toml` sets `bytecode_hash = "none"`, so Sourcify v2 reports `match` (source-verified creation and runtime bytecode equivalence after immutable masking) rather than `exact_match`.

| Contract | Address | Deploy Transaction | Sourcify Verification |
|---|---|---|---|
| `C1 WitnessedLogClient` | `0xC435985a254B6B8cB1925780416302bcBA151EA6` | `0x94f309b6869eb3546c540e4ccdda4d717b5fc5644eb9ce6f7e16f9c78dcacf14` | Verified (`match`), initial checkpoint `size = 17,360`, `root = 0xabe8c86bbdb3407b64ab18d2fe7bff36d0c0c1557644d3db78f07f807584a5d1` |
| `C2 HonkVerifier` (`bb 6.0.0 --optimized`) | `0xaaaDDdbAFE81CF2A7f2e3D69710a2D5EA6c1539a` | `0x7924f73a30181ce7d3beb9a36a0bab6caeb53996e37aed2b89aa46a1d4535350` | Verified (`match`), job `28914286-aeda-4209-91ae-55826a278b81`, single `17,108 B` runtime contract |
| `C3 QuietmarkRatings` | `0x71BA48400D7d3acA57dFeE6442a52b29E5fd68e2` | `0x0a2eca4cc45b0e462c4a9a7e72dc20860d37ed33b1d8f52bde7498fd9a1c51d3` | Verified (`match`), job `c998323b-4456-4667-89ab-54ae399de4eb`, wired to official Mainnet ERC-8004 v2.0.0 |
| Official ERC-8004 `IdentityRegistry` | `0x8004A169FB4a3325136eb29fA0ceB6D2e539a432` | External official registry | Live v2.0.0 |
| Official ERC-8004 `ReputationRegistry` | `0x8004BAa17C55a88189AE136b182e5fdA19dE9b63` | External official registry | Live v2.0.0 |

---

## 2. Official Mainnet ERC-8004 Registration & NEAR Intel TDX TEE Wiring

Both EIP-712 signatures (`Invoice` and `PaidRating`) were produced **inside NEAR Intents Intel TDX enclaves** via native `POST /v1/actions` (`native/evm/sign-typed-data`) after updating agent policies to revision 2 for Quietmark's Chain-56 EIP-712 domains:

| Role | Mainnet ERC-8004 Agent ID | ERC-8004 Registration Tx | NEAR TEE EVM Signer | Wiring Tx on BSC Mainnet |
|---|---|---|---|---|
| Payer A | `#425330` | `0x0ecfb89a3ba24dd44379d931fddb3648718e4aad1f55fbb4930a2884554fc160` | `0x489e368a62ebe932bea1917139bfc3cfee93e681` | `IdentityRegistry.approve()` `0x160ac9400a223c3b826495de04b10ee215ca7840d618af38da43c82853d4a0b4` (`isAuthorizedOrOwner = true`) |
| Payee B | `#425331` | `0xbd578fc5ff4e332cdba571cd6c2eaaab505b9015133f9ca319009a55a140b86a` | `0x93cb7ecac93725db7e7980238f4570e94ce8215a` | `C3.addInvoiceKey(425331, teeB)` `0xf362df22022229e43da6bb815d28bad8170b74d77ed960d54416dd5e15c57cbc` |

---

## 3. End-to-End Execution Trace

1. **TEE EIP-712 Invoice Signing (`payee-b2`):**
   - NEAR operation: `op_Y5AmvJs3DWR7-NDBkEBzRfIDqPlEeIpSOKoE4zlcP_s`
   - Verified recovered signer matches `0x93cb7ecac93725db7e7980238f4570e94ce8215a` against on-chain `C3.invoiceDigest(...)`.
   - `R = 0xd74bef9006666d12ab35c08c7fac636101351737a865c84e9a1b6317722b5f5c` (verified identical to `C3.computeReference(425330, 425331, jobId)`).
2. **Production NEAR Intents Confidential Transfer (`1.50 USDT`):**
   - NEAR operation: `op_LOdDagf1gCg3T6cvznkjWAIZqqlXpV8A2R0fwaSSlsY` (`PROVEN`)
   - Transparency log (`api.agentsonintents.com/log`): **`leaf_index = 17,394`**
   - Raw receipt opening/terms stay strictly private off-chain; only the public commitment `entry`, RFC 6962 inclusion path, and ZK proof reach BSC.
3. **Local Noir UltraHonk Proving:**
   - Proof size: `9,536 B` (ZK flavour, keccak transcript, 11 public inputs, tier `T1`)
   - Local verification: `verified = true` (`12.92 s` prove / `6.52 s` verify)
4. **TEE EIP-712 PaidRating Signing (`payer-a2`):**
   - NEAR operation: `op_WlfsWlL6GkhL8MikOUBo1B68wSMReDUP69Q75zW-1jk`
   - Verified recovered signer matches `0x489e368a62ebe932bea1917139bfc3cfee93e681` against on-chain `C3.paidRatingDigest(...)`.
5. **BSC Mainnet `C1.submitHead(17,360 → 17,405)`:**
   - Tx: `0x67ed8d850c764b251ce57f963c71801a820ad92fbf8a2ed19254de9a5c0a0843`
   - Gas used: `400,550`
   - Anchored head `#1` root: `0x649e964c2225818e5a863d738e4b31a89f42bfe5d82f4204885f0a4d1f1c6a61`
6. **BSC Mainnet `C3.submit()` + Official ERC-8004 Mirror:**
   - Tx: **`0x76bfa242f20f3fee432f2ce774341143f4bfbdf924aefd575b8d752b3aec7e9c`**
   - Block: `140,276,756` · Gas used: `1,556,618` (explicit `gasLimit = 2,500,000`) · Status: `success`
   - On-chain `C3.ratingCount()` = `1`
   - On-chain `C3.ratingAt(0)` = `{ a: 425330, b: 425331, tier: 1, rating: 95, leafIndex: 17394, headIndex: 1, mirrored: true }`
   - Official Mainnet ERC-8004 `ReputationRegistry.getSummary(425331, [C3], "quietmark-paid", "T1")` = **`[count=1, summaryValue=95, decimals=0]`**

---

## 4. Independent One-Command Verification

Anyone can re-verify this live BSC Mainnet transaction end-to-end without trusting this repository's static snapshots:

```sh
node dist/quietmark-verify.mjs --live
```

Expected checks:
- Decodes `C3.submit()` calldata directly from BSC Mainnet tx `0x76bfa242f20f3fee432f2ce774341143f4bfbdf924aefd575b8d752b3aec7e9c`
- Verifies Witness Ed25519 signature (`598165a1…1101`) & RFC 6962 inclusion for `leaf #17,394`
- Recomputes `R`, 11 public inputs, and recovers both NEAR TEE EIP-712 signers
- Executes live BSC Mainnet `C1`, `C2 HonkVerifier.verify()`, `C3`, and official ERC-8004 `getSummary` checks
- Verifies live NEAR Intel TDX enclave with a fresh 32-byte nonce + live peer TLS SPKI SHA-256 (`CLI 6/7`; Check #7 Intel PCK chain requires external `dstack-verifier`).

Clean public proof bundle (zero private receipt bytes): [`packages/verify-core/fixtures/mainnet-chain56-bundle.json`](../../packages/verify-core/fixtures/mainnet-chain56-bundle.json).
