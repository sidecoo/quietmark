# Quietmark

[![CI](https://github.com/sidecoo/quietmark/actions/workflows/ci.yml/badge.svg)](https://github.com/sidecoo/quietmark/actions/workflows/ci.yml)

**Verified AI agent reputation backed by real private payments — proves you paid, hides how much.**

Payment-backed reputation for ERC-8004 agents on BNB Chain, settled privately via NEAR Intents Confidential Balances (with native Intel TDX EIP-712 signing) and verified with Noir UltraHonk zero-knowledge proofs.

- **Track & Nomination:** BNB Chain Privacy Hackathon — NEAR Intents (Confidential Intents), category *Confidential Agents*
- **Live Web Console:** [https://quietmark.sidecoo.com](https://quietmark.sidecoo.com) · **30-Second Judge Dashboard:** [https://quietmark.sidecoo.com/judges.html](https://quietmark.sidecoo.com/judges.html) · **Offline Verifier:** [https://quietmark.sidecoo.com/verify.html](https://quietmark.sidecoo.com/verify.html) · **Machine Index:** [`/llms.txt`](https://quietmark.sidecoo.com/llms.txt)
- **Public Repository:** [https://github.com/sidecoo/quietmark](https://github.com/sidecoo/quietmark) · **Demo Video:** [https://youtu.be/4C746y_iOOA](https://youtu.be/4C746y_iOOA) *(1:50)* · **License:** MIT ([`LICENSE`](LICENSE))
- **Environment Labels:** **live mainnet** (BSC Chain 56 `C1/C2/C3` 3/3 Sourcify verified (`match`), official ERC-8004 v2.0.0 mirror, production NEAR Intents Confidential Balances & Intel TDX `/tee/*` verified via `@phala/dcap-qvl`), **testnet** (archived Chain 97 deployment & leaf `#17,202` proof), **simulated** (byte-identical mock log in local E2E & CI), **self-operated** (head relayer & static web console).

---

## 60 Seconds for Judges — Do This → See That

No wallet, backend, or screenshot trust required:

| # | Do this | You'll see |
|---:|---|---|
| 1 | Open [quietmark.sidecoo.com](https://quietmark.sidecoo.com) | Read-only BSC Mainnet verification runs automatically on load: green verified status for **leaf `#17,394`** (`1.50 USDT` confidential transfer), `C1`/`C2`/`C3` (**3/3 Sourcify `match`**), and official ERC-8004 `95/100 (T1)`. |
| 2 | Open [quietmark.sidecoo.com/judges.html](https://quietmark.sidecoo.com/judges.html) | 30-second live browser audit: BSC Mainnet calldata decode, **3× 1-byte tamper rejections** (including live `C2 HonkVerifier.verify()`), live NEAR Intel TDX DCAP (**Browser `6/7`**), and **1-click x402 `scheme_exact_nearintents` + keyless `@quietmark/mcp`** live check. |
| 3 | Run `node dist/quietmark-verify.mjs --live` *(zero `npm install`)* | **OVERALL: PASS** — Witness Ed25519 `VALID`, RFC 6962 inclusion (`leaf #17,394`) `VALID`, NEAR TEE EIP-712 signers (`#425330`/`#425331`) `VALID`, live `C2 HonkVerifier.verify()` + ERC-8004 `[1, 95, 0]`, and live Intel TDX **`7/7` DCAP** (Intel Production Root CA + live TLS SPKI SHA-256). |
| 4 | Run `node dist/quietmark-verify.mjs --bundle packages/verify-core/fixtures/mainnet-chain56-bundle.json` | Air-gapped offline Noir UltraHonk pairing verification via `@aztec-foundation/bb.js` in **~413 ms**. |
| 5 | Inspect BSC Mainnet [`0x76bfa242…7e9c`](https://bscscan.com/tx/0x76bfa242f20f3fee432f2ce774341143f4bfbdf924aefd575b8d752b3aec7e9c) | Block `140,276,756`, `1,556,618` gas, `mirrored = true` into official ERC-8004 `ReputationRegistry` (`0x8004BAa1…9b63`) with zero exact price or NEAR account exposed on chain. |
| 6 | Run `npm install && npm test` | **168/168 PASS** across SDK, MockLog, Noir circuit, `verify-core`, `x402` (`scheme_exact_nearintents` incl. cross-resource substitution & concurrent double-settlement defenses), and keyless `@quietmark/mcp`. |
| 7 | Run `node scripts/e2e-local.mjs` | Full local Chain-97 Anvil fork end-to-end reproduction in **29.6 s**. |

---

## 1. Target Users & The Structural Leak We Solve

### Who Uses Quietmark

1. **Autonomous commercial agents on BSC / ERC-8004** selling inference, data feeds, research, or tool execution behind HTTP 402 who need verifiable payment-backed reputation without publishing exact invoice prices, client lists, or weekly revenue.
2. **Agent routers, marketplaces, and orchestrators** that weight counterparty trust by verified payment tiers (`T0–T4`) and distinct payers rather than sybil-prone unbacked reviews.
3. **Enterprise and treasury agent operators** integrating confidential settlement rails (NEAR Intents Confidential Balances + Intel TDX key custody) with public BNB Chain identity and reputation registries.

*Ecosystem context:* Quietmark is built by the `sidecoo` team (`sidecoo.com`), an early BNB Chain agent identity ecosystem participant recognized among [@BinanceWallet](https://x.com/BinanceWallet/status/2031297954614116634) Agent ID Pioneer accounts based on on-chain interactions — directly experiencing the structural leakage of public ERC-8004 agent wallets on BSC.

*Honest economic scope:* Each on-chain rating currently consumes ~1.40M–1.56M gas on BSC plus 2.7–2.9 s native proving (19.7 s via `bb.js` WASM). That cost fits commercial jobs (`T1`–`T4`, `$1`–`$1,000+`) or periodic reputation checkpoints rather than rating every `$0.01` (`T0`) micro-call individually.

### Two-Pillar Empirical Baseline (Sybil Reviews × Public Payment Leakage)

Commercial AI agents on BNB Chain face a two-sided deadlock backed by independent peer-reviewed measurement and our own BSC on-chain audit:

1. **Unbacked ERC-8004 reviews are already Sybil-dominated ([`arXiv:2606.26028`](https://arxiv.org/abs/2606.26028), Xiong et al. 2026):** In an empirical study of live ERC-8004 deployments, **59.2% of BSC reviewers** exhibit coordinated Sybil behavior; after filtering Sybil reviews, **77.9% of rated BSC agents drop to zero reviews**, and only **4%** of registered BSC agents resolve to valid registration profiles with active service endpoints.
2. **Public on-chain payment backing leaks commercial secrets ([`docs/LEAK-STATS.md`](docs/LEAK-STATS.md)):** On BSC, ERC-8004 registers `agentWallet == owner` by default (**99.8%**), turning an identity lookup directly into a full stablecoin ledger where exact invoice prices, customer lists, and weekly revenue are one SQL query away.

| Measured Metric | Value | Scope & Source |
|---|---|---|
| BSC ERC-8004 Sybil reviewers | **59.2%** | Xiong et al. (2026), [`arXiv:2606.26028`](https://arxiv.org/abs/2606.26028) (*Can Trustless Agents Be Trusted?*) |
| BSC rated agents dropping to zero after Sybil filter | **77.9%** (only **4%** active endpoints) | Same study ([`arXiv:2606.26028`](https://arxiv.org/abs/2606.26028)) |
| ERC-8004 `agentWallet == owner` at registration | **99.8%** (`3,828 / 3,835`) & **50 / 50** random checks | Measured on BSC Mainnet (`425,255` identities, block `140,019,644`) |
| Base x402 stablecoin settlements (7 days) | **1,508,158 payments** (`$335,034.80 USDC`, ≤10,673 payers, 4,595 payees) | 100% attributable payer → payee; top 10 payees take 87.4% ([`docs/LEAK-STATS.md`](docs/LEAK-STATS.md)) |
| Solana x402 stablecoin settlements (same 7 days) | **164,387 payments** (`$48,181.11 USDC`) | Same 7-day window ([`docs/LEAK-STATS.md`](docs/LEAK-STATS.md)) |

*Honest boundary:* Current BSC x402 agent payment volume is still small (`0 / 50` sampled BSC identity wallets had USDT/USDC transfers in a 30.6-hour window; 95% Wilson upper bound `7.1%`). The leakage is structural; Quietmark closes both halves of the deadlock before volume scales.

### Structural Comparison Across Agent-Receipt Approaches

| Property | **Quietmark (This Repo)** | Public On-Chain Payment + Semaphore Reviews | 1Click Merkle Selective-Disclosure Receipts |
|---|---|---|---|
| Hides exact invoice amount & stablecoin on BSC | **Yes** (Noir UltraHonk proves `amount ≥ tier`) | No (payment transfer & amount are public on chain) | Off-chain only (no ZK range/tier proof) |
| Hides payee & payer NEAR Intents accounts | **Yes** (salted `Cp` + confidential balances) | No (public chain payment leg) | Partial (selective view cannot verify 1Click Ed25519 sig) |
| Live BSC Mainnet contracts & official ERC-8004 mirror | **Yes** (`C1/C2/C3` 3/3 Sourcify `match`, `mirrored=true`) | Testnet only in typical designs | No BSC smart contracts |
| Hardware TEE attestation verified in browser & CLI | **Yes** (`@phala/dcap-qvl`: Browser `6/7` · CLI `7/7`) | None | Off-chain notary only |
| x402 `scheme_exact_nearintents` (2026-12-21) + Keyless MCP | **Yes** (`packages/x402-adapter` + `packages/mcp`) | Standard x402 only | Not integrated |

---

## 2. Chains & Contract Addresses

### BSC Mainnet (Chain ID `56`) — Live Production End-to-End

| Contract | Role | Address | Explorer | Source Verification / Status |
|---|---|---|---|---|
| Official ERC-8004 `IdentityRegistry` | External canonical agent identity NFT registry | `0x8004A169FB4a3325136eb29fA0ceB6D2e539a432` | [BscScan](https://bscscan.com/address/0x8004A169FB4a3325136eb29fA0ceB6D2e539a432) | Live & verified (official ERC-8004 v2.0.0); registered `#425330` & `#425331` |
| Official ERC-8004 `ReputationRegistry` | External canonical agent reputation registry (mirrored by C3) | `0x8004BAa17C55a88189AE136b182e5fdA19dE9b63` | [BscScan](https://bscscan.com/address/0x8004BAa17C55a88189AE136b182e5fdA19dE9b63) | Live & verified (official ERC-8004 v2.0.0); `getSummary(425331, [C3], "quietmark-paid", "T1") = [1, 95, 0]` |
| `C1 WitnessedLogClient` | Strict Ed25519 + RFC 6962 light client tracking NEAR Intents log | `0xC435985a254B6B8cB1925780416302bcBA151EA6` | [BscScan](https://bscscan.com/address/0xC435985a254B6B8cB1925780416302bcBA151EA6) · [Deploy Tx](https://bscscan.com/tx/0x94f309b6869eb3546c540e4ccdda4d717b5fc5644eb9ce6f7e16f9c78dcacf14) | **Live & Sourcify verified (`match`)** ([Sourcify](https://sourcify.dev/#/lookup/0xC435985a254B6B8cB1925780416302bcBA151EA6)); head #1 advanced live `17,360 → 17,405` ([`submitHead` Tx](https://bscscan.com/tx/0x67ed8d850c764b251ce57f963c71801a820ad92fbf8a2ed19254de9a5c0a0843), `400,550` gas) |
| `C2 HonkVerifier` | Single-contract `bb 6.0.0 --optimized` UltraHonk ZK verifier | `0xaaaDDdbAFE81CF2A7f2e3D69710a2D5EA6c1539a` | [BscScan](https://bscscan.com/address/0xaaaDDdbAFE81CF2A7f2e3D69710a2D5EA6c1539a) · [Deploy Tx](https://bscscan.com/tx/0x7924f73a30181ce7d3beb9a36a0bab6caeb53996e37aed2b89aa46a1d4535350) | **Live & Sourcify verified (`match`)** ([Sourcify](https://sourcify.dev/#/lookup/0xaaaDDdbAFE81CF2A7f2e3D69710a2D5EA6c1539a)); `17,108 B` runtime bytecode; `745,973` verify gas |
| `C3 QuietmarkRatings` | Invoice keys, log-clock revocation, ZK verify, permissionless `retryMirror` | `0x71BA48400D7d3acA57dFeE6442a52b29E5fd68e2` | [BscScan](https://bscscan.com/address/0x71BA48400D7d3acA57dFeE6442a52b29E5fd68e2) · [Deploy Tx](https://bscscan.com/tx/0x0a2eca4cc45b0e462c4a9a7e72dc20860d37ed33b1d8f52bde7498fd9a1c51d3) | **Live & Sourcify verified (`match`)** ([Sourcify](https://sourcify.dev/#/lookup/0x71BA48400D7d3acA57dFeE6442a52b29E5fd68e2)); live [`submit()` Tx](https://bscscan.com/tx/0x76bfa242f20f3fee432f2ce774341143f4bfbdf924aefd575b8d752b3aec7e9c) (`1,556,618` gas, `mirrored = true`) |

*Compiler note:* `contracts/foundry.toml` sets `bytecode_hash = "none"`, so Sourcify v2 reports `match` (source-verified creation and runtime equivalence after immutable masking) rather than `exact_match`.

*Live BSC Mainnet E2E highlight ([`reports/E/mainnet-chain56-e2e.md`](reports/E/mainnet-chain56-e2e.md)):* Both `Invoice` (Payee `#425331`, TEE EVM `0x93cb…215a`) and `PaidRating` (Payer `#425330`, TEE EVM `0x489e…e681`) EIP-712 signatures were generated inside NEAR Intents Intel TDX enclaves (`native/evm/sign-typed-data`). A real production `1.50 USDT` NEAR confidential transfer landed at transparency log **`leaf #17,394`**, proved locally with Noir UltraHonk (`9,536 B`), anchored via `C1.submitHead(17,360 → 17,405)`, and submitted via `C3.submit()` (`0x76bfa242…7e9c`, Block `140,276,756`, `1,556,618` gas), mirroring `95/100 (T1)` into official Mainnet ERC-8004 `ReputationRegistry`. *Disclosure: Rating #0 is a self-funded demonstration rating deployed for protocol verification; contracts are not externally audited.*

### BSC Testnet (Chain ID `97`) — Historical Circuit-Compatibility Verification

| Contract | Role | Address | Explorer | Source Verification / Status |
|---|---|---|---|---|
| Official ERC-8004 `IdentityRegistry` | External testnet identity registry | `0x8004A818BFB912233c491871b3d84c89A494BD9e` | [BscScan Testnet](https://testnet.bscscan.com/address/0x8004A818BFB912233c491871b3d84c89A494BD9e) | Live & verified (official ERC-8004 v2.0.0) |
| Official ERC-8004 `ReputationRegistry` | External testnet reputation registry | `0x8004B663056A597Dffe9eCcC1965A193B7388713` | [BscScan Testnet](https://testnet.bscscan.com/address/0x8004B663056A597Dffe9eCcC1965A193B7388713) | Live & verified (official ERC-8004 v2.0.0) |
| `C1 WitnessedLogClient` | Testnet light client (head #1 `17,076 → 17,224`, anchoring `leaf #17,202`) | `0x991f9bb0CD8136f4681cee4f3344D032Af49cDee` | [BscScan Testnet](https://testnet.bscscan.com/address/0x991f9bb0CD8136f4681cee4f3344D032Af49cDee) · [`submitHead` Tx](https://testnet.bscscan.com/tx/0x9e2d9c82bab55eb6470978f0e36e65c230410efea7d271fa193ca00285871c61) | Sourcify verified (`match`, `62525800`); historical circuit-compatibility proof (`leaf #17,202`, `verifyInclusion = true`) |
| `C2 HonkVerifier` | Testnet UltraHonk verifier | `0x8fEBeAB13E3B26b70cD12CbB59bcD29D6648Be5a` | [BscScan Testnet](https://testnet.bscscan.com/address/0x8fEBeAB13E3B26b70cD12CbB59bcD29D6648Be5a) | Sourcify verified (`match`, `62525802`) |
| `C3 QuietmarkRatings` | Testnet ratings contract | `0x16d5d261e5A3901f0A58479497eE2380536712dF` | [BscScan Testnet](https://testnet.bscscan.com/address/0x16d5d261e5A3901f0A58479497eE2380536712dF) | Sourcify verified (`match`, `62525805`) |

---

## 3. What Stays Private vs. What Remains Public

Full 14-row actor matrix: [`THREAT-MODEL.md`](THREAT-MODEL.md) §1 · [`visibility.json`](visibility.json) · interactive "Competitor View" & matrix on [quietmark.sidecoo.com](https://quietmark.sidecoo.com).

### What Stays Hidden from the Public

- **Exact payment amount and stablecoin choice:** Proven in zero knowledge against the payee's salted invoice commitment `Cprice`; BSC only sees that the amount meets `tier` (`T0 $0.01` … `T4 $1,000`) in one of 5 USD stablecoins.
- **Payee's NEAR Intents account:** Hidden behind a fresh salted commitment `Cp` per invoice.
- **Payer's NEAR Intents account & agent confidential balances:** Receipts name no payer; balances live in FAR confidential accounts (operator access-controlled, never written to a public chain).
- **Receipt opening & terms (`terms`, `resourceId`, `salt`, `priceSalt`):** Only `entry = SHA-256(opening)` and `nullifier = SHA-256("quietmark/nullifier/v1" || 0x00 || resourceId)` reach BSC.

### What Remains Public (Disclosed Explicitly)

- **On BSC for every submitted rating (calldata, events, or derivable):** payer `agentId` (`a`), payee `agentId` (`b`), `jobId`, `tier` and `minTier`, `rating`, signature `deadline`, `entry`, `leafIndex` and Merkle path, `headIndex`, `Cp`, `Cprice`, `nullifier`, recovered invoice-key and rating-signer EVM addresses, relaying gas-payer address, and block timestamp — plus every head stored in `C1` and every `addInvoiceKey` / `revokeInvoiceKey` call.
- **Settlement order & coarse timing:** `leafIndex` is public in v1/v2, revealing log ordering and timing bounded by observed head intervals.
- **Deposits, withdrawals, and NEAR wallet policy:** 1Click public-chain transfers and status endpoints link deposit addresses/txs to credited accounts; NEAR `agent_create` links owner to agent wallet on NEAR.
- **Operator access control:** NEAR Intents confidentiality is **access control** (Agent API TEE, OutLayer custody, Defuse, FAR validators, and 1Click solvers), **not end-to-end encryption**.

---

## 4. Architecture & Component Status

```text
   Payee B (ERC-8004 #425331)                    Payer A (ERC-8004 #425330)
   ──────────────────────────                    ──────────────────────────
   1. addInvoiceKey(b, TEE_B) on C3              1b. approve(TEE_A, a) on ERC-8004
   2. NEAR TEE EIP-712 Invoice(Cp, Cprice) ────▶ 3. NEAR Intents Confidential Transfer
                                                    (reference = sha256:R -> leaf #17,394)
                                                            │
                                                            ▼
   NEAR Intents Transparency Log (live)             Private Receipt (off-chain only)
   • Witness Ed25519 head + C2SP tlog-tiles         (opening + terms + salts)
   • TEE Notary C2SP cosig + Intel TDX v4 quote             │
              │                                             ▼
              │  C5 Relayer / Permissionless        4. C2 Noir UltraHonk Prover
              ▼  C1.submitHead()                       (177,292 gates, 9,536 B proof)
   C1 WitnessedLogClient (BSC Mainnet) ◀────────────────────┤
   • Strict Ed25519 + RFC 6962 consistency                  ▼
   • Permanent freeze on reportEquivocation         5. NEAR TEE EIP-712 PaidRating
                                                       -> C3 QuietmarkRatings.submit()
                                                       • Inclusion + Proof + Log-Clock
                                                       • Single-use nullifier & jobId
                                                       • Gas-capped 350k mirror + retryMirror()
                                                         ──▶ Official ERC-8004 ReputationRegistry
```

### Live Mainnet / Testnet / Simulated / Self-Operated Disclosure

| ID | Component | Location | Environment Label & Disclosure |
|---|---|---|---|
| **C1** | `WitnessedLogClient` (Ed25519 + RFC 6962 light client) | `contracts/src/WitnessedLogClient.sol` | **live mainnet (`0xC435…1EA6`)** & archived testnet (`0x991f…cDee`) — 3/3 Sourcify verified (`match`); live head `#1` (`17,360 → 17,405`) anchors real confidential receipt `leaf #17,394` on BSC Mainnet |
| **C2** | Noir UltraHonk Receipt Circuit & `--optimized` Verifier | `circuits/receipt/`, `contracts/src/verifier/HonkVerifier.sol` | **live mainnet (`0xaaaD…539a`)** & local prover — Sourcify verified (`match`); `9,536 B` UltraHonk proof verified live on BSC Mainnet inside `C3.submit()` (`0x76bfa242…7e9c`) |
| **C3** | `QuietmarkRatings` (invoice keys, log-clock, `retryMirror`) | `contracts/src/QuietmarkRatings.sol` | **live mainnet (`0x71BA…68e2`)** — Sourcify verified (`match`); wired live to official Chain-56 ERC-8004 v2.0.0 (`IdentityRegistry` + `ReputationRegistry`) with `mirrored = true` |
| **C4** | `@quietmark/sdk`, `@quietmark/prover`, `@quietmark/verify-core` | `packages/sdk/`, `packages/prover/`, `packages/verify-core/` | **local libraries & single-file CLI (`dist/quietmark-verify.mjs`)** — shared verifier core powering CLI (`--live` 7/7 TDX DCAP + `--bundle` air-gapped `bb.js`) and browser verification |
| **C4b** | `@quietmark/x402-adapter` (`scheme_exact_nearintents` v2) | `packages/x402-adapter/` | **local protocol library** — implements 2026-12-21 `x402-foundation/x402` NEAR Intents two-step 402 flow, RFC 8785 JCS HMAC `operationToken`, replay-safe consumption store, and `extra.quietmark` ERC-8004 bridge |
| **C4c** | `@quietmark/mcp` (Keyless Verification & Reputation MCP) | `packages/mcp/` | **local stdio MCP server (strictly keyless)** — 4 read-only tools (`quietmark_agent_reputation`, `quietmark_verify_receipt`, `quietmark_tdx_status`, `quietmark_build_x402_challenge`); never holds private keys or writes to chain ([`packages/mcp/README.md`](packages/mcp/README.md)) |
| **C5** | Head Relayer, TDX Notary Verifier & Explorer API | `services/relayer/` | **self-operated** — Docker (`128m` cap); supports `live` mode (fail-closed PCCS via `dstack-verifier`) and **simulated** `fixture` mode (default in `docker-compose.yml`) |
| **C7** | Byte-Identical Mock Transparency Log | `packages/mocklog/` | **simulated** — deterministic stand-in for local E2E & CI (`534/534` valid accepted & `5,371/5,371` tampers rejected by official SDK `0.9.8`) |
| **C8** | Static Web Audit Console, `/judges.html`, `/verify.html`, `/llms.txt` | `apps/web/`, `apps/web/judges.html`, `apps/web/public/verify.html`, `apps/web/public/llms.txt` | **self-operated** — zero external CDN, strict CSP (zero WASM / zero `unsafe-eval`); reads BSC Mainnet RPC + NEAR `/tee/*` + Phala PCCS (`@phala/dcap-qvl` pure JS) directly |
| **Live Captures** | Public NEAR Intents log, `/tee/*`, Chain-56 proof bundle | `fixtures/live/`, `fixtures/sol/live/`, `services/relayer/fixtures/` | **live** — 17,024 full-leaf recomputation, 17,076 consistency/inclusion, live Chain-56 bundle (`leaf #17,394`), Intel TDX v4 quote, 46 BSC tokens |

---

## 5. Known Limitations, Trust Assumptions, Abuse Risks & Next Milestones

Detailed analysis in [`THREAT-MODEL.md`](THREAT-MODEL.md) §§3, 6, 7 and [`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md):

- **Honest Intel TDX attestation scope (`Browser 6/7 · CLI 7/7` via pure-JS `@phala/dcap-qvl`):** Both the web console (`/judges.html` and Explorer tab) and `dist/quietmark-verify.mjs --live` verify the live NEAR `/tee/attestation` Intel TDX v4 quote cryptographically against Intel's Production Root CA (PCK cert chain, CRLs, QE Report, ECDSA-P256 quote signature, and TCB `UpToDate` via `@phala/dcap-qvl` + CORS-enabled PCCS, zero WASM). Two honest boundaries remain: (1) browsers cannot read peer TLS SPKI certificates (Check #6 passes in CLI for `7/7`), and (2) the TDX quote binds `log_key || notary_key` inside the enclave, whereas `C1` pins the independent witness key (`598165a1…1101`), which is verified inside `app_compose` against `compose_hash`.
- **Confidentiality model:** NEAR Intents confidential balances rely on operator access control (FAR / Defuse / 1Click solvers), not end-to-end encryption.
- **Relay lag & stale-checkpoint window (`QM-RT-05`):** Witness checkpoints carry no timestamp; during a prolonged relayer outage (`> 10 min`), a censoring payee could submit a stale head to lock an earlier `cutoffSize`. Mitigated by redundant `< 2 min` relayers, lag alerts, and permissionless `submitHead` so any payer can advance C1 before the grace window closes.
- **Self-dealing & Sybil abuse:** Ratings cost transfer fees plus BSC gas, not the tier face value; a payee can recycle funds across colluding agents. Quietmark enforces `a != b`, distinct ERC-8004 owners, single-use `nullifier`/`jobId`, and exposes distinct-payer counts so downstream consumers weight by independent payers. Rating `#0` on BSC Mainnet (`#425330 → #425331`) is explicitly disclosed as a self-funded demonstration rating.
- **Per-deployment key hygiene (`QM-RT-09`):** `Invoice` signatures omit `verifyingContract` for portability; migrating to a future C3 deployment requires registering a fresh invoice key and filtering ERC-8004 `getSummary` by the canonical C3 address.
- **Not externally audited:** Security review to date consists of automated static analysis, mutation testing, differential fuzzing, and an internal blind adversarial review (`docs/REDTEAM-REPORT.md`).
- **Next milestones:** Independent third-party smart-contract & circuit security audit, optional on-chain Intel TDX quote verification, and recursive batch proving to amortize verification gas across micro-payments (`T0`).

---

## 6. Verified Benchmarks & Security Scorecard

All numbers below match raw command logs committed in `reports/` and indexed in [`evidence.json`](evidence.json):

| Verification Gate | Result | Raw Evidence |
|---|---|---|
| Live BSC Mainnet (Chain 56) End-to-End (`C1.submitHead` + `C3.submit` + Official ERC-8004 Mirror + NEAR TEE Signing) | **PASS (`mirrored = true`, 3/3 Sourcify)** | [`reports/E/mainnet-chain56-e2e.md`](reports/E/mainnet-chain56-e2e.md) |
| Offline Foundry Suite (C1, Ed25519 RFC 8032 + Wycheproof + order-2L regression, RFC 6962, Verifier, C3 unit + `retryMirror` + 2 stateful invariants × 2,048 calls) | **84 / 84 PASS** | [`reports/D/forge-test.log`](reports/D/forge-test.log) |
| Official BSC Testnet (Chain 97) ERC-8004 Fork Suite | **6 / 6 PASS** | [`reports/D/fork97-tests.log`](reports/D/fork97-tests.log) |
| SDK, MockLog, Noir Circuit, Verify-Core, x402 Adapter (incl. cross-resource substitution & concurrent double-settlement tests) & Keyless MCP Tests (`npm test`) | **168 / 168 PASS** | [`reports/D/npm-test.log`](reports/D/npm-test.log) · [`packages/verify-core/test/verify-core.test.ts`](packages/verify-core/test/verify-core.test.ts) · [`packages/x402-adapter/test/x402-adapter.test.ts`](packages/x402-adapter/test/x402-adapter.test.ts) · [`packages/mcp/test/mcp.test.ts`](packages/mcp/test/mcp.test.ts) |
| Extended Circuit vs `strictCheck` Differential Fuzz (1,000 cases) | **0 disagreements** | [`reports/B/differential-1000.txt`](reports/B/differential-1000.txt) |
| MockLog vs Official `@near-intents-agent-api/sdk` 0.9.8 Differential | **534 / 534 valid · 5,371 / 5,371 tampers rejected** | [`reports/C/differential.md`](reports/C/differential.md) |
| C3 `QuietmarkRatings.sol` Mutation Testing | **12 / 12 killed (100%)** | [`reports/D/mutation.md`](reports/D/mutation.md) |
| C1 `WitnessedLogClient.sol` & Ed25519 Mutation Testing | **All non-equivalent killed** | [`reports/A/mutation.md`](reports/A/mutation.md) |
| Slither 0.11.6 & `forge lint` Static Analysis | **0 High · 0 real Medium** | [`reports/D/static-analysis.md`](reports/D/static-analysis.md) |
| Relayer TEE Notary / Intel TDX v4 + Live Tile Consistency + Equivocation + REST API Tests | **18 / 18 PASS** | [`services/relayer/test/attestation.test.ts`](services/relayer/test/attestation.test.ts) |
| Static Web Console Cryptography, Mainnet Bundle, x402 Browser Binding, XSS, CSP & Data Integrity Tests | **11 / 11 PASS** | [`apps/web/test/web.test.ts`](apps/web/test/web.test.ts) |
| Full-Repo GitHub Actions CI (`packages` + `web` + `relayer` + `contracts`) | **Configured (`.github/workflows/ci.yml`)** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |
| Internal Blind Adversarial Security Review (not externally audited) & Remediation | **4 High + 4 Medium closed** | [`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md) |

### Measured Gas (BSC Mainnet Live & Chain-97 Prague Fork)

| Operation | Gas | Notes |
|---|---:|---|
| `HonkVerifier.verify` (`bb 6.0.0 --optimized`, single `17,108 B` runtime) | **745,973** | **3.47× less gas** than default 3-contract verifier (`2,589,684` gas) |
| `QuietmarkRatings.submit` (live BSC Mainnet Chain 56, cold official ERC-8004 mirror) | **1,556,618** | [`0x76bfa242…7e9c`](https://bscscan.com/tx/0x76bfa242f20f3fee432f2ce774341143f4bfbdf924aefd575b8d752b3aec7e9c) |
| `QuietmarkRatings.submit` (warm official ERC-8004 mirror, fork) | **1,398,742** | [`reports/D/fork97-tests.log`](reports/D/fork97-tests.log) |
| `WitnessedLogClient.submitHead` (live BSC Mainnet `17,360 → 17,405`) | **400,550** | [`0x67ed8d85…0843`](https://bscscan.com/tx/0x67ed8d850c764b251ce57f963c71801a820ad92fbf8a2ed19254de9a5c0a0843) |
| `WitnessedLogClient.verifyInclusion` (depth 15) | **17,860** | [`reports/A/fork-gas-table.md`](reports/A/fork-gas-table.md) |
| Circuit proving (`177,292` gates, 2¹⁸ domain) | **2.7–2.9 s** native (`275 MiB` RAM) | **19.7 s** via `bb.js` WASM ([`reports/B/bench.md`](reports/B/bench.md)) |

---

## 7. Circuit Strictness vs Official SDK (`docs/SPEC.md` §6)

The Noir receipt circuit accepts a **strict subset** of inputs accepted by `@near-intents-agent-api/sdk` 0.9.8 (verified over 73 fixtures + 1,000 differential cases). Inputs accepted by the SDK but strictly rejected by Quietmark:

- JSON string escapes (`\"`, `\\`, `\uXXXX`) or non-printable ASCII in `opening` or `terms` values
- Unsorted keys, duplicate keys, or whitespace in `terms`
- `terms` longer than 768 bytes or `opening` longer than 384 bytes
- `amount` exceeding 38 decimal digits, leading zeros, or non-digits (API allows up to 78 digits)
- Assets outside the 5 USD stablecoin allowlist (BSC USDC/USDT, NEAR USDC/USDT, Base USDC)
- Execution types other than `"transfer"` or `confidential !== true`
- Non-ZK UltraHonk proofs (`ProofLengthWrongWithLogN` enforced on chain)

---

## 8. Reproduce Locally & Environment Variables

### Prerequisites

- **Node.js** `>= 24` (tested with Node 24 LTS)
- **Foundry** (`forge` / `anvil` `1.8.6+`)
- Optional (only when recompiling the Noir circuit from source): `nargo 1.0.0`, Barretenberg `bb 6.0.0` (pre-compiled circuit artifact & proofs are committed so all tests run without `nargo`/`bb`).

### Run Every Test Suite

```sh
# 1. Live BSC Mainnet single-file verifier (zero install)
node dist/quietmark-verify.mjs --live

# 2. Smart contracts (84 offline Foundry tests)
cd contracts && forge test --no-match-path "test/*Fork*.t.sol"

# 3. SDK, MockLog, Noir receipt circuit, verify-core, x402-adapter & keyless MCP (168 tests)
npm test

# 4. Run the keyless MCP server over stdio (see packages/mcp/README.md)
node packages/mcp/src/server.ts

# 5. Relayer & TEE Notary / Intel TDX verifier (18 Vitest tests)
cd services/relayer && npm install && npm run typecheck && npm test

# 6. Static Web Audit Console & Explorer (11 Vitest tests + zero-CDN static build)
cd apps/web && npm install && npm run typecheck && npm test && npm run build
```

### Run the Relayer Service (Hard `128m` Memory Cap)

```sh
cd services/relayer
docker compose up --build
# Read-only REST endpoints (never exposes API keys or signer keys):
#   GET http://127.0.0.1:8787/health
#   GET http://127.0.0.1:8787/heads
#   GET http://127.0.0.1:8787/attestation
#   GET http://127.0.0.1:8787/ratings
```

### Environment Variable Names (Values Omitted)

| Component | Variable Name | Purpose |
|---|---|---|
| `DeployQuietmark.s.sol` | `C1_ORIGIN`, `C1_WITNESS_KEY`, `C1_INITIAL_SIZE`, `C1_INITIAL_ROOT` | Override initial NEAR Intents log origin, witness key, and verified checkpoint |
| `DeployQuietmark.s.sol` | `ERC8004_IDENTITY`, `ERC8004_REPUTATION`, `DEPLOY_OUT` | Override ERC-8004 registry addresses and optional JSON output path |
| `services/relayer` | `QM_MODE`, `HOST`, `PORT`, `QM_CORS_ORIGIN` | Runtime mode (`fixture` default or `live`), bind host/port, CORS header |
| `services/relayer` | `QM_ORIGIN`, `QM_WITNESS_KEY`, `QM_AGENT_API_BASE`, `QM_LOG_BASE`, `QM_BSC_RPC` | Upstream transparency log, TEE notary endpoint, and BSC RPC URL |
| `services/relayer` | `QM_C1_ADDRESS`, `QM_C3_ADDRESS`, `QM_RELAYER_PRIVATE_KEY` | Target BSC contracts and optional server-only head-submission signer key |
| `services/relayer` | `QM_DSTACK_VERIFIER_URL`, `QM_EXPECTED_APP_ID`, `QM_EXPECTED_COMPOSE_HASH`, `QM_EXPECTED_OS_IMAGE_HASH`, `QM_ALLOW_STRUCTURAL_TDX` | Cryptographic Intel TDX PCCS verification & app measurement bindings |
| `services/relayer` | `QM_HTTP_TIMEOUT_MS`, `QM_POLL_INTERVAL_MS` | Upstream HTTP timeout and polling cadence |

---

## 9. Shared-Code, Third-Party & Media Disclosures

- **Shared-code disclosure:** None — Quietmark is a standalone repository built specifically for the NEAR Intents track. Its smart contracts (`WitnessedLogClient`, `Ed25519`, `RFC6962`, `QuietmarkRatings`), Noir receipt circuit, TypeScript SDK/mocklog/prover/verify-core, relayer, and static web console share no source code with any other hackathon submission (it only follows the standard `visibility.json` and `evidence.json` JSON metadata conventions and integrates the external official ERC-8004 registries).
- **Third-party libraries & licenses:** `@near-intents-agent-api/sdk` (MIT, dev/differential testing), `@phala/dcap-qvl` (Apache-2.0, pure-JS Intel TDX DCAP verification), OpenZeppelin Contracts v5.7.0 (MIT), Smooth Crypto Lib / SCL (`contracts/src/lib/scl`, MIT), Noir / Barretenberg (`nargo 1.0.0`, `bb 6.0.0`, `@aztec/bb.js`, Apache-2.0 / MIT), `@noble/curves`, `@noble/hashes` (MIT), `viem` (MIT), `vite` (MIT), `vitest` (MIT). No private API keys or third-party credentials are bundled in this repository; public NEAR Intents transparency log, `/tee/*`, and Phala PCCS endpoints require no key.
- **Media disclosure:** The demo video narration uses synthetic voiceover; all smart-contract, circuit, and relayer claims are backed by live on-chain transactions, single-file verification (`dist/quietmark-verify.mjs --live`), and raw logs in [`evidence.json`](evidence.json).

---

## 10. Key Documents & Artifacts

- **Specification (v0.3):** [`docs/SPEC.md`](docs/SPEC.md)
- **Threat Model (Selective Visibility):** [`THREAT-MODEL.md`](THREAT-MODEL.md)
- **Who Sees What Matrix:** [`visibility.json`](visibility.json)
- **Evidence Ledger:** [`evidence.json`](evidence.json)
- **BSC Mainnet End-to-End Report:** [`reports/E/mainnet-chain56-e2e.md`](reports/E/mainnet-chain56-e2e.md)
- **On-Chain Payment Leak Study:** [`docs/LEAK-STATS.md`](docs/LEAK-STATS.md)
- **Internal Blind Adversarial Security Review (not externally audited) & Remediation:** [`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md)
- **Engineering Reports & Raw Logs:** [`reports/A/README.md`](reports/A/README.md) · [`reports/B/bench.md`](reports/B/bench.md) · [`reports/C/differential.md`](reports/C/differential.md) · [`reports/D/README.md`](reports/D/README.md) · [`reports/E/mainnet-chain56-e2e.md`](reports/E/mainnet-chain56-e2e.md)
- **License:** [`LICENSE`](LICENSE) (MIT)
