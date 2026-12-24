import evidenceJson from "../../../../evidence.json";
import head17076Json from "../../../../fixtures/sol/live/head-17076.json";
import mainnetBundleJson from "../../../../packages/verify-core/fixtures/mainnet-chain56-bundle.json";
import visibilityJson from "../../../../visibility.json";
import bscTokensJson from "./bsc-tokens.json";
import type { LogClockHead } from "../crypto-browser.ts";
import type { QuietmarkProofBundle } from "../../../../packages/verify-core/src/index.ts";

export const MAINNET_CHAIN56_BUNDLE = mainnetBundleJson as unknown as QuietmarkProofBundle;

/** Live BSC Mainnet (Chain 56) deployed contracts & real NEAR TEE end-to-end rating (2026-12-19, 3/3 Sourcify Match). */
export const LIVE_CHAIN56_DEPLOYMENT = {
  chainId: 56,
  network: "BNB Smart Chain Mainnet (Chain 56)",
  explorerBase: "https://bscscan.com",
  sourcifyBase: "https://sourcify.dev/#/lookup",
  contracts: [
    {
      id: "C1",
      name: "WitnessedLogClient",
      role: "Ed25519 + RFC 6962 Transparency Log Light Client",
      address: "0xC435985a254B6B8cB1925780416302bcBA151EA6",
      deployTx: "0x94f309b6869eb3546c540e4ccdda4d717b5fc5644eb9ce6f7e16f9c78dcacf14",
      sourcifyStatus: "Verified (match)",
    },
    {
      id: "C2",
      name: "HonkVerifier",
      role: "bb 6.0.0 --optimized UltraHonk ZK Verifier (17,108 B)",
      address: "0xaaaDDdbAFE81CF2A7f2e3D69710a2D5EA6c1539a",
      deployTx: "0x7924f73a30181ce7d3beb9a36a0bab6caeb53996e37aed2b89aa46a1d4535350",
      sourcifyStatus: "Verified (match)",
    },
    {
      id: "C3",
      name: "QuietmarkRatings",
      role: "Invoice Keys, Log-Clock, ZK Verify & Official ERC-8004 Mirror",
      address: "0x71BA48400D7d3acA57dFeE6442a52b29E5fd68e2",
      deployTx: "0x0a2eca4cc45b0e462c4a9a7e72dc20860d37ed33b1d8f52bde7498fd9a1c51d3",
      sourcifyStatus: "Verified (match)",
    },
  ],
  officialErc8004: {
    identity: "0x8004A169FB4a3325136eb29fA0ceB6D2e539a432",
    reputation: "0x8004BAa17C55a88189AE136b182e5fdA19dE9b63",
  },
  liveE2E: {
    payerAgentId: "425330",
    payeeAgentId: "425331",
    payerTeeEvm: "0x489e368a62ebe932bea1917139bfc3cfee93e681",
    payeeTeeEvm: "0x93cb7ecac93725db7e7980238f4570e94ce8215a",
    leafIndex: 17_394,
    headIndex: 1,
    headSize: 17_405,
    tier: 1,
    tierTag: "T1",
    rating: 95,
    submitHeadTx: "0x67ed8d850c764b251ce57f963c71801a820ad92fbf8a2ed19254de9a5c0a0843",
    submitTx: "0x76bfa242f20f3fee432f2ce774341143f4bfbdf924aefd575b8d752b3aec7e9c",
    submitBlock: 140_276_756,
    submitGasUsed: 1_556_618,
    registerATx: "0x0ecfb89a3ba24dd44379d931fddb3648718e4aad1f55fbb4930a2884554fc160",
    registerBTx: "0xbd578fc5ff4e332cdba571cd6c2eaaab505b9015133f9ca319009a55a140b86a",
    addInvoiceKeyTx: "0xf362df22022229e43da6bb815d28bad8170b74d77ed960d54416dd5e15c57cbc",
    approveTeeATx: "0x160ac9400a223c3b826495de04b10ee215ca7840d618af38da43c82853d4a0b4",
  },
} as const;

export interface VisibilityFact {
  readonly fact: string;
  readonly visible_to: readonly string[];
  readonly granted_to?: readonly string[];
  readonly how: string;
}

export interface VisibilityData {
  readonly actors: readonly string[];
  readonly facts: readonly VisibilityFact[];
}

export interface EvidenceEntry {
  readonly kind: "tx" | "test" | "audit" | "benchmark" | "proof" | "route";
  readonly chain: string;
  readonly ref: string;
  readonly what: string;
  readonly at: string;
}

export interface BscTokenEntry {
  readonly asset_id: string;
  readonly symbol: string;
  readonly decimals: number;
  readonly blockchain: string;
  readonly price: number | null;
}

export const VISIBILITY_DATA = visibilityJson as VisibilityData;
export const EVIDENCE_DATA = evidenceJson as readonly EvidenceEntry[];
export const LIVE_HEAD_17076 = head17076Json;
export const BSC_TOKENS_DATA = bscTokensJson as {
  readonly total: number;
  readonly bsc_count: number;
  readonly bsc_tokens: readonly BscTokenEntry[];
};

/** Archived BSC Testnet (Chain 97) historical deployment & leaf #17,202 proof (Sourcify verified match). */
export const LIVE_CHAIN97_DEPLOYMENT = {
  chainId: 97,
  network: "BSC Testnet (Chain 97)",
  explorerBase: "https://testnet.bscscan.com",
  sourcifyBase: "https://sourcify.dev/#/lookup",
  contracts: [
    {
      id: "C1",
      name: "WitnessedLogClient",
      role: "Ed25519 + RFC 6962 Transparency Log Light Client",
      address: "0x991f9bb0CD8136f4681cee4f3344D032Af49cDee",
      deployTx: "0x72f347574e7c2e6081536089cae3e219cd0bc31ddfd822357473f20ec024062d",
      blockNumber: 149_224_317,
      gasUsed: 3_028_514,
      sourcifyMatchId: "62525800",
    },
    {
      id: "C2",
      name: "HonkVerifier",
      role: "bb 6.0.0 --optimized UltraHonk ZK Verifier (17,108 B)",
      address: "0x8fEBeAB13E3B26b70cD12CbB59bcD29D6648Be5a",
      deployTx: "0x676bb8e92d3c328acb092274c477deb6a6f2cd3ac0a6858cfe12ef7b82ed257d",
      blockNumber: 149_224_323,
      gasUsed: 3_751_506,
      sourcifyMatchId: "62525802",
    },
    {
      id: "C3",
      name: "QuietmarkRatings",
      role: "Invoice Keys, Log-Clock, ZK Verify & ERC-8004 Mirror",
      address: "0x16d5d261e5A3901f0A58479497eE2380536712dF",
      deployTx: "0x702cf1d2f1140bbad14988d9e59f1cf9f2bb733b03a8ce77cff75f4b6858a6f3",
      blockNumber: 149_224_330,
      gasUsed: 3_012_088,
      sourcifyMatchId: "62525805",
    },
  ],
  officialErc8004: {
    identity: "0x8004A818BFB912233c491871b3d84c89A494BD9e",
    reputation: "0x8004B663056A597Dffe9eCcC1965A193B7388713",
  },
  liveSubmitHead: {
    txHash: "0x9e2d9c82bab55eb6470978f0e36e65c230410efea7d271fa193ca00285871c61",
    blockNumber: 149_224_563,
    gasUsed: 404_136,
    fromSize: 17_076,
    toSize: 17_224,
    headIndex: 1,
    root: "0x19cb8a6a92daa6547f1fc6e1fdb1bebb61649d8971690b5cf03106afdbe0df27",
    consistencyProofHashes: 10,
    verifiedLiveReceiptLeaf: 17_202,
    verifiedLiveReceiptEntry: "0x60fa1ab65644bcdfde49745c9d840a634bc989d563c86ca3c2381fbf389174b0",
  },
} as const;

/** Real verified E2E replay data from reports/D/e2e-local.log (chain-97 anvil fork, 29.6s). */
export const E2E_REPLAY_RUN = {
  runtimeSeconds: 29.6,
  network: "BSC Testnet Fork (Chain 97, Prague)",
  modeLabel: "E2E REPLAY (SIMULATED PAYMENT · REAL PROOF & OFFICIAL ERC-8004)",
  contracts: {
    c1WitnessedLogClient: "0xfa17c6e3b26225fe30d624dff3bbf088f435d065",
    c2HonkVerifier: "0x70e1f1a1f2c170c67af596f5fdf8d1db52298a9b",
    c3QuietmarkRatings: "0x0ab8c2a5343d99d8fbb1a4639fe0861c0d0176d2",
    erc8004Identity: "0x8004A818BFB912233c491871b3d84c89A494BD9e",
    erc8004Reputation: "0x8004B663056A597Dffe9eCcC1965A193B7388713",
  },
  agents: {
    payerA: {
      agentId: "3320",
      owner: "0x6AA10d0AAbFC69101867da97C0315C4E4594F89d",
    },
    payeeB: {
      agentId: "3321",
      owner: "0x0a18A8BFE3D5d3CEcE2ee4bA145eE6f4f4610F40",
      invoiceKey: "0x3cAFE205B4DFa0d02adcC9692e46565732E1669B",
    },
  },
  payment: {
    assetId: "nep141:usdt.tether-token.near",
    assetLabel: "NEAR USDT (6 decimals)",
    amountAtomic: "2500000",
    amountDisplay: "2.50 USDT",
    recipientNearAccount: "payee-demo-b.near",
    minTier: 1,
    tier: 1,
    tierTag: "T1 (≥ $1.00)",
    rating: 94,
  },
  onChainResult: {
    headIndex: 1,
    headSize: 1,
    headRootPrefix: "0x83a0b630c1f1a90d...",
    headGas: 381_231,
    proofBytes: 9_536,
    proveSecondsNative: 4.7,
    circuitGates: 177_292,
    verifierGasOptimized: 745_973,
    verifierGasDefault: 2_589_684,
    submitTxHash: "0x948e05d96090adeaa39b9604e1647816866f4108fb9e5a8fb6317f54078a4ce6",
    submitGasCold: 1_508_072,
    submitGasWarm: 1_398_742,
    jobId: "0x293965dc21fd3cc3ac7751842344fcc51d11a0487b3dce610b90d9bf72c6eb39",
    nullifier: "0xfcde57c2bbc0e23f141e9faf4beef2c26aca590b0eac2f1e946c9b2cd58b3d58",
    leafIndex: 0,
    mirrored: true,
    erc8004Count: 1,
    erc8004SummaryValue: 94,
  },
} as const;

/** Real captured TEE Notary snapshot from /tee/notary + /tee/info (2026-12-18). */
export const CAPTURED_NOTARY_SNAPSHOT = {
  endpoint: "https://api.agentsonintents.com/tee/notary",
  logKey: "api.agentsonintents.com/log+51079495+AUOwqMtzVv1jogjVLhqt6yHOF3zhlPHbF0HbV4aDVts6",
  notaryKey: "api.agentsonintents.com/notary+00baebde+BMaU2gTCwSGeMTGg2AYFk88p10qOIsz0np31D8gYsUDL",
  logKeyHash: "51079495",
  notaryKeyHash: "00baebde",
  appId: "ac848c055df98994764db4cbcfe06fa7c467af91",
  composeHash: "85b7b6272702b457a0d09b19bfa3e272627a2bd0c58b38521289f43b480c12e8",
  osImageHash: "ec43cb8c5e04b6bb6c53b33b16076a01d83d01f7f4b703f2f78a0d947d6247e6",
  tdxVersion: 4,
  tdDebugEnabled: false,
  cosigTimestamp: 1797580691,
  checkpointSize: 17076,
  previousSize: 15306,
  previousLogKeyHash: "f0ff6bd1",
  previousNotaryKeyHash: "c51e8683",
  keyProvider: "kms",
  gatewayEnabled: false,
} as const;

export const LOG_CLOCK_SAMPLE_HEADS: readonly LogClockHead[] = [
  { index: 0, label: "H0 (Initial)", size: 17024, acceptedAtMin: 0 },
  { index: 1, label: "H1", size: 17050, acceptedAtMin: 6 },
  { index: 2, label: "H2", size: 17076, acceptedAtMin: 18 },
  { index: 3, label: "H3", size: 17112, acceptedAtMin: 30 },
  { index: 4, label: "H4", size: 17150, acceptedAtMin: 44 },
];

export const MAINNET_PIPELINE_STAGES = [
  {
    id: 1,
    code: "01 / IDENTITY",
    title: "ERC-8004 Registration & NEAR TEE Signers",
    badge: "BSC MAINNET · CHAIN 56",
    badgeTone: "teal" as const,
    summary:
      "Payer A (#425330) and Payee B (#425331) hold independent identities on the official BSC Mainnet ERC-8004 IdentityRegistry. B registers its NEAR Intel TDX enclave EVM address (0x93cb…215a) on C3 QuietmarkRatings.",
    publicState: [
      "IdentityRegistry: 0x8004A169...a432 (Official ERC-8004 v2.0.0)",
      "Payer A agentId = 425330 (TEE signer 0x489e...e681)",
      "Payee B agentId = 425331 (TEE invoiceKey 0x93cb...215a)",
    ],
    privateState: [
      "Payee B's NEAR Intents account ID (never written to ERC-8004)",
      "Payer A's NEAR Intents funding source & confidential balances",
    ],
  },
  {
    id: 2,
    code: "02 / INVOICE",
    title: "x402 Challenge & NEAR TEE EIP-712 Invoice",
    badge: "BSC MAINNET · x402 v2",
    badgeTone: "teal" as const,
    summary:
      "Payee B quotes the job via x402 scheme_exact_nearintents with a NEAR Intel TDX EIP-712 Invoice binding salted SHA-256 commitments Cp (recipient) and Cprice (exact asset + amount) plus minTier = T1.",
    publicState: [
      "Cp = SHA-256('quietmark/payee/v1' || 0x00 || recipient || 0x00 || salt)",
      "Cprice = SHA-256('quietmark/price/v1' || 0x00 || asset || 0x00 || amount || 0x00 || priceSalt)",
      "minTier = T1 (≥ $1.00 USD face value)",
    ],
    privateState: [
      "Exact invoice price: 1.50 USDT (off-chain witness only)",
      "Exact stablecoin choice & payee NEAR account + 32-byte salts",
    ],
  },
  {
    id: 3,
    code: "03 / SETTLE",
    title: "NEAR Intents Confidential Transfer & Transparency Log",
    badge: "BSC MAINNET · LEAF #17,394",
    badgeTone: "teal" as const,
    summary:
      "Payer A settles 1.50 USDT via NEAR Intents Confidential Balances with reference = sha256:R. The transparency log commits SHA-256(opening) at leaf #17,394; C1.submitHead advances head #1 (17,360 → 17,405, 400,550 gas).",
    publicState: [
      "Log leaf #17,394 anchored in C1 head #1 (size 17,405)",
      "submitHead tx: 0x67ed8d85...0843 (strict Ed25519 + RFC 6962 consistency)",
      "Live NEAR Intel TDX enclave verified via @phala/dcap-qvl (CLI 7/7 · Browser 6/7)",
    ],
    privateState: [
      "Receipt opening JSON (action, createdAt, resourceId, salt)",
      "Receipt terms JSON (amount, asset, recipient, confidential: true)",
      "Payer & payee FAR confidential balances",
    ],
  },
  {
    id: 4,
    code: "04 / PROVE",
    title: "Local Noir UltraHonk ZK Proof",
    badge: "BSC MAINNET · 9,536 B PROOF",
    badgeTone: "teal" as const,
    summary:
      "Payer A proves locally in Noir (nargo 1.0.0 + Barretenberg 6.0.0 UltraHonk ZK) that the hidden receipt matches entry, R, Cp, Cprice, nullifier, and payment ≥ minUnits[T1] — without revealing price, asset, or recipient.",
    publicState: [
      "11 public field elements (entry, R, Cp, Cprice, nullifier limbs + minUnits)",
      "Proof size: 9,536 bytes (413 ms offline bb.js verify)",
      "Single-contract C2 HonkVerifier (--optimized): 745,973 gas (3.47× vs 2.59M)",
    ],
    privateState: [
      "Full opening (≤ 384 B) & terms (≤ 768 B) witnesses",
      "32-byte salt, 32-byte priceSalt, resourceId correlation ID",
    ],
  },
  {
    id: 5,
    code: "05 / VERIFY",
    title: "BSC Mainnet QuietmarkRatings.submit()",
    badge: "BSC MAINNET · BLOCK 140,276,756",
    badgeTone: "teal" as const,
    summary:
      "C3 QuietmarkRatings verifies a != b, distinct ERC-8004 owners, !C1.frozen(), RFC 6962 inclusion at leaf #17,394, single-use nullifier & jobId, log-clock revocation cutoff, C2 UltraHonk proof, and NEAR TEE EIP-712 PaidRating.",
    publicState: [
      "submit tx: 0x76bfa242...7e9c (1,556,618 gas, Block #140,276,756)",
      "Stored: a=425330, b=425331, tier=T1, rating=95/100, leafIndex=17,394",
      "All 3 contracts (C1/C2/C3) Sourcify verified (match)",
    ],
    privateState: [
      "Zero dollar amount or stablecoin identifier on chain",
      "Zero NEAR account ID or balance on chain",
    ],
  },
  {
    id: 6,
    code: "06 / MIRROR",
    title: "Official BSC Mainnet ERC-8004 Mirror",
    badge: "BSC MAINNET · MIRRORED",
    badgeTone: "teal" as const,
    summary:
      "C3 mirrors the verified paid rating into official Mainnet ERC-8004 ReputationRegistry (tag1='quietmark-paid', tag2='T1', value=95). Any router or keyless @quietmark/mcp client can verify it in 1 read-only RPC call.",
    publicState: [
      "ReputationRegistry: 0x8004BAa1...9b63 (permissionless retryMirror() safeguard)",
      "getSummary(425331, [C3], 'quietmark-paid', 'T1') => [1, 95, 0]",
      "Disclosure: Rating #0 (#425330 → #425331) is a self-funded demonstration rating",
    ],
    privateState: [
      "Exact payment amount (1.50 USDT), asset, and payee NEAR account stay hidden behind Cp/Cprice",
      "Agent FAR balances and unrated confidential transfers stay off public chains",
    ],
  },
] as const;

export const PIPELINE_STAGES = [
  {
    id: 1,
    code: "01 / IDENTITY",
    title: "ERC-8004 Registration & Invoice Key",
    badge: "TESTNET REPLAY · CHAIN 97",
    badgeTone: "amber" as const,
    summary:
      "Payer A (#3320) and Payee B (#3321) hold independent identities on the official chain-97 ERC-8004 IdentityRegistry. B registers a dedicated EOA invoice key on QuietmarkRatings.",
    publicState: [
      "IdentityRegistry: 0x8004A818...BD9e",
      "Payer A agentId = 3320 (separate EOA owner)",
      "Payee B agentId = 3321 (invoiceKey 0x3cAF...669B)",
    ],
    privateState: [
      "B's NEAR Intents account ID (never written to ERC-8004)",
      "A's NEAR Intents funding source & balances",
    ],
  },
  {
    id: 2,
    code: "02 / INVOICE",
    title: "Payee EIP-712 Invoice & Commitments",
    badge: "TESTNET REPLAY · HTTP 402",
    badgeTone: "amber" as const,
    summary:
      "Payee B quotes the job behind HTTP 402 with an EIP-712 Invoice binding salted SHA-256 commitments Cp (recipient) and Cprice (exact asset + amount) plus minTier = T1. No C3 verifyingContract in domain makes invoices portable across deployments.",
    publicState: [
      "jobId = 0x293965dc...eb39 (one-time per payee)",
      "Cp = SHA-256('quietmark/payee/v1' || 0x00 || recipient || 0x00 || salt)",
      "Cprice = SHA-256('quietmark/price/v1' || 0x00 || asset || 0x00 || amount || 0x00 || priceSalt)",
      "minTier = T1 (≥ $1.00 USD face value)",
    ],
    privateState: [
      "Exact invoice price: 2.50 USDT (2,500,000 atomic)",
      "Exact asset: nep141:usdt.tether-token.near",
      "Recipient account: payee-demo-b.near + 32-byte salts",
    ],
  },
  {
    id: 3,
    code: "03 / SETTLE",
    title: "NEAR Intents Confidential Transfer & Transparency Log",
    badge: "TESTNET REPLAY · LIVE LOG VERIFIED",
    badgeTone: "amber" as const,
    summary:
      "Payer A settles via NEAR Intents Confidential Balance with reference = sha256:R. The operator appends a 32-byte commitment entry = SHA-256(opening) to the RFC 6962 transparency log; the relayer verifies witness + TEE notary TDX attestation before relaying head to C1.",
    publicState: [
      "Log leaf commitment: 32-byte SHA-256(opening) only",
      "Live log verified: all 17,024 leaves recomputed to signed root; 17,076 consistency proven",
      "46 BSC assets verified on GET /v1/tokens (5 USD stablecoins in circuit table)",
    ],
    privateState: [
      "Receipt opening JSON (action, createdAt, resourceId, salt)",
      "Receipt terms JSON (amount, asset, recipient, confidential: true)",
      "Payer & payee FAR confidential balances",
    ],
  },
  {
    id: 4,
    code: "04 / PROVE",
    title: "Local Noir UltraHonk ZK Proof",
    badge: "TESTNET REPLAY · 177,292 GATES",
    badgeTone: "amber" as const,
    summary:
      "Payer A proves locally in Noir (nargo 1.0.0 + Barretenberg 6.0.0 UltraHonk ZK, keccak transcript) that the hidden receipt opening/terms match entry, R, Cp, Cprice, nullifier, and asset threshold ≥ minUnits[T1] — without revealing price, asset, or recipient.",
    publicState: [
      "11 public field elements (entry, R, Cp, Cprice, nullifier limbs + minUnits)",
      "Proof size: 9,536 bytes (ZK flavour enforced; non-ZK rejected)",
      "Single-contract --optimized HonkVerifier: 745,973 gas (3.47x vs 2.59M default)",
    ],
    privateState: [
      "Full opening (≤ 384 B) & terms (≤ 768 B) witnesses",
      "32-byte salt, 32-byte priceSalt, resourceId correlation ID",
    ],
  },
  {
    id: 5,
    code: "05 / VERIFY",
    title: "BSC QuietmarkRatings.submit()",
    badge: "TESTNET REPLAY · 1,508,072 GAS",
    badgeTone: "amber" as const,
    summary:
      "QuietmarkRatings checks a != b, different owners, !C1.frozen(), RFC 6962 inclusion, single-use nullifier & jobId, log-clock invoice-key revocation cutoff, UltraHonk proof, and Payer A's EIP-712 PaidRating signature (rating 94/100).",
    publicState: [
      "submit tx: 0x948e05d9...ce6 (1,508,072 gas cold / 1,398,742 warm)",
      "Stored: a=3320, b=3321, tier=T1, rating=94, leafIndex=0",
      "Nullifier marked used: 0xfcde57c2...3d58",
    ],
    privateState: [
      "Zero dollar amount on chain (verified by test_noAmountOnChain)",
      "Zero balance or NEAR account identifier on chain",
    ],
  },
  {
    id: 6,
    code: "06 / MIRROR",
    title: "Official ERC-8004 Reputation Mirror",
    badge: "TESTNET REPLAY · MIRRORED",
    badgeTone: "amber" as const,
    summary:
      "QuietmarkRatings executes a gas-capped try/catch mirror into official ERC-8004 ReputationRegistry (tag1='quietmark-paid', tag2='T1', value=94). Even if the payee blocks mirroring via operator approval, the primary rating remains permanently stored.",
    publicState: [
      "ReputationRegistry: 0x8004B663...8713 (permissionless retryMirror() prevents low-gas front-run suppression)",
      "getSummary(3321, [C3], 'quietmark-paid', 'T1') => count=1, value=94",
      "Public on BSC for rated jobs: payer A (#3320) → payee B (#3321), jobId, tier ≥ T1, rating 94/100, leafIndex, nullifier, commitments & signers",
    ],
    privateState: [
      "Exact payment amount (2.50 USDT), asset choice, and payee NEAR account stay hidden behind Cp/Cprice",
      "Agent FAR balances and unrated confidential transfers stay off public chains (operator access-controlled per THREAT-MODEL.md)",
    ],
  },
] as const;

export const EMPIRICAL_PROBLEM_PILLARS = [
  {
    title: "Pillar 1 · Unbacked ERC-8004 Reviews Are Sybil-Dominated",
    stat: "59.2% Sybil · 77.9% Zeroed",
    summary:
      "Empirical audit of the live BSC ERC-8004 ecosystem finds 59.2% of BSC reviewers exhibit coordinated Sybil behavior; after filtering Sybil reviews, 77.9% of rated BSC agents drop to zero reviews, and only 4% of registered BSC agents resolve to valid active endpoints.",
    source: "Xiong et al. (2026), arXiv:2606.26028 — Can Trustless Agents Be Trusted?",
  },
  {
    title: "Pillar 2 · Public On-Chain Payment Backing Leaks Commercial Graphs",
    stat: "99.8% Wallet == Owner",
    summary:
      "At registration on BSC Mainnet (425,255 identities), 99.8% (3,828 / 3,835; 50 / 50 random sample) publish agentWallet == owner. Meanwhile 1,508,158 Base x402 stablecoin settlements ($335,034.80 USDC over 7d) expose payer -> payee pricing and revenue with a single SQL query.",
    source: "Quietmark Empirical Measurement (docs/LEAK-STATS.md, 2026-12-18)",
  },
] as const;

export const LEAK_METRICS = [
  {
    label: "BSC ERC-8004 Sybil Reviewers (arXiv:2606.26028)",
    value: "59.2% / 77.9%",
    sub: "59.2% Sybil reviewers · 77.9% rated BSC agents drop to zero after filtering · 4% active endpoints",
  },
  {
    label: "BSC ERC-8004 Wallet Exposure (Measured)",
    value: "99.8% / 425k",
    sub: "3,828 / 3,835 publish agentWallet == owner · 1,508,158 Base x402 settlements 100% attributable",
  },
  {
    label: "UltraHonk On-Chain Verify Gas",
    value: "745,973",
    sub: "3.47x less gas vs 2,589,684 default · single 17,108 B contract · 413 ms offline bb.js verify",
  },
  {
    label: "BSC Mainnet · TDX DCAP · x402 + MCP",
    value: "3/3 · 6/7–7/7",
    sub: "Chain-56 Sourcify verified (match) · Browser 6/7 & CLI 7/7 Intel DCAP (live TCB) · x402 NEAR Intents + keyless MCP",
  },
] as const;
