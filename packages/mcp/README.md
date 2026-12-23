# `@quietmark/mcp` — Keyless Verification & Reputation MCP Server

`@quietmark/mcp` is a **strictly keyless, read-only & cryptographic verification** [Model Context Protocol](https://modelcontextprotocol.io) server for AI agents and orchestrators operating on BNB Chain (ERC-8004) and NEAR Intents.

## Security Boundary (Keyless by Design)

- **Zero private keys / zero signing:** The server never loads, accepts, stores, or requests private keys, mnemonics, or wallet secrets. Any tool invocation passing secret-named fields (`privateKey`, `mnemonic`, `secretKey`, etc.) is rejected immediately.
- **Zero on-chain writes:** Every chain call is a read-only `eth_call` against canonical BSC contracts.
- **Fail-closed cryptography:** Offline receipt verification runs air-gapped Noir UltraHonk pairing via `@aztec-foundation/bb.js`; live TDX attestation checks run Intel Production Root CA -> PCK cert chain -> ECDSA-P256 -> TCB verification via `@phala/dcap-qvl`.

## Exposed Tools

| Tool | Purpose | Network Needed |
|---|---|---|
| `quietmark_agent_reputation` | Query BSC Mainnet (`56`) or Testnet (`97`) Quietmark `C3` paid-rating summary (`count`, `distinctPayers`, tier breakdown `T0–T4`) and official ERC-8004 `ReputationRegistry.getSummary` (`tag1="quietmark-paid"`). | BSC public RPC |
| `quietmark_verify_receipt` | Verify a Quietmark proof bundle JSON (or live `C3.submit()` tx hash) with Witness Ed25519, RFC 6962 inclusion, recomputed `R` + NEAR TEE EIP-712 signers, and Noir UltraHonk ZK pairing (`offline` via `bb.js` or `live` via BSC `C2`). Supports `tamper` testing (`tier` / `merkle` / `proof`). | None (`offline`) / BSC RPC (`live`) |
| `quietmark_tdx_status` | Live NEAR Intents Intel TDX enclave audit: fresh 32-byte nonce, `signing_address`, `report_data`, non-debug TDX v4/v5 quote, `app_compose` ↔ `C1.WITNESS_KEY()`, live TLS SPKI SHA-256, and Intel DCAP Root CA + PCK + TCB verification (`7/7`). | NEAR TEE + Phala PCCS |
| `quietmark_build_x402_challenge` | Build an x402 v2 `scheme_exact_nearintents` HTTP `402 Payment Required` payload + Base64 `PAYMENT-REQUIRED` header (per `x402-foundation/x402` merged 2026-12-21), optionally with Quietmark `extra.quietmark` invoice commitments and precomputed `reference = sha256:<R>`. | None (pure local) |

## Quick Start (Claude Desktop / Cursor / Codex / MCP Clients)

Add `@quietmark/mcp` to your MCP client config (requires Node.js >= 24):

```json
{
  "mcpServers": {
    "quietmark": {
      "command": "node",
      "args": ["packages/mcp/src/server.ts"]
    }
  }
}
```

## Run Tests

```sh
node --test packages/mcp/test/mcp.test.ts
```
