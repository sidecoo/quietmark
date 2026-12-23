import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { CANONICAL_MAINNET_CONTRACTS } from "@quietmark/verify-core";
import { decodeX402Header, X402_HEADERS, type X402PaymentRequired } from "@quietmark/x402-adapter";
import {
  MCP_SERVER_INFO,
  QUIETMARK_MCP_TOOLS,
  executeQuietmarkTool,
  handleMcpRequest,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SERVER_PATH = path.resolve(__dirname, "../src/server.ts");

describe("@quietmark/mcp (Keyless Verification & Reputation MCP Server)", () => {
  it("lists all 4 read-only keyless tools and handles initialize + ping", async () => {
    const initRes = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26" },
    });
    assert.equal(initRes?.id, 1);
    const initResult = initRes?.result as { serverInfo: { name: string }; protocolVersion: string };
    assert.equal(initResult.serverInfo.name, MCP_SERVER_INFO.name);
    assert.equal(initResult.protocolVersion, "2025-03-26");

    const listRes = await handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const tools = (listRes?.result as { tools: typeof QUIETMARK_MCP_TOOLS }).tools;
    assert.equal(tools.length, 4);
    assert.deepEqual(
      tools.map((t) => t.name),
      [
        "quietmark_agent_reputation",
        "quietmark_verify_receipt",
        "quietmark_tdx_status",
        "quietmark_build_x402_challenge",
      ],
    );
    for (const tool of tools) {
      assert.equal(tool.annotations.readOnlyHint, true);
      assert.equal(tool.annotations.destructiveHint, false);
    }

    const pingRes = await handleMcpRequest({ jsonrpc: "2.0", id: 3, method: "ping" });
    assert.deepEqual(pingRes?.result, {});

    const notifRes = await handleMcpRequest({ jsonrpc: "2.0", method: "notifications/initialized" });
    assert.equal(notifRes, null);
  });

  it("refuses any call attempting to pass private keys, API keys, passwords, mnemonics, or untrusted PCCS SSRF URLs", async () => {
    for (const secretField of ["privateKey", "apiKey", "password", "privKey", "pk", "seed", "mnemonic"]) {
      const res = await handleMcpRequest({
        jsonrpc: "2.0",
        id: 99,
        method: "tools/call",
        params: {
          name: "quietmark_agent_reputation",
          arguments: { agentId: "425331", [secretField]: "0xdeadbeef" },
        },
      });
      const result = res?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(result.isError, true, `Expected rejection for ${secretField}`);
      assert.match(result.content[0]!.text, /strictly keyless/i);
    }

    // Reject untrusted PCCS URL (SSRF prevention)
    const ssrfRes = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 100,
      method: "tools/call",
      params: {
        name: "quietmark_tdx_status",
        arguments: { pccsUrl: "http://169.254.169.254/latest/meta-data/" },
      },
    });
    const ssrfResult = ssrfRes?.result as { isError: boolean; content: Array<{ text: string }> };
    assert.equal(ssrfResult.isError, true);
    assert.match(ssrfResult.content[0]!.text, /untrusted pccsUrl/i);

    // Non-object JSON-RPC frames (null, number, array) return -32600 instead of throwing
    for (const malformed of [null, 5, "x", []]) {
      const badRes = await handleMcpRequest(malformed);
      assert.equal(badRes?.error?.code, -32600);
    }
  });

  it("verifies embedded BSC Mainnet bundle offline with air-gapped bb.js UltraHonk and catches 1-byte proof tamper", async () => {
    const valid = await executeQuietmarkTool("quietmark_verify_receipt", {
      mode: "offline",
      useBundledMainnetSample: true,
      tamper: "none",
    });
    assert.equal(valid.structuredContent.ok, true);
    assert.equal(valid.structuredContent.verdict, "PASS (OFFLINE)");
    const checks = valid.structuredContent.checks as Record<string, { status: string }>;
    assert.equal(checks.witness!.status, "VALID");
    assert.equal(checks.inclusion!.status, "VALID");
    assert.equal(checks.bindingsAndEip712!.status, "VALID");
    assert.equal(checks.zkProof!.status, "VALID");

    const tamperedProof = await executeQuietmarkTool("quietmark_verify_receipt", {
      mode: "offline",
      useBundledMainnetSample: true,
      tamper: "proof",
    });
    assert.equal(tamperedProof.structuredContent.ok, false);
    assert.equal(tamperedProof.structuredContent.verdict, "FAIL");
    const tChecks = tamperedProof.structuredContent.checks as Record<string, { status: string }>;
    assert.equal(tChecks.zkProof!.status, "INVALID");
  });

  it("builds a valid x402 v2 scheme_exact_nearintents challenge with Quietmark reference precomputation", async () => {
    const res = await executeQuietmarkTool("quietmark_build_x402_challenge", {
      resourceUrl: "https://agent.quietmark.example/v1/alpha",
      description: "Institutional signal query",
      destination: {
        network: "eip155:56",
        asset: "0x55d398326f99059fF775485246999027B3197955",
        amount: "1500000000000000000",
        recipient: "0x93cb7ecac93725db7e7980238f4570e94ce8215a",
      },
      origins: [
        {
          network: "eip155:8453",
          indicativeAmount: "1505000",
          asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          maxTimeoutSeconds: 300,
        },
      ],
      quietmark: {
        chainId: 56,
        payeeAgentId: "425331",
        payerAgentId: "425330",
        jobId: "0x" + "12".repeat(32),
        minTier: 1,
        Cp: "0x" + "34".repeat(32),
        Cprice: "0x" + "56".repeat(32),
      },
    });
    assert.equal(res.structuredContent.httpStatus, 402);
    const headers = res.structuredContent.headers as Record<string, string>;
    const decoded = decodeX402Header<X402PaymentRequired>(headers[X402_HEADERS.PAYMENT_REQUIRED]!);
    assert.equal(decoded.x402Version, 2);
    assert.equal(decoded.accepts[0]!.payTo, "x402:unresolved");
    assert.equal(decoded.accepts[0]!.extra.quietmark?.c3QuietmarkRatings, CANONICAL_MAINNET_CONTRACTS.c3QuietmarkRatings);
    const ref = res.structuredContent.precomputedReference as { R: string; confidentialTransferReference: string };
    assert.match(ref.confidentialTransferReference, /^sha256:[0-9a-f]{64}$/);
  });

  it("queries agent reputation and TDX status via injected deterministic providers", async () => {
    const repRes = await executeQuietmarkTool(
      "quietmark_agent_reputation",
      { agentId: "425331", chainId: 56 },
      {
        fetchPassport: async () => ({
          rpcHost: "mock-rpc",
          chainId: 56,
          c1: {
            frozen: false,
            headCount: 2,
            latestIndex: 1,
            latestSize: 17405,
            latestRoot: ("0x" + "aa".repeat(32)) as `0x${string}`,
            witnessKey: ("0x" + "bb".repeat(32)) as `0x${string}`,
          },
          c3: { ratingCount: 1 },
          payee: {
            agentId: "425331",
            owner: "0x1111111111111111111111111111111111111111",
            agentWallet: "0x1111111111111111111111111111111111111111",
            count: 1,
            distinctPayers: 1,
            avgRating: "95.0",
            tierCounts: [0, 1, 0, 0, 0],
            erc8004T1Count: 1,
            erc8004T1Avg: 95,
            ratings: [],
          },
        }),
      },
    );
    const payee = repRes.structuredContent.payee as { avgRating: string; erc8004T1Avg: number };
    assert.equal(payee.avgRating, "95.0");
    assert.equal(payee.erc8004T1Avg, 95);

    const tdxRes = await executeQuietmarkTool(
      "quietmark_tdx_status",
      { verifyDcap: true },
      {
        measureTlsSpki: async () => "aa".repeat(32),
        verifyTdx: async () => ({
          environment: "cli",
          passedCount: 7,
          totalChecks: 7,
          scoreLabel: "CLI 7/7 · DCAP TCB=UpToDate",
          nonce: "11".repeat(32),
          appId: "ac848c055df98994764db4cbcfe06fa7c467af91",
          composeHash: "85b7b6272702b457a0d09b19bfa3e272627a2bd0c58b38521289f43b480c12e8",
          quoteVersion: 4,
          debugEnabled: false,
          mrTdHex: "f2".repeat(48),
          liveLogSize: 18890,
          dcap: {
            ok: true,
            tcbStatus: "UpToDate",
            advisoryIds: [],
            fmspc: "00806F050000",
            quoteVersion: 4,
            reportType: "td10",
            mrTdHex: "f2".repeat(48),
            reportDataHex: "22".repeat(64),
            pccsHost: "pccs.phala.network",
            elapsedMs: 800,
            detail: "OK",
          },
          boundaryNote: "Mock verified",
          checks: [],
        }),
      },
    );
    assert.equal(tdxRes.structuredContent.passedCount, 7);
  });

  it("completes end-to-end stdio JSON-RPC handshake and tool call against spawned server.ts", async () => {
    const child = spawn(process.execPath, [SERVER_PATH], { stdio: ["pipe", "pipe", "pipe"] });
    const responses: Array<Record<string, unknown>> = [];

    const done = new Promise<void>((resolve, reject) => {
      let buf = "";
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (chunk: string) => {
        buf += chunk;
        const lines = buf.split(/\r?\n/);
        buf = lines.pop() ?? "";
        for (const l of lines) {
          if (!l.trim()) continue;
          responses.push(JSON.parse(l) as Record<string, unknown>);
          if (responses.length === 5) {
            child.stdin.end();
            resolve();
          }
        }
      });
      child.on("error", reject);
      setTimeout(() => reject(new Error("MCP stdio E2E timeout")), 15_000);
    });

    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } })}\n`,
    );
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
    child.stdin.write("null\n");
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })}\n`);
    child.stdin.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "quietmark_build_x402_challenge",
          arguments: {
            resourceUrl: "https://agent.quietmark.example/v1/data",
            destination: {
              network: "eip155:56",
              asset: "0x55d398326f99059fF775485246999027B3197955",
              amount: "1000000000000000000",
              recipient: "0x93cb7ecac93725db7e7980238f4570e94ce8215a",
            },
            origins: [
              {
                network: "eip155:42161",
                indicativeAmount: "1005000",
                asset: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
              },
            ],
          },
        },
      })}\n`,
    );
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 4, method: "ping" })}\n`);

    await done;
    assert.equal(responses.length, 5);
    assert.equal(responses[0]!.id, 1);
    assert.equal((responses[1]!.error as { code: number }).code, -32600);
    assert.equal(((responses[2]!.result as { tools: unknown[] }).tools).length, 4);
    const callRes = responses[3]!.result as { isError: boolean; structuredContent: { httpStatus: number } };
    assert.equal(callRes.isError, false);
    assert.equal(callRes.structuredContent.httpStatus, 402);
    assert.equal(responses[4]!.id, 4);
  });
});
