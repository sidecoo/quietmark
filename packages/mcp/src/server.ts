#!/usr/bin/env node
/**
 * Quietmark Keyless MCP Server (stdio JSON-RPC 2.0 transport).
 * Supports standard newline-delimited JSON-RPC (MCP 2025-03-26 / 2024-11-05).
 */
import { handleMcpRequest, type JsonRpcRequest } from "./index.ts";

let buffer = "";

async function processLine(line: string): Promise<void> {
  const trimmed = line.trim();
  if (!trimmed) return;
  let parsed: JsonRpcRequest;
  try {
    parsed = JSON.parse(trimmed) as JsonRpcRequest;
  } catch {
    process.stdout.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`,
    );
    return;
  }
  try {
    const response = await handleMcpRequest(parsed);
    if (response) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  } catch (err) {
    process.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32603, message: err instanceof Error ? err.message : "Internal error" },
      })}\n`,
    );
  }
}

let queue = Promise.resolve();
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk: string) => {
  buffer += chunk;
  const lines = buffer.split(/\r?\n/);
  buffer = lines.pop() ?? "";
  for (const line of lines) {
    queue = queue.then(() => processLine(line)).catch(() => {});
  }
});

process.stdin.on("end", () => {
  if (buffer.trim().length > 0) {
    queue = queue.then(() => processLine(buffer)).catch(() => {});
  }
});
