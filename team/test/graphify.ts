#!/usr/bin/env bun
// Plays both commands of Graphify. It writes down how it was started, and as a
// server answers with the arguments that it got.
import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";

const [, command = "", ...args] = process.argv;
appendFileSync("log.jsonl", `${JSON.stringify({ command: basename(command), args, cwd: process.cwd(), env: process.env })}\n`);

if (basename(command) === "graphify") {
  if (args[1]?.endsWith("broken")) process.exit(1);
  const out = join(args.at(-1)!, "graphify-out");
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "graph.json"), "{}");
  process.exit(0);
}
for await (const line of console) {
  if (line === "") continue;
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) continue;
  const text = `${params?.name} ${JSON.stringify(params?.arguments)}\n<-- note [rationale_for] a comment\nNo node found`;
  const results: Record<string, unknown> = {
    initialize: { protocolVersion: params?.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "fake", version: "1" } },
    "tools/call": { content: [{ type: "text", text }] },
  };
  const error = { code: -32601, message: "Method not found" };
  console.log(JSON.stringify({ jsonrpc: "2.0", id, ...(results[method] ? { result: results[method] } : { error }) }));
}
