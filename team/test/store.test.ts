import { afterAll, beforeAll, expect, setDefaultTimeout, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { settings } from "../src/address.ts";
import { version } from "../src/protocol.ts";
import { connect, openFacts, problem } from "../src/store.ts";
import { answers, encrypted } from "./postgres.ts";

const scratch = mkdtempSync(join(tmpdir(), "mendwire-team-test-"));
afterAll(() => rmSync(scratch, { recursive: true }));
setDefaultTimeout(60_000); // they start programs, and a busy computer takes its time

const password = "correct horse:battery";
const address = (port: number) => `postgres://some_writer:${encodeURIComponent(password)}@localhost:${port}/some_facts`;

/** Runs the program with one line as its input. */
async function run(line: string): Promise<{ code: number; output: string; error: string }> {
  const program = Bun.spawn([process.execPath, join(import.meta.dir, "../src/main.ts"), "memory"], { stdin: new Blob([line]), stdout: "pipe", stderr: "pipe" });
  const [code, output, error] = await Promise.all([program.exited, new Response(program.stdout).text(), new Response(program.stderr).text()]);
  return { code, output, error };
}

const request = (port: number, action: string, more = {}) =>
  `${JSON.stringify({ version, action, address: address(port), limits: { added: 20, kept: 200, days: 90, seconds: 130 }, repositories: [{ name: "acme/web", facts: [] }], scratch, ...more })}\n`;

let right: { port: number; ca: string };
let elsewhere: typeof right;
let plain: number;
let silent: number;
beforeAll(async () => {
  [right, elsewhere, plain, silent] = await Promise.all([encrypted("localhost"), encrypted("db.example.com"), answers("N"), answers()]);
});

const servers: [string, () => { port: number; ca?: string }, string][] = [
  ["without encryption", () => ({ port: plain }), "offers no encryption"],
  ["with an unknown certificate", () => ({ port: right.port }), "MENDWIRE_MEMORY_CA"],
  ["with a certificate for another host", () => elsewhere, "is for another host"],
  ["that nobody can reach", () => ({ port: 1 }), "cannot be reached"],
  // This one gets past the checks, so the others are refused for the right reason.
  ["that is right, and hangs up", () => right, "ended the connection"],
];

for (const action of ["pull", "push", "share"]) {
  test.each(servers)(`${action} fails at a server %s, and shows no part of the address`, async (_, server, want) => {
    const { port, ca } = server();
    const { code, output, error } = await run(request(port, action, { ca }));
    expect(code).toBe(1);
    expect(output).toBe("");
    expect(error).toContain(want);
    expect(error.trim().split("\n")).toHaveLength(1); // nothing of what pg and mem0 print
    for (const part of ["correct", "battery", "some_writer", "some_facts", "localhost", "127.0.0.1", `:${port}`]) expect(error).not.toContain(part);
  });
}

// pg refuses a bad server before mem0 starts, but mem0 has a client of its own.
test.each(servers)("mem0 also fails at a server %s", async (_, server, want) => {
  const { port, ca } = server();
  const print = console.error;
  console.error = () => {};
  try {
    expect(await openFacts(settings(address(port), ca), scratch).then(() => "connected", problem)).toContain(want);
  } finally {
    console.error = print;
  }
});

test("nobody waits for a server that never answers", async () => {
  const access = settings(address(silent));
  expect(await connect(access, 100).then(() => "connected", problem)).toContain("did not answer in time");
  expect(await openFacts(access, scratch, 100).then(() => "connected", problem)).toContain("did not answer in time");
});

test.each(["pull", "push", "share"])("%s ends at the limit for the whole work", async (action) => {
  const start = performance.now();
  const { code, output, error } = await run(request(silent, action, { limits: { added: 20, kept: 200, days: 90, seconds: 1 } }));
  expect({ code, output, error }).toEqual({ code: 1, output: "", error: "the work in the database took too long\n" });
  expect(performance.now() - start).toBeWithin(1000, 9000); // connecting alone could take 10 seconds
});

test("an address that is refused is not shown", async () => {
  const { code, error } = await run(request(1, "pull", { address: `${address(1)}?sslmode=disable` }));
  expect(code).toBe(1);
  expect(error).toBe("the address of the database can have no parameter but sslmode=verify-full: every connection is encrypted and checks the server\n");
});

test("a request of another version makes the program stop and name both versions", async () => {
  const { code, error } = await run(request(1, "pull", { version: version + 1 }));
  expect(code).toBe(1);
  expect(error).toBe(`this mendwire-team speaks version ${version}, and Mendwire version ${version + 1}: install both from the same release\n`);
});

test("a request that nobody can read is not repeated", async () => {
  const lines = ["", `{"address": ${address(1)}}`, address(1), '{"version": 4'];
  for (const { code, error } of await Promise.all(lines.map(run))) {
    expect(code).toBe(1);
    expect(error).toBe("Mendwire sent no request that can be read\n");
  }
});

test("an unknown error is only shown with its code", () => {
  const error = Object.assign(new Error(`canceling the statement of some_writer`), { code: "P0001" });
  expect(problem(error)).toBe("the database failed with the code P0001");
  expect(problem({ code: "57014" })).toBe("the work in the database took too long");
  expect(problem(Object.assign(error, { code: "some_writer at localhost" }))).toBe("the database failed");
  expect(problem("some_writer")).toBe("the database failed");
});
