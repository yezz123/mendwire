import { expect, setDefaultTimeout, test } from "bun:test";
import { join } from "node:path";
import { Connection, lines, version } from "../src/protocol.ts";

setDefaultTimeout(60_000); // they start programs, and a busy computer takes its time

test("replies find their requests, in any order", async () => {
  const sent: string[] = [];
  const connection = new Connection((line) => sent.push(line));
  const first = connection.ask({ type: "output", agent: "lead", text: "a\nb", call: "0.0" });
  const second = connection.ask({ type: "finish", text: "done" });
  expect(sent).toEqual(['{"id":1,"type":"output","agent":"lead","text":"a\\nb","call":"0.0"}\n', '{"id":2,"type":"finish","text":"done"}\n']);
  connection.receive('{"id":2,"error":"no"}');
  connection.receive('{"id":7}');
  connection.receive('{"id":1,"output":"ok"}');
  expect((await first).output).toBe("ok");
  expect((await second).error).toBe("no");
});

test("a stream is split at line breaks only", async () => {
  async function* stream() {
    const bytes = new TextEncoder().encode('{"a":"é\u2028\r"}\n\n{"b":1}\nrest');
    for (const byte of bytes) yield new Uint8Array([byte]); // even in the middle of a letter
  }
  expect(await Array.fromAsync(lines(stream()))).toEqual(['{"a":"é\u2028\r"}', "", '{"b":1}', "rest"]);
});

test("a start line of version 2 makes the program stop and name both versions", async () => {
  const start = JSON.stringify({ version: 2, skill: "", task: "", tools: [], changes: [], helpers: 0, depth: 0, project: "p", scratch: "/nowhere" });
  const run = Bun.spawn([process.execPath, join(import.meta.dir, "../src/main.ts")], { stdin: new Blob([`${start}\n`]), stdout: "pipe", stderr: "pipe" });
  const [code, error] = await Promise.all([run.exited, new Response(run.stderr).text()]);
  expect(code).toBe(1);
  expect(error).toContain(`speaks version ${version}, and Mendwire version 2`);
  expect(version).toBe(6);
});
