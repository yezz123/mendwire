import { expect, test } from "bun:test";
import { Connection, lines } from "../src/protocol.ts";

test("replies find their requests, in any order", async () => {
  const sent: string[] = [];
  const connection = new Connection((line) => sent.push(line));
  const first = connection.ask({ type: "output", agent: "lead", text: "a\nb" });
  const second = connection.ask({ type: "finish", text: "done", facts: [] });
  expect(sent).toEqual(['{"id":1,"type":"output","agent":"lead","text":"a\\nb"}\n', '{"id":2,"type":"finish","text":"done","facts":[]}\n']);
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
