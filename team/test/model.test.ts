import { expect, test } from "bun:test";
import type { Message } from "../src/protocol.ts";
import { Team } from "../src/team.ts";
import { Mendwire, start } from "./fake.ts";

// Some models sign their notes, and refuse to go on when a part is missing.
test("the model gets its answers back as they were", async () => {
  const signed: Message = {
    role: "assistant",
    content: [{ type: "text", text: "Let me look." }],
    reasoning_content: "hm",
    reasoning_details: [{ type: "reasoning.encrypted", data: "abc", index: 0 }],
    tool_calls: [
      { id: "x", type: "function", function: { name: "read_file", arguments: '{ "path": "a.py" }' }, extra_content: { google: { thought_signature: "s" } } },
      { id: "x", type: "function", function: { name: "read_file", arguments: { path: "b.py" } } }, // the same ID, and no text
      { id: "y", type: "function", function: { name: "run_shell", arguments: "{}" } },
      { id: "z", type: "function", function: { name: "read_file", arguments: "{oops" } },
    ],
  };
  const submit: Message = { role: "assistant", tool_calls: [{ id: "x", function: { name: "submit_answer", arguments: '{"answers":[]}' } }] };
  const mendwire = new Mendwire({ lead: [signed, submit] });
  await new Team(start(), mendwire, {}).work();

  const [first, second] = mendwire.of("lead");
  expect(first!.messages.map((message) => message.role)).toEqual(["system", "user"]);
  expect(first!.tools!.map((tool) => tool.name)).toEqual(["search_files", "read_file", "create_agent", "ask_agent", "submit_answer"]);
  expect(second!.tools).toBeUndefined(); // Mendwire knows them
  expect(second!.messages.slice(0, 2)).toEqual(first!.messages);
  expect(second!.messages[2]).toEqual(signed);
  expect(second!.messages.slice(3)).toEqual([
    { role: "tool", tool_call_id: "x", content: 'read_file of lead: { "path": "a.py" }' },
    { role: "tool", tool_call_id: "x", content: 'read_file of lead: {"path":"b.py"}' },
    { role: "tool", tool_call_id: "y", content: expect.stringContaining("not found") },
    { role: "tool", tool_call_id: "z", content: expect.stringContaining("valid JSON") },
  ]);
});
