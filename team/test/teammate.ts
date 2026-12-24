// One of several programs that use the memory of a project at the same time. Each
// line of its input is a folder. It opens the memory there, saves a fact, recalls
// it, and answers with "ok" or with what went wrong.
import { join } from "node:path";
import { openMemory } from "../src/memory.ts";
import { lines } from "../src/protocol.ts";
import { reason } from "../src/tools.ts";

const fact = `Program ${process.argv[2]} was here`;
console.log("ready");
for await (const folder of lines(Bun.stdin.stream())) {
  try {
    const memory = await openMemory(folder, "acme/web", join(folder, "scratch"));
    await memory.save([fact]);
    console.log((await memory.recall(fact)).includes(fact) ? "ok" : "it did not recall its own fact");
  } catch (error) {
    console.log(reason(error));
  }
}
