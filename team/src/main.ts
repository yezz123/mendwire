import { setTracingDisabled } from "@openai/agents";
import { Graph } from "./graph.ts";
import { indexFacts, type Recall } from "./memory.ts";
import { Connection, lines, type Start, version } from "./protocol.ts";
import { Team } from "./team.ts";
import { reason } from "./tools.ts";

function stop(problem: string): never {
  console.error(problem);
  process.exit(1);
}

async function work(start: Start, connection: Connection): Promise<void> {
  const graph = start.graph ? Graph.find(start.graph, start.scratch) : undefined;
  let recall: Recall | undefined;
  try {
    if (start.facts?.length) recall = await indexFacts(start.facts, start.scratch);
  } catch (error) {
    console.error(`memory: ${reason(error)}`); // the work can do without
  }
  await new Team(start, connection, { recall, graph: graph && ((say) => graph.tools(say)) }).work();
  await graph?.close();
}

if (process.stdin.isTTY) stop("mendwire starts this program when team.enabled is set");
console.log = console.info = console.error; // the standard output is for Mendwire
setTracingDisabled(true); // the SDK would send every step to OpenAI

const connection = new Connection((line) => process.stdout.write(line));
const input = lines(Bun.stdin.stream());
const first = await input.next();
if (first.done) stop("Mendwire sent nothing");
const start = JSON.parse(first.value) as Start;
if (start.version !== version) {
  stop(`this mendwire-team speaks version ${version}, and Mendwire version ${start.version}: install both from the same release`);
}
work(start, connection).then(
  () => process.exit(0),
  (error) => stop(reason(error)),
);
for await (const line of input) connection.receive(line);
stop("Mendwire ended"); // nobody waits for an answer any more
