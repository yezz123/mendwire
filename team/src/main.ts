import { setTracingDisabled } from "@openai/agents";
import { Graph } from "./graph.ts";
import { indexFacts, type Recall } from "./memory.ts";
import { Connection, lines, type Start, type StoreRequest, version } from "./protocol.ts";
import { problem, store } from "./store.ts";
import { Team } from "./team.ts";
import { reason } from "./tools.ts";

const print = console.error;

function stop(why: string): never {
  print(why);
  process.exit(1);
}

/** Both sides have to speak the same version. */
function compare(theirs: number): void {
  if (theirs !== version) {
    stop(`this mendwire-team speaks version ${version}, and Mendwire version ${theirs}: install both from the same release`);
  }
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

/** Does one piece of work in the database of the memory. */
async function serve(line: string | undefined): Promise<void> {
  const fail = (error: unknown) => stop(problem(error));
  // pg and mem0 print errors that name the server and the user. And an idle
  // connection of mem0 that breaks is an error that nobody else catches.
  for (const name of ["debug", "log", "info", "warn", "error"] as const) console[name] = () => {};
  process.on("uncaughtException", fail).on("unhandledRejection", fail);

  let request: StoreRequest;
  try {
    request = JSON.parse(line ?? "") as StoreRequest;
  } catch {
    stop("Mendwire sent no request that can be read"); // the error itself can repeat a part of it
  }
  compare(request.version);
  const answer = await store(request).catch(fail);
  // Bun.write would wait forever for a large answer, because a library here uses process.stdout.
  await new Promise((written) => process.stdout.write(`${JSON.stringify(answer)}\n`, written));
  process.exit(0);
}

if (process.argv[2] === "--version") {
  console.log(`mendwire-team ${process.env.MENDWIRE_TEAM_VERSION ?? "dev"} (protocol ${version})`); // build.ts puts the version in
  process.exit(0);
}
if (process.stdin.isTTY) stop("mendwire starts this program when team.enabled is set, and for mendwire memory");
const input = lines(Bun.stdin.stream());
const first = await input.next();
if (process.argv[2] === "memory") await serve(first.value);

console.log = console.info = console.error; // the standard output is for Mendwire
setTracingDisabled(true); // the SDK would send every step to OpenAI

const connection = new Connection((line) => process.stdout.write(line));
if (first.done) stop("Mendwire sent nothing");
const start = JSON.parse(first.value) as Start;
compare(start.version);
work(start, connection).then(
  () => process.exit(0),
  (error) => stop(reason(error)),
);
for await (const line of input) connection.receive(line);
stop("Mendwire ended"); // nobody waits for an answer any more
