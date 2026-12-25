import { join } from "node:path";
import type { Memory, MemoryConfig } from "mem0ai/oss";
import { dimensions, embedder } from "./embed.ts";
import type { Fact, Kind } from "./protocol.ts";

// For one agent. A decision is about one package, and must not take the place of a
// fact about the project.
const [mostFacts, mostDecisions] = [8, 2];
const owner = "project"; // mem0 wants one, and the index is about one project only

/** Returns the facts of some kinds that have the most to do with a text, the closest first, and then the decisions. */
export type Recall = (about: string, kinds: readonly Kind[]) => Promise<Fact[]>;

/**
 * Starts mem0 with a place for its vectors, without a model and without its
 * history. In the scratch folder it keeps what it would write into the home folder.
 */
export async function startMem0(scratch: string, vectorStore: MemoryConfig["vectorStore"]): Promise<Memory> {
  // mem0 reads these when it loads. It would count its uses on a server.
  process.env.MEM0_TELEMETRY = "false";
  process.env.MEM0_DIR = scratch;
  const { Memory } = await import("mem0ai/oss");
  return new Memory({
    disableHistory: true,
    embedder: { provider: "langchain", config: { model: embedder, embeddingDims: dimensions } },
    vectorStore,
    llm: { provider: "openai", config: { apiKey: "unused" } }, // infer is off, so it is never asked
  });
}

/**
 * Makes an index of what is known about the project, in the scratch folder.
 * Mendwire keeps the facts themselves, so nothing here outlives the work.
 */
export async function indexFacts(facts: readonly Fact[], scratch: string): Promise<Recall> {
  const index = await startMem0(scratch, { provider: "memory", config: { collectionName: "facts", dimension: dimensions, dbPath: join(scratch, "facts.db") } });
  for (const [place, { kind, text, file = "" }] of facts.entries()) {
    // Agents often ask about a file, and the text does not have to name it.
    await index.add([{ role: "user", content: `${text} ${file}` }], { userId: owner, infer: false, metadata: { kind, place } });
  }
  const closest = async (about: string, kinds: readonly Kind[], most: number) => {
    if (kinds.length === 0) return [];
    const found = await index.search(about, { filters: { user_id: owner, kind: { in: [...kinds] } }, topK: most, threshold: 0 });
    return found.results.map(({ metadata }) => facts[metadata?.place as number]!);
  };
  return async (about, wanted) => [
    ...(await closest(about, wanted.filter((kind) => kind !== "decision"), mostFacts)),
    ...(await closest(about, wanted.filter((kind) => kind === "decision"), mostDecisions)),
  ];
}
