import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { dimensions, embedder } from "./embed.ts";

const mostFacts = 200; // about one project
const mostNotes = 8; // for one job

/** What a team knows about a project from earlier runs. */
export interface Memory {
  /** Returns the facts that have the most to do with a text. */
  recall(about: string): Promise<string[]>;
  save(facts: string[]): Promise<void>;
}

/**
 * Opens the memory of one project. Every project has a file of its own, so that
 * nothing about one can reach the work on another.
 */
export async function openMemory(folder: string, project: string, scratch: string): Promise<Memory> {
  // mem0 reads these when it loads. It would count its uses on a server, and
  // write into the home folder.
  process.env.MEM0_TELEMETRY = "false";
  process.env.MEM0_DIR = scratch;
  const { Memory: Store } = await import("mem0ai/oss");

  await mkdir(folder, { recursive: true, mode: 0o700 });
  const name = new Bun.CryptoHasher("sha256").update(project).digest("hex");
  const store = new Store({
    disableHistory: true,
    embedder: { provider: "langchain", config: { model: embedder, embeddingDims: dimensions } },
    vectorStore: { provider: "memory", config: { collectionName: "facts", dimension: dimensions, dbPath: join(folder, `v1-${name}.db`) } },
    llm: { provider: "openai", config: { apiKey: "unused" } }, // infer is off, so it is never asked
  });
  const filters = { user_id: project };
  const all = async () => (await store.getAll({ filters, topK: 10 * mostFacts })).results;

  return {
    async recall(about) {
      const found = await store.search(about, { filters, topK: mostNotes, threshold: 0 });
      return found.results.map((item) => item.memory);
    },
    async save(facts) {
      const known = new Set((await all()).map((item) => item.memory));
      for (const fact of new Set(facts)) {
        if (!known.has(fact)) await store.add([{ role: "user", content: fact }], { userId: project, infer: false });
      }
      const kept = (await all()).sort((a, b) => (b.createdAt ?? "").localeCompare(a.createdAt ?? ""));
      for (const old of kept.slice(mostFacts)) await store.delete(old.id);
    },
  };
}
