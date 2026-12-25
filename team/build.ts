// Builds one program without anything else to install:
//
//	bun run build [FILE]
//	bun run build --release   for every system of a release, into ../bin/team
//
// VERSION is what `mendwire-team --version` says.
import { existsSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

/** Databases and models that mem0 could use, and that are not installed. */
const unused = [
  "@anthropic-ai/sdk", "@azure/identity", "@azure/search-documents", "@elastic/elasticsearch", "@google-cloud/aiplatform",
  "@google/genai", "@huggingface/transformers", "@langchain/core/documents", "@langchain/core/messages", "@mistralai/mistralai",
  "@mochow/mochow-sdk-node", "@opensearch-project/opensearch", "@pinecone-database/pinecone", "@qdrant/js-client-rest",
  "@supabase/supabase-js", "@turbopuffer/turbopuffer", "@upstash/vector", "cassandra-driver", "chromadb", "cloudflare", "cohere-ai",
  "fastembed", "groq-sdk", "iovalkey", "mongodb", "mysql2/promise", "ollama", "oracledb", "redis", "weaviate-client", "zeroentropy",
];

/**
 * The systems of a release, by the names that Go has for them. A usual build for
 * amd64 stops at once on a processor without AVX2, and a baseline one does not.
 */
const systems: Record<string, Bun.Build.CompileTarget> = {
  darwin_amd64: "bun-darwin-x64-baseline",
  darwin_arm64: "bun-darwin-arm64",
  linux_amd64: "bun-linux-x64-baseline",
  linux_arm64: "bun-linux-arm64",
  windows_amd64: "bun-windows-x64-baseline",
  windows_arm64: "bun-windows-arm64",
};

/** Builds the program, and returns the files that are in it. */
async function build(outfile: string, target?: Bun.Build.CompileTarget): Promise<string[]> {
  const built = await Bun.build({
    entrypoints: [`${import.meta.dir}/src/main.ts`],
    external: unused,
    define: { "process.env.MENDWIRE_TEAM_VERSION": JSON.stringify((process.env.VERSION || "dev").replace(/^v/, "")) },
    metafile: true,
    compile: {
      outfile,
      ...(target && { target }), // without one, it is for this computer
      // Settings in the folder where the program starts are not its own.
      autoloadDotenv: false,
      autoloadBunfig: false,
    },
  });
  console.log(outfile);
  return Object.keys(built.metafile!.inputs);
}

/** The packages behind these files, each with its license. They ask for that. */
async function notices(files: string[]): Promise<string> {
  const packages = new Map<string, string>();
  for (const file of files) {
    let folder = dirname(resolve(import.meta.dir, file));
    let about = await describe(folder);
    while (!about) about = await describe((folder = dirname(folder)));
    if (folder === import.meta.dir) continue; // our own
    if (!about.license) throw new Error(`${about.name} does not say which license it has`);
    const texts = readdirSync(folder).filter((entry) => /^(licen[cs]e|notice)/i.test(entry)).sort();
    const parts = await Promise.all(texts.map((entry) => Bun.file(join(folder, entry)).text()));
    const title = `${about.name} ${about.version}, ${about.license}`;
    packages.set(title, [title, "-".repeat(title.length), ...parts.map((part) => `\n${part.trim()}`)].join("\n"));
  }
  const sorted = [...packages].sort(([a], [b]) => a.localeCompare(b)).map(([, text]) => `${text}\n`);
  return [await Bun.file(`${import.meta.dir}/NOTICE.txt`).text(), ...sorted].join("\n");
}

/** What a folder says about its package. Some only say there how to load a part of it. */
async function describe(folder: string): Promise<{ name: string; version?: string; license?: string } | undefined> {
  const file = join(folder, "package.json");
  if (folder !== import.meta.dir && !existsSync(file)) return;
  const about = await Bun.file(file).json();
  if (about.name && (about.version || folder === import.meta.dir)) return about;
}

if (process.argv[2] !== "--release") {
  await build(resolve(process.argv[2] ?? `${import.meta.dir}/../bin/mendwire-team`));
} else {
  const folder = resolve(import.meta.dir, "../bin/team");
  let files: string[] = [];
  for (const [system, target] of Object.entries(systems)) files = await build(`${folder}/${system}/mendwire-team`, target);
  await Bun.write(`${folder}/NOTICE.txt`, await notices(files));
}
