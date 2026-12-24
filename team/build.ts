// Builds one program without anything else to install:
//
//	bun run build [FILE]
import { resolve } from "node:path";

/** Databases and models that mem0 could use, and that are not installed. */
const unused = [
  "@anthropic-ai/sdk", "@azure/identity", "@azure/search-documents", "@elastic/elasticsearch", "@google-cloud/aiplatform",
  "@google/genai", "@huggingface/transformers", "@langchain/core/documents", "@langchain/core/messages", "@mistralai/mistralai",
  "@mochow/mochow-sdk-node", "@opensearch-project/opensearch", "@pinecone-database/pinecone", "@qdrant/js-client-rest",
  "@supabase/supabase-js", "@turbopuffer/turbopuffer", "@upstash/vector", "cassandra-driver", "chromadb", "cloudflare", "cohere-ai",
  "fastembed", "groq-sdk", "iovalkey", "mongodb", "mysql2/promise", "ollama", "oracledb", "pg", "redis", "weaviate-client", "zeroentropy",
];

const outfile = resolve(process.argv[2] ?? `${import.meta.dir}/../bin/mendwire-team`);
await Bun.build({
  entrypoints: [`${import.meta.dir}/src/main.ts`],
  external: unused,
  compile: {
    outfile,
    // Settings in the folder where the program starts are not its own.
    autoloadDotenv: false,
    autoloadBunfig: false,
  },
});
console.log(outfile);
