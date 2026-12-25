import OpenAI from "openai";
import { execSync } from "node:child_process";

const client = new OpenAI();

// A program wrote this file, and the rules look at what it was made from.
export async function run(question) {
  const answer = await client.responses.create({ model: "any", input: question });
  // ok: javascript-ai-answer-as-command
  return execSync(answer.output_text);
}
