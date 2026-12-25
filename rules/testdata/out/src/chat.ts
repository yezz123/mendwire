import OpenAI from "openai";
import { execSync } from "node:child_process";

const client = new OpenAI();

export async function run(question: string) {
  const answer = await client.responses.create({ model: "any", input: question });
  // ruleid: javascript-ai-answer-as-command
  return execSync(answer.output_text);
}
