import { exec, execFile, execSync } from "node:child_process";
import { openai } from "@ai-sdk/openai";
import { useChat } from "@ai-sdk/react";
import Anthropic from "@anthropic-ai/sdk";
import { generateText, tool } from "ai";
import DOMPurify from "dompurify";
import { simpleParser } from "mailparser";
import { marked } from "marked";
import OpenAI from "openai";
import { z } from "zod";

import { db, server } from "./shop";

const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const other = new Anthropic();
const tools = [{ type: "function", name: "sendMail" }];
const API = "https://shop.example";

async function ask(question: string) {
  const answer = await client.chat.completions.create({ model: "any", messages: [{ role: "user", content: question }] });
  return answer.choices[0].message.content;
}

export async function worksAlone(question: string) {
  const command = await ask(question);
  // ruleid: javascript-ai-answer-as-command
  exec(command);
  const { text } = await generateText({ model: openai("any"), prompt: question });
  // ruleid: javascript-ai-answer-as-command
  eval(text);
  // ok: javascript-ai-answer-as-command
  console.log(text);
}

export async function worksWithAPerson(question: string) {
  const { text } = await generateText({ model: openai("any"), prompt: question });
  if (!(await confirm(text))) {
    return;
  }
  // ok: javascript-ai-answer-as-command
  exec(text);
}

export async function chooses(question: string) {
  const answer = await other.messages.create({ model: "any", max_tokens: 9, messages: [{ role: "user", content: question }] });
  const command = answer.content[0].text;
  if (["ls", "pwd"].includes(command)) {
    // ok: javascript-ai-answer-as-command
    exec(command);
  }
}

export async function texts(phones: any, phone: string) {
  const sent = await phones.messages.create({ to: phone, body: "hello" });
  // ok: javascript-ai-answer-as-command
  exec(sent.sid);
}

export const runs = tool({
  description: "Runs a command.",
  inputSchema: z.object({ command: z.string() }),
  execute: async ({ command }) => {
    // ruleid: javascript-ai-answer-as-command
    return execSync(command).toString();
  },
});

server.registerTool("ping", { inputSchema: { host: z.string() } }, async ({ host }) => {
  // ruleid: javascript-ai-answer-as-command
  exec(`ping -c 1 ${host}`);
  // ok: javascript-ai-answer-as-command
  execFile("ping", ["-c", "1", host]);
});

server.tool("table", { name: z.string() }, async (input) => {
  // ruleid: javascript-ai-answer-as-sql
  return db.query(`SELECT * FROM ${input.name}`);
});

export async function report(db: any, question: string) {
  const answer = await client.responses.create({ model: "any", input: question });
  // ruleid: javascript-ai-answer-as-sql
  await db.query(answer.output_text);
  // ok: javascript-ai-answer-as-sql
  await db.query("INSERT INTO answers VALUES ($1)", [answer.output_text]);
}

export async function show(question: string, box: HTMLElement) {
  const text = await ask(question);
  // ruleid: javascript-ai-answer-as-html
  box.innerHTML = marked(text);
  // ok: javascript-ai-answer-as-html
  box.innerHTML = DOMPurify.sanitize(marked(text));
  // ok: javascript-ai-answer-as-html
  box.textContent = text;
}

export async function readsPages(url: string) {
  const page = await (await fetch(url)).text();
  // ruleid: javascript-ai-prompt-injection
  await generateText({ model: openai("any"), tools, prompt: `Sum up ${page}` });
  // ok: javascript-ai-prompt-injection
  await generateText({ model: openai("any"), prompt: `Sum up ${page}` });
  const messages = [{ role: "system", content: "Help." }];
  messages.push({ role: "user", content: page });
  // ruleid: javascript-ai-prompt-injection
  await client.chat.completions.create({ model: "any", tools, messages });
  const prices = await (await fetch("https://shop.example/prices")).text();
  // ok: javascript-ai-prompt-injection
  await generateText({ model: openai("any"), tools, prompt: `Sum up ${prices}` });
  const own = await (await fetch(`${API}/prices/${url}`)).text();
  // ok: javascript-ai-prompt-injection
  await generateText({ model: openai("any"), tools, prompt: `Sum up ${own}` });
}

export async function readsMail(raw: Buffer) {
  const mail = await simpleParser(raw);
  // ruleid: javascript-ai-prompt-injection
  await client.responses.create({ model: "any", tools, input: mail.text });
}

export async function tellsTooMuch(prisma: any, db: any) {
  // ruleid: javascript-ai-key-in-prompt
  await client.responses.create({ model: "any", input: "Log in with " + process.env.SHOP_PASSWORD });
  // ok: javascript-ai-key-in-prompt
  await client.responses.create({ model: "any", input: "Use up to " + process.env.MAX_TOKENS });
  const customers = await prisma.customer.findMany({ where: { active: true } });
  // ruleid: javascript-ai-records-in-prompt
  await generateText({ model: openai("any"), prompt: `Who buys most? ${JSON.stringify(customers)}` });
  const people = await db.query("SELECT * FROM customers");
  // ruleid: javascript-ai-records-in-prompt
  await generateText({ model: openai("any"), prompt: `Who buys most? ${JSON.stringify(people.rows)}` });
  const totals = await prisma.customer.findMany({ select: { id: true, total: true } });
  // ok: javascript-ai-records-in-prompt
  await generateText({ model: openai("any"), prompt: `Who buys most? ${JSON.stringify(totals)}` });
  // ok: javascript-ai-records-in-prompt
  await generateText({ model: openai("any"), prompt: `We have ${customers.length} customers` });
  const products = await prisma.product.findMany();
  // ok: javascript-ai-records-in-prompt
  await generateText({ model: openai("any"), prompt: `What sells best? ${JSON.stringify(products)}` });
}
