import { afterAll, beforeAll, expect, test } from "bun:test";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { Graph } from "../src/graph.ts";
import type { AgentTool } from "../src/tools.ts";

const folder = realpathSync(mkdtempSync(join(tmpdir(), "mendwire-team-test-")));
const commands = join(folder, "bin");
const path = [commands, dirname(process.execPath)].join(delimiter);
const oldPath = process.env.PATH;

beforeAll(() => {
  mkdirSync(commands);
  for (const name of ["graphify", "graphify-mcp"]) {
    copyFileSync(join(import.meta.dir, "graphify.ts"), join(commands, name));
    chmodSync(join(commands, name), 0o755);
  }
  process.env.PATH = `${path}${delimiter}${oldPath}`;
  process.env.LLM_GATEWAY_API_KEY = "sk-own";
});
afterAll(() => {
  process.env.PATH = oldPath;
  delete process.env.LLM_GATEWAY_API_KEY;
  rmSync(folder, { recursive: true });
});

const say = async (text: string) => `[checked] ${text}`;
const use = (tools: AgentTool[], name: string, input: unknown) =>
  tools.find((tool) => tool.name === name)!.invoke({} as never, JSON.stringify(input)) as Promise<string>;

function fresh(name: string): { project: string; scratch: string } {
  const [project, scratch] = [join(folder, name), join(folder, `${name}-scratch`)];
  mkdirSync(join(project, "graphify-out"), { recursive: true });
  mkdirSync(scratch);
  writeFileSync(join(project, "graphify-out", "graph.json"), '{"nodes":["planted"]}');
  return { project, scratch };
}

const log = (scratch: string) =>
  readFileSync(join(scratch, "log.jsonl"), "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as { command: string; args: string[]; cwd: string; env: Record<string, string> });

test("Graphify draws its own graph, outside the project and without keys", async () => {
  const { project, scratch } = fresh("web");
  const graph = Graph.find(project, scratch)!;
  const tools = graph.tools(say);
  expect(readdirSync(scratch)).toEqual([]); // nothing happens before somebody asks
  const answers = await Promise.all([use(tools, "graph_callers", { name: "load", project_path: project }), use(tools, "graph_neighbors", { name: "load" })]);
  await graph.close();

  // Graphify would read any other graph with project_path.
  expect(answers[0]).toStartWith('[checked] affected {"target":"load","depth":2}\n');
  expect(answers[1]).toStartWith('[checked] get_neighbors {"label":"load"}\n');
  expect(answers[0]).not.toContain("a comment");

  const runs = log(scratch);
  const [draw, ...serve] = runs.map(({ command, args }) => [command, ...args]);
  expect(draw).toEqual(["graphify", "extract", project, "--code-only", "--out", scratch]);
  expect(serve.length).toBeGreaterThan(0); // the SDK tries out the server first
  for (const run of serve) expect(run).toEqual(["graphify-mcp", join(scratch, "graphify-out", "graph.json")]);
  for (const { cwd, env } of runs) {
    expect(cwd).toBe(scratch);
    expect(env).toMatchObject({ GRAPHIFY_BACKEND: "none", GRAPHIFY_QUERY_LOG_DISABLE: "1" });
    expect(JSON.stringify(env)).not.toContain("sk-own");
  }
  expect(readdirSync(join(project, "graphify-out"))).toEqual(["graph.json"]);
});

// A graph can miss code, and a hostile project can hide some from it.
test("no answer of the graph looks like a proof", async () => {
  const { project, scratch } = fresh("empty");
  const graph = Graph.find(project, scratch)!;
  const tools = graph.tools(say);
  const inputs = { graph_callers: { name: "x" }, graph_neighbors: { name: "x" }, graph_path: { from: "x", to: "y" } };
  expect(tools.map((tool) => tool.name)).toEqual(Object.keys(inputs));
  for (const [name, input] of Object.entries(inputs)) {
    expect(await use(tools, name, input)).toEndWith("What it does not show proves nothing: check with search_files.");
    expect(tools.find((tool) => tool.name === name)!.description).toContain("with search_files first: an empty answer here proves nothing");
  }
  expect(await use(tools, "graph_callers", { name: "x", depth: 9 })).toStartWith("error: ");
  await graph.close();
  const rule = readFileSync(join(import.meta.dir, "../roles/graph.md"), "utf8").replaceAll("\n", " ");
  expect(rule).toContain("Never conclude from it that a project is not affected.");
});

test("the work goes on without a graph", async () => {
  const { project, scratch } = fresh("broken");
  const graph = Graph.find(project, scratch)!;
  const tools = graph.tools(say);
  for (const _ of [1, 2]) expect(await use(tools, "graph_neighbors", { name: "x" })).toBe("[checked] error: there is no map of this project; use search_files");
  expect(log(scratch)).toHaveLength(1); // it does not try again
  await graph.close();
  expect(Graph.find(project, scratch, "/nowhere")).toBeUndefined();
});

test("each graph tool names itself in the output request", async () => {
  const { project, scratch } = fresh("named");
  const graph = Graph.find(project, scratch)!;
  const sent: (string | undefined)[] = [];
  const tools = graph.tools(async (text, tool) => (sent.push(tool), text));
  await use(tools, "graph_callers", { name: "x" });
  await use(tools, "graph_neighbors", { name: "x" });
  await use(tools, "graph_path", { from: "x", to: "y" });
  await graph.close();
  expect(sent).toEqual(["graph_callers", "graph_neighbors", "graph_path"]);
});
