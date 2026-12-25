import { join } from "node:path";
import { MCPServerStdio } from "@openai/agents";
import { z } from "zod";
import type { Say } from "./team.ts";
import { type AgentTool, failed, own, reason } from "./tools.ts";

const drawingTime = 60_000; // milliseconds, for the whole project
const answerTime = 20; // seconds, for one question

/** Follows every answer, because an empty one looks like a result. */
const caution = "The map can miss code. What it does not show proves nothing: check with search_files.";

const symbol = z.string().trim().min(1).describe('A name from the code, or "path::name" when several files have it.');

/**
 * A graph of what calls what in the project, drawn by Graphify. Its commands read
 * the code of strangers, so they get no keys and little time, and write only into
 * the scratch folder. A graph that comes with the project is never read.
 */
export class Graph {
  readonly #folder: string;
  readonly #scratch: string;
  readonly #commands: { draw: string; serve: string };
  #server?: Promise<MCPServerStdio>;

  private constructor(folder: string, scratch: string, commands: { draw: string; serve: string }) {
    this.#folder = folder;
    this.#scratch = scratch;
    this.#commands = commands;
  }

  /** Returns undefined when Graphify is not installed. */
  static find(folder: string, scratch: string, path = process.env.PATH ?? ""): Graph | undefined {
    const draw = Bun.which("graphify", { PATH: path, cwd: scratch });
    const serve = Bun.which("graphify-mcp", { PATH: path, cwd: scratch });
    return draw && serve ? new Graph(folder, scratch, { draw, serve }) : undefined;
  }

  tools(say: Say): AgentTool[] {
    const ask = async (call: string, name: string, tool: string, input: Record<string, unknown>) => say(await this.#ask(tool, input), name, call);
    const warning = "Find the use of a vulnerable package with search_files first: an empty answer here proves nothing.";
    return [
      own(
        "graph_callers",
        `Show the code that leads to a function, class or file, directly or through other code. ${warning}`,
        z.object({ name: symbol, depth: z.int().min(1).max(5).default(2).describe("How many steps back.") }),
        ({ name, depth }, call) => ask(call, "graph_callers", "affected", { target: name, depth }),
      ),
      own("graph_neighbors", `Show what a function, class or file uses, and what uses it. ${warning}`, z.object({ name: symbol }), ({ name }, call) =>
        ask(call, "graph_neighbors", "get_neighbors", { label: name }),
      ),
      own("graph_path", `Show how one part of the code leads to another. ${warning}`, z.object({ from: symbol, to: symbol }), ({ from, to }, call) =>
        ask(call, "graph_path", "shortest_path", { source: from, target: to }),
      ),
    ];
  }

  async close(): Promise<void> {
    await this.#server?.then((server) => server.close()).catch(() => {});
  }

  /** Never sends project_path, with which Graphify would read any other graph. */
  async #ask(tool: string, input: Record<string, unknown>): Promise<string> {
    try {
      this.#server ??= this.#draw(); // only when somebody asks, and only once
      const content = await (await this.#server).callTool(tool, input);
      const lines = content.flatMap((part) => (part.type === "text" ? String(part.text).split("\n") : []));
      // Comments are linked to the code below them. Whoever wants to read them can
      // open the file.
      return `${lines.filter((line) => !line.includes("[rationale_for]")).join("\n")}\n\n${caution}`;
    } catch (error) {
      console.error(`graph: ${reason(error)}`);
      return `${failed}there is no map of this project; use search_files`;
    }
  }

  async #draw(): Promise<MCPServerStdio> {
    const env = {
      PATH: process.env.PATH ?? "",
      HOME: process.env.HOME ?? "",
      GRAPHIFY_BACKEND: "none", // no language model
      GRAPHIFY_QUERY_LOG_DISABLE: "1",
    };
    const drawing = Bun.spawn([this.#commands.draw, "extract", this.#folder, "--code-only", "--out", this.#scratch], {
      cwd: this.#scratch,
      env,
      stdin: "ignore",
      stdout: "ignore",
      stderr: "ignore",
      timeout: drawingTime,
      killSignal: "SIGKILL",
    });
    if ((await drawing.exited) !== 0) throw new Error("Graphify could not read the project");
    const server = new MCPServerStdio({
      name: "graphify",
      command: this.#commands.serve,
      args: [join(this.#scratch, "graphify-out", "graph.json")],
      cwd: this.#scratch,
      env,
      clientSessionTimeoutSeconds: answerTime,
    });
    await server.connect();
    return server;
  }
}
