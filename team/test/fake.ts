import { type Link, type Message, type Reply, type Request, type Start, type ToolSpec, version } from "../src/protocol.ts";

const spec = (name: string): ToolSpec => ({ name, description: name, parameters: { type: "object", properties: { path: { type: "string" } } } });

/** A job that asks a question, or with changes one that changes code. */
export function start(changes: Partial<Start> = {}): Start {
  return {
    version,
    skill: "# The skill",
    task: "# The task\n\n{}\n",
    tools: [spec("search_files"), spec("read_file")],
    changes: [],
    submit: spec("submit_answer"),
    helpers: 0,
    depth: 0,
    scratch: "/nowhere",
    ...changes,
  };
}

export const repair = { tools: [spec("read_file"), spec("edit_file")], changes: ["edit_file"], submit: undefined };

export const says = (text: string): Message => ({ role: "assistant", content: text });

let calls = 0;

/** An answer that uses tools: pairs of a name and arguments. */
export function uses(...tools: [string, unknown][]): Message {
  return {
    role: "assistant",
    content: null,
    tool_calls: tools.map(([name, input]) => ({ id: `call-${++calls}`, type: "function", function: { name, arguments: JSON.stringify(input) } })),
  };
}

/** Creates an agent. The number after its name counts all agents of the team. */
export const creates = (name: string, request: string, more: Record<string, unknown> = {}): [string, unknown] => [
  "create_agent",
  { name, why: `The lead needs ${name}.`, instructions: `You are ${name}.`, request, ...more },
];
export const asks = (name: string, request: string): [string, unknown] => ["ask_agent", { name, request }];
export const submits: [string, unknown] = ["submit_answer", { answers: [] }];

type Model = Extract<Request, { type: "model" }>;

/** Plays Mendwire. Every agent has a script: its answers, or a way to find them. */
export class Mendwire implements Link {
  readonly requests: Request[] = [];
  /** How many agents waited for the model at the same time. */
  most = 0;
  #running = 0;
  readonly #scripts: Record<string, Message[] | string>;
  readonly #finish: (string | undefined)[];

  /**
   * A script that is a text is the error of the agent's first request. The texts in
   * finish are what the lead hears when it wants to finish, one after the other.
   */
  constructor(scripts: Record<string, Message[] | string>, finish: string[] = []) {
    this.#scripts = scripts;
    this.#finish = finish;
  }

  async ask(request: Request): Promise<Reply> {
    this.requests.push(structuredClone(request));
    switch (request.type) {
      case "model": {
        this.most = Math.max(this.most, ++this.#running);
        await Bun.sleep(5);
        this.#running--;
        const script = this.#scripts[request.agent];
        if (typeof script === "string") return { id: 0, error: script };
        const message = script?.shift();
        return message ? { id: 0, message } : { id: 0, error: `${request.agent} has nothing to say` };
      }
      case "tool":
        return { id: 0, output: `${request.name} of ${request.agent}: ${request.arguments}` };
      case "output":
        return { id: 0, output: request.text.includes("too long") ? "error: there is no room left for this" : `[checked] ${request.text}` };
      case "finish": {
        const error = this.#finish.shift();
        return error ? { id: 0, error } : { id: 0 };
      }
      case "remember":
        return request.quote === "gone()" ? { id: 0, error: `error: ${request.file} has no line with this quote` } : { id: 0, output: `noted, with line ${request.line}` };
    }
  }

  /** The requests to the model that an agent sent. */
  of(agent: string): Model[] {
    return this.requests.filter((request): request is Model => request.type === "model" && request.agent === agent);
  }

  /** The names of the tools that an agent has. */
  tools(agent: string): string[] {
    return (this.of(agent)[0]?.tools ?? []).map((tool) => tool.name);
  }

  /** What an agent sees at the end. */
  last(agent: string): Message[] {
    return this.of(agent).at(-1)?.messages ?? [];
  }
}
