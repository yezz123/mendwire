// The lines that Mendwire and this program send each other. README.md explains
// them. Every line is one JSON object.

/** Changes when an older program would not understand Mendwire. */
export const version = 3;

/** One entry of a conversation in OpenAI's chat format. */
export type Message = Record<string, unknown>;

export interface ToolSpec {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
}

/** What a fact can be about. It decides which agents get the fact. */
export const kinds = ["entry", "data", "style", "test"] as const;
export type Kind = (typeof kinds)[number];

/** Something that an earlier team learned about the project. Its line is there today. */
export interface Fact {
  kind: Kind;
  text: string;
  file: string;
  line: number;
}

/** The first line, which says what to do. */
export interface Start {
  version: number;
  /** The instructions for the job. */
  skill: string;
  task: string;
  /** Tools for the project's files. Mendwire carries them out. */
  tools: ToolSpec[];
  /** The names of those tools that change files. */
  changes: string[];
  /** Hands in the answer. Without it, the lead's last message is the answer. */
  submit?: ToolSpec;
  helpers: number;
  depth: number;
  /** What is known about the project. Without a list, the team has no memory. */
  facts?: Fact[];
  /** The folder with the project's code. Without it, there is no graph. */
  graph?: string;
  /** A folder that Mendwire deletes after the work. */
  scratch: string;
}

export type Request =
  | { type: "model"; agent: string; messages: Message[]; tools?: ToolSpec[] }
  | { type: "tool"; agent: string; name: string; arguments: string }
  | { type: "output"; agent: string; text: string; tool?: string }
  | ({ type: "remember"; quote: string } & Fact)
  | { type: "finish"; arguments?: string; text?: string };

export interface Reply {
  id: number;
  message?: Message;
  output?: string;
  error?: string;
}

/** A way to ask Mendwire. Tests put their own in its place. */
export interface Link {
  ask(request: Request): Promise<Reply>;
}

/** Sends requests and finds out which reply belongs to which. */
export class Connection implements Link {
  #last = 0;
  readonly #waiting = new Map<number, (reply: Reply) => void>();
  readonly #write: (line: string) => void;

  constructor(write: (line: string) => void) {
    this.#write = write;
  }

  ask(request: Request): Promise<Reply> {
    const id = ++this.#last;
    return new Promise((resolve) => {
      this.#waiting.set(id, resolve);
      this.#write(`${JSON.stringify({ id, ...request })}\n`);
    });
  }

  receive(line: string): void {
    const reply = JSON.parse(line) as Reply;
    this.#waiting.get(reply.id)?.(reply);
    this.#waiting.delete(reply.id);
  }
}

/** Splits a stream at its line breaks, and only there. */
export async function* lines(stream: AsyncIterable<Uint8Array>): AsyncGenerator<string> {
  const decoder = new TextDecoder();
  let parts: string[] = [];
  for await (const chunk of stream) {
    const [first = "", ...more] = decoder.decode(chunk, { stream: true }).split("\n");
    parts.push(first);
    for (const part of more) {
      yield parts.join("");
      parts = [part];
    }
  }
  const rest = parts.join("");
  if (rest !== "") yield rest;
}
