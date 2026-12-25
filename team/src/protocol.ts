// The lines that Mendwire and this program send each other. README.md explains
// them. Every line is one JSON object.

/** Changes when an older program would not understand Mendwire. */
export const version = 6;

/** One entry of a conversation in OpenAI's chat format. */
export type Message = Record<string, unknown>;

export interface ToolSpec {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
}

/** What a fact of an agent can be about. */
export const kinds = ["entry", "data", "style", "test"] as const;
/**
 * What any fact can be about. It decides which agents get the fact. Only Mendwire
 * states a decision, which is about a pull request that a person closed.
 */
export const allKinds = [...kinds, "decision"] as const;
export type Kind = (typeof allKinds)[number];

/** Something that is known about the project from before. */
export interface Fact {
  kind: Kind;
  text: string;
  /** The line that shows it, which is there today. A decision has none. */
  file?: string;
  line?: number;
  /** The address of the pull request behind a decision. */
  link?: string;
}

/** The first line, which says what to do. */
export interface Start {
  version: number;
  /** The instructions for the job. */
  skill: string;
  task: string;
  /** Tools for the project's files, and one that reads guides. Mendwire carries them out. */
  tools: ToolSpec[];
  /** The names of those tools that change files. */
  changes: string[];
  /** Hands in the answer. Without it, the lead's last message is the answer. */
  submit?: ToolSpec;
  /** How many agents the team can create, and how many levels of them. 0 is no limit. */
  helpers: number;
  depth: number;
  /** What is known about the project. Without a list, the team has no memory. */
  facts?: Fact[];
  /** The folder with the project's code. Without it, there is no graph. */
  graph?: string;
  /** A folder that Mendwire deletes after the work. */
  scratch: string;
}

/** The use of a tool with which one agent gave work to another. */
export interface Origin {
  agent: string;
  call: string;
}

/**
 * A call is the use of a tool that a request is for: the number of the agent's turn
 * and the place in it, such as "2.0". Mendwire needs it, and the origin, only to show a
 * person what the agents did.
 */
export type Request =
  | { type: "model"; agent: string; messages: Message[]; tools?: ToolSpec[]; from?: Origin }
  | { type: "tool"; agent: string; name: string; arguments: string; call: string }
  | { type: "output"; agent: string; text: string; tool?: string; call: string }
  | ({ type: "remember"; quote: string; call: string } & Fact)
  | { type: "finish"; arguments?: string; text?: string; call?: string };

export interface Reply {
  id: number;
  message?: Message;
  output?: string;
  error?: string;
}

/** A fact as Mendwire keeps it. */
export interface StoredFact extends Fact {
  /** Stands for the line of code that shows it, which nobody keeps. */
  proof?: string;
  /** The day on which an agent stated it or a person decided it, such as 2026-12-24. */
  learned: string;
}

/** The only line that Mendwire sends when it starts this program with the argument "memory". */
export interface StoreRequest {
  version: number;
  action: "pull" | "push" | "share";
  /** The address of the database, with its user and password. Nobody may ever see it. */
  address: string;
  /** The certificate of the server's own authority, when no public one signed for it. */
  ca?: string;
  /**
   * How many facts about one repository a push can add, how many are kept, and for
   * how many days. Decisions come on top. The whole work has this many seconds.
   */
  limits: { added: number; kept: number; days: number; seconds: number };
  /**
   * The facts are only there for a push, the oldest first. When it is decided, they
   * hold all decisions about the repository. Otherwise nobody knows them, and those in
   * the database stay.
   */
  repositories: { name: string; facts?: StoredFact[]; decided?: boolean }[];
  scratch: string;
}

/** What a push did with the facts about one repository. */
export interface Pushed {
  name: string;
  added: number;
  /** How many of those took the place of an older fact that says the same. */
  replaced: number;
  known: number;
  /** New ones over the limit of a push. */
  dropped: number;
  /** The oldest facts, which had to make room, and the decisions that are no longer true. */
  removed: number;
}

/** A fact that several repositories have in common, as far as likeness can tell. */
export interface Shared {
  kind: Kind;
  /** The one of a repository. Those of the others are alike. */
  text: string;
  repositories: string[];
}

/** The only line that this program answers. */
export interface StoreAnswer {
  pulled?: { name: string; facts: StoredFact[] }[];
  /** Those that are done, in the order of the request. */
  pushed?: Pushed[];
  /** How many facts of all repositories were too old, and are deleted. */
  expired?: number;
  /** Why the push ended before all repositories were done. */
  problem?: string;
  /** For people. Nothing in the database changes because of it. */
  shared?: Shared[];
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
