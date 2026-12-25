import { type AgentInputItem, type Model, type ModelRequest, type ModelResponse, type StreamEvent, Usage } from "@openai/agents";
import type { Link, Message, Origin, ToolSpec } from "./protocol.ts";

interface Call {
  id?: string;
  function?: { name?: string; arguments?: unknown };
}

/**
 * The model of one agent. Mendwire sends the requests, because only it has the
 * key and knows what is left of the money.
 *
 * The SDK leaves out fields it does not know, such as the signed notes of some
 * models, which then refuse to go on. So this class keeps every answer as it
 * came, and gives the SDK only what it needs to run the tools.
 */
export class Talk implements Model {
  /** The names of the tools that the last answer uses. */
  calls: string[] = [];
  /** Who gave the agent what it works on now. */
  from?: Origin;
  readonly #link: Link;
  readonly #agent: string;
  readonly #answers: Message[] = [];
  /** The model's own ID for each call. Some models use one twice. */
  readonly #ids = new Map<string, string>();

  constructor(link: Link, agent: string) {
    this.#link = link;
    this.#agent = agent;
  }

  async getResponse(request: ModelRequest): Promise<ModelResponse> {
    const messages = this.#messages(request);
    const tools = this.#answers.length === 0 ? specs(request) : undefined;
    const reply = await this.#link.ask({ type: "model", agent: this.#agent, messages, tools, from: this.from });
    if (reply.message === undefined) throw new Error(reply.error ?? "Mendwire sent no answer");
    this.#answers.push(reply.message);
    return { usage: new Usage(), output: this.#items(reply.message) };
  }

  async *getStreamedResponse(): AsyncIterable<StreamEvent> {
    throw new Error("a team does not stream");
  }

  /** Turns the SDK's items back into the conversation as the model knows it. */
  #messages(request: ModelRequest): Message[] {
    const messages: Message[] = [{ role: "system", content: request.systemInstructions ?? "" }];
    const input: AgentInputItem[] = typeof request.input === "string" ? [{ role: "user", content: request.input }] : request.input;
    let shown = -1;
    let outputs: Message[] = [];
    const flush = () => {
      messages.push(...outputs.filter(Boolean)); // in the order of the calls
      outputs = [];
    };
    for (const item of input) {
      if (item.type === "function_call_result") {
        const place = Number(item.callId.split(".")[1]);
        outputs[place] = { role: "tool", tool_call_id: this.#ids.get(item.callId) ?? "", content: plain(item.output) };
        continue;
      }
      const turn = item.providerData?.turn as number | undefined;
      if (turn !== undefined && turn === shown) continue; // another part of the same answer
      flush();
      if (turn !== undefined) {
        shown = turn;
        messages.push(this.#answers[turn]!);
      } else if ("content" in item) {
        messages.push({ role: "user", content: plain(item.content) });
      }
    }
    flush();
    return messages;
  }

  /** Reads what the SDK has to know from an answer. */
  #items(message: Message): ModelResponse["output"] {
    const turn = this.#answers.length - 1;
    const calls = (Array.isArray(message.tool_calls) ? message.tool_calls : []) as Call[];
    this.calls = calls.map((call) => call.function?.name ?? "");
    if (calls.length === 0) {
      const text = plain(message.content).trim();
      return [{ type: "message", role: "assistant", status: "completed", content: [{ type: "output_text", text }], providerData: { turn } }];
    }
    return calls.map((call, place) => {
      const callId = `${turn}.${place}`;
      this.#ids.set(callId, call.id ?? "");
      const input = call.function?.arguments;
      return {
        type: "function_call",
        callId,
        name: call.function?.name ?? "",
        arguments: (typeof input === "string" ? input.trim() : JSON.stringify(input ?? {})) || "{}",
        status: "completed",
        providerData: { turn },
      };
    });
  }
}

function specs(request: ModelRequest): ToolSpec[] {
  return request.tools.flatMap((tool) =>
    tool.type === "function" ? [{ name: tool.name, description: tool.description, parameters: tool.parameters }] : [],
  );
}

/** Returns the text of a content that may come in parts. */
function plain(content: unknown): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) return content.map(plain).join("");
  const text = (content as { text?: unknown } | null | undefined)?.text;
  return typeof text === "string" ? text : "";
}
