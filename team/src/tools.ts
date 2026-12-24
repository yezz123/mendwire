import { type FunctionTool, tool } from "@openai/agents";
import { z } from "zod";
import type { ToolSpec } from "./protocol.ts";

export type AgentTool = FunctionTool<any, any, any>;

/** Starts every output that says what went wrong, as in Mendwire itself. */
export const failed = "error: ";

/** Says in one line what went wrong. */
export function reason(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).replaceAll("\n", " ");
}

/** A tool whose arguments go on as the model wrote them. */
export function passing(spec: ToolSpec, run: (input: string) => Promise<string>): AgentTool {
  const base = tool({
    name: spec.name,
    description: spec.description,
    strict: false,
    parameters: { type: "object", properties: {}, required: [], additionalProperties: true },
    execute: async () => "",
  });
  return { ...base, parameters: spec.parameters as AgentTool["parameters"], invoke: async (_context, input) => run(input) };
}

/** A tool of this program. The model hears about arguments that do not fit. */
export function own<T extends z.ZodType>(name: string, description: string, form: T, run: (input: z.infer<T>) => Promise<string>): AgentTool {
  const { $schema: _, ...parameters } = z.toJSONSchema(form);
  return passing({ name, description, parameters }, async (input) => {
    const read = form.safeParse(JSON.parse(input));
    return read.success ? run(read.data) : failed + z.prettifyError(read.error);
  });
}
