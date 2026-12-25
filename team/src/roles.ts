import fix from "../roles/fix.md" with { type: "text" };
import graph from "../roles/graph.md" with { type: "text" };
import investigate from "../roles/investigate.md" with { type: "text" };
import judge from "../roles/judge.md" with { type: "text" };
import lead from "../roles/lead.md" with { type: "text" };
import tools from "../roles/tools.md" with { type: "text" };
import verify from "../roles/verify.md" with { type: "text" };
import type { Kind } from "./protocol.ts";

export type Role = "investigate" | "judge" | "fix" | "verify";

interface Helper {
  /** The role's own instructions. */
  text: string;
  /** What the others read about it. */
  use: string;
  /** Whether it works by the rules of the job, and so has to know them. */
  rules: boolean;
  /** The facts about the project that help it. */
  kinds: Kind[];
}

export const helpers: Record<Role, Helper> = {
  investigate: { text: investigate, use: "finds something out in the code and reports it with files and lines", rules: false, kinds: ["entry", "data"] },
  judge: { text: judge, use: "tries to prove a conclusion wrong", rules: true, kinds: ["entry", "data", "decision"] },
  fix: { text: fix, use: "makes one part of the change", rules: true, kinds: ["style", "test", "decision"] },
  verify: { text: verify, use: "reads a finished change and reports mistakes in it", rules: true, kinds: ["style", "test"] },
};

export const texts = { lead, tools, graph };

/** The helpers that a job needs: one kind answers questions, the other changes code. */
export function rolesFor(changes: boolean): Role[] {
  return changes ? ["investigate", "fix", "verify"] : ["investigate", "judge"];
}
