import fix from "../roles/fix.md" with { type: "text" };
import graph from "../roles/graph.md" with { type: "text" };
import investigate from "../roles/investigate.md" with { type: "text" };
import judge from "../roles/judge.md" with { type: "text" };
import lead from "../roles/lead.md" with { type: "text" };
import member from "../roles/member.md" with { type: "text" };
import tools from "../roles/tools.md" with { type: "text" };
import verify from "../roles/verify.md" with { type: "text" };

export type Role = "investigate" | "judge" | "fix" | "verify";

interface Pattern {
  /** The instructions. */
  text: string;
  /** What the others read about it. */
  use: string;
  /** Whether it works by the rules of the job, and so has to know them. */
  rules: boolean;
}

/** Instructions that an agent can start from. Whoever creates it adds its own. */
export const patterns: Record<Role, Pattern> = {
  investigate: { text: investigate, use: "finds something out in the code and reports it with files and lines", rules: false },
  judge: { text: judge, use: "tries to prove a conclusion wrong", rules: true },
  fix: { text: fix, use: "makes one part of the change", rules: true },
  verify: { text: verify, use: "reads a finished change and reports mistakes in it", rules: true },
};

export const texts = { lead, member, tools, graph };

/** The patterns that fit a job. Only an agent that may change files can use the one for that. */
export function rolesFor(job: "question" | "change", mayChange: boolean): Role[] {
  if (job === "question") return ["investigate", "judge"];
  return mayChange ? ["investigate", "fix", "verify"] : ["investigate", "verify"];
}
