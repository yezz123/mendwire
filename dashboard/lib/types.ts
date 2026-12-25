// What `mendwire dashboard` answers. The Go types are in internal/dashboard,
// internal/journal and internal/access. When a field changes its meaning, raise
// Protocol there and in lib/protocol.json.

export type State = "running" | "finished" | "failed" | "stopped";

export type Usage = { input: number; cached: number; output: number };
/** The cost is unknown when a model has no price. Then the work cost more than cost_usd. */
export type Total = { turns: number; usage: Usage; cost_usd: number; unknown?: boolean };

/** The run of a workflow on GitHub. What ran on this computer has no place. */
export type Place = { repository: string; url: string };

export type Agent = { name: string; total: Total; tools: number; last?: string; seen: string };

export type Work = {
  work: number;
  kind: string;
  repository?: string;
  subject?: string;
  model: string;
  runs: string; // "agent", "team" or "claude"
  budget_usd: number;
  state: State;
  started: string;
  ended?: string;
  error?: string;
  total: Total;
  agents: Agent[] | null;
  maps: { answers: number; failed: number; characters: number };
};

export type Repository = {
  name: string;
  commit?: string;
  findings: number;
  urgent: number;
  updates: number;
  waiting: number;
  postponed: number;
  seconds: number;
  error?: string;
  problems?: string[];
  weaknesses?: number;
};

/** A problem in a project's own files, such as a secret. It never says what the secret is. */
export type Weakness = {
  repository: string;
  folder?: string;
  tool: string;
  rule: string;
  title: string;
  file: string;
  line?: number;
  severity: string;
  url?: string;
  commit?: string;
  run: string;
  seen: string;
  place?: Place;
};

export type Answer = {
  repository?: string;
  vulnerability: string;
  package: string;
  ecosystem?: string;
  versions?: string[];
  verdict: string;
  reach?: string;
  priority: string;
  reason?: string;
  proof?: string[];
};

export type Update = {
  repository: string;
  package: string;
  ecosystem?: string;
  from?: string;
  to?: string;
  vulnerabilities?: string[];
  status: string;
  tests_before?: string;
  tests_after?: string;
  ready: boolean;
  agent?: boolean;
  reason?: string;
};

export type Published = { repository: string; package: string; status: string; url?: string; reason?: string; checks_fail?: boolean };

export type Run = {
  id: string;
  start: { command: string; version: string; project?: string };
  state: State;
  started: string;
  ended?: string;
  error?: string;
  total: Total;
  works: Work[] | null;
  repositories: Repository[] | null;
  answers: Answer[] | null;
  updates: Update[] | null;
  pulls: Published[] | null;
  warnings: number;
  /** A part of the journal is missing, because it was too long or cannot be true. */
  cut?: boolean;
  place?: Place;
};

export type DayUsage = { day: string; model: string; kind: string; github?: boolean; works: number; total: Total };
export type Activity = {
  version: string;
  runs: Run[];
  usage: DayUsage[];
  weaknesses: Weakness[];
  more_weaknesses: boolean;
  /** Which runs on GitHub are not here, and why. */
  missing?: string[];
};

export type Checks = "passed" | "failed" | "running" | "none";
export type Pull = { repository: string; number: number; title: string; url: string; draft: boolean; checks: Checks; created: string };
export type Workflow = { repository: string; name: string; title: string; event: string; state: Checks; url: string; started: string; ended?: string };
export type Issue = { repository: string; number: number; title: string; url: string; created: string };
export type Hub = { checked: string; repositories: number; pulls: Pull[]; workflows: Workflow[]; issues: Issue[]; problems: string[] };

export type AccessState = "ready" | "optional" | "missing" | "broken";
export type AccessItem = { group: string; name: string; state: AccessState; text: string; fix?: string; link?: string };

export type Blocker = { kind: string; stops: boolean; title: string; text: string; fix?: string; link?: string; run?: string; since?: string };

export type LogLine = { run: string; command: string; place?: Place; time: string; level: string; message: string; values?: { name: string; text: string }[] };
