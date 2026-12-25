// Serves the built page with invented data, for work on the page and for pictures
// of it: `bun run sample`. Nothing here comes from a real project.

import { resolve } from "node:path";

import type { AccessItem, Activity, Agent, Answer, Blocker, DayUsage, Hub, LogLine, Place, Run, Total, Update, Weakness, Work } from "./lib/types";

const now = Date.now();
const before = (minutes: number) => new Date(now - minutes * 60_000).toISOString();
const total = (turns: number, input: number, cached: number, output: number, cost_usd: number): Total => ({ turns, usage: { input, cached, output }, cost_usd });
const none = total(0, 0, 0, 0, 0);

const strong = "gateway/example-large";
const small = "gateway/example-small";
const local = "local/example-coder";

function work(values: Partial<Work> & Pick<Work, "work" | "kind" | "model" | "started">): Work {
  return { runs: "agent", budget_usd: 1, state: "finished", total: none, agents: [], maps: { answers: 0, failed: 0, characters: 0 }, ...values };
}

const agent = (name: string, sum: Total, tools: number, seen: number, last?: string): Agent => ({ name, total: sum, tools, seen: before(seen), last });

function run(id: string, command: string, started: number, minutes: number, values: Partial<Run> = {}): Run {
  return {
    id, start: { command, version: "0.4.0" }, state: "finished", started: before(started), ended: before(started - minutes), total: none,
    works: [], repositories: [], answers: [], updates: [], pulls: [], warnings: 0, ...values,
  };
}

const answers: Answer[] = [
  { repository: "acme/shop", vulnerability: "GHSA-0000-aaaa-1111", package: "tiny-router", versions: ["2.1.0"], verdict: "affected", reach: "easy", priority: "critical", reason: "The shop gives the path of each request to match(), without a limit on its length.", proof: ["src/server.ts:41: const route = match(request.url)"] },
  { repository: "acme/billing", vulnerability: "GHSA-0000-bbbb-2222", package: "yaml-lite", versions: ["1.4.2"], verdict: "affected", reach: "hard", priority: "medium", reason: "Only the import of old invoices reads YAML, and only staff can start it.", proof: ["billing/import.py:88: data = yaml_lite.load(upload)"] },
  { repository: "acme/shop", vulnerability: "GHSA-0000-cccc-3333", package: "image-size", versions: ["0.9.0"], verdict: "not sure", reach: "unknown", priority: "medium", reason: "A plugin may call it, and the plugin is not in this repository." },
  { repository: "acme/web", vulnerability: "GHSA-0000-dddd-4444", package: "dev-reload", versions: ["3.0.1"], verdict: "not affected", priority: "low", reason: "It is only used while developing, and never starts in production.", proof: ["package.json:31: \"dev-reload\": \"3.0.1\""] },
];

const updates: Update[] = [
  { repository: "acme/shop", package: "tiny-router", ecosystem: "npm", from: "2.1.0", to: "2.1.4", status: "fixed", tests_before: "passed", tests_after: "passed", ready: true },
  { repository: "acme/billing", package: "yaml-lite", ecosystem: "PyPI", from: "1.4.2", to: "2.0.0", status: "fixed", tests_before: "passed", tests_after: "passed", ready: true, agent: true },
  { repository: "acme/web", package: "old-parser", ecosystem: "npm", from: "0.3.0", to: "1.0.0", status: "fixed", tests_before: "passed", tests_after: "failed", ready: true, agent: true, reason: "the update breaks the project's tests" },
];

const team = work({
  work: 1, kind: "triage-vulnerability", repository: "acme/shop", subject: "tiny-router", model: strong, runs: "team", state: "running", started: before(3.4), budget_usd: 1.5,
  total: total(31, 214_300, 151_200, 9_840, 0.62), maps: { answers: 14, failed: 1, characters: 18_400 },
  agents: [
    agent("lead", total(6, 38_100, 24_000, 2_310, 0.14), 4, 1.1, "graph_outline"),
    agent("investigate", total(15, 121_700, 92_400, 4_620, 0.31), 38, 0.05, "read_file"),
    agent("verify", total(7, 41_200, 28_300, 1_960, 0.12), 12, 0.6, "search"),
    agent("judge", total(3, 13_300, 6_500, 950, 0.05), 0, 2.2),
  ],
});

const workflow: Place = { repository: "acme/security", url: "https://github.com/yezz123/mendwire" };

const runs: Run[] = [
  run("r1", "run", 6, 0, { state: "running", ended: undefined, works: [team], total: team.total, warnings: 1, repositories: [{ name: "acme/web", findings: 4, urgent: 1, updates: 1, waiting: 0, postponed: 0, seconds: 74 }] }),
  run("r2", "publish", 58, 1, { pulls: [{ repository: "acme/shop", package: "tiny-router", status: "created" }, { repository: "acme/billing", package: "yaml-lite", status: "created" }] }),
  run("r3", "run", 96, 21, {
    answers, updates, warnings: 2, total: total(118, 822_000, 604_000, 41_000, 2.31),
    repositories: [
      { name: "acme/shop", findings: 12, urgent: 2, updates: 1, waiting: 0, postponed: 1, seconds: 512, weaknesses: 3 },
      { name: "acme/billing", findings: 5, urgent: 1, updates: 1, waiting: 2, postponed: 0, seconds: 405 },
      { name: "acme/legacy", findings: 0, urgent: 0, updates: 0, waiting: 0, postponed: 0, seconds: 3, error: "the repository has no lockfile that Mendwire can read" },
    ],
    works: [
      work({ work: 1, kind: "repair-update", repository: "acme/web", subject: "old-parser", model: strong, state: "failed", started: before(84), ended: before(78), error: "the tests still fail after 3 attempts", budget_usd: 2, total: total(44, 390_000, 301_000, 21_000, 1.18), agents: [agent("agent", total(44, 390_000, 301_000, 21_000, 1.18), 71, 78, "run_tests")] }),
      work({ work: 2, kind: "repair-update", repository: "acme/billing", subject: "yaml-lite", model: strong, started: before(92), ended: before(85), budget_usd: 2, total: total(26, 201_000, 148_000, 11_000, 0.66), agents: [agent("agent", total(26, 201_000, 148_000, 11_000, 0.66), 40, 85, "run_tests")] }),
      work({ work: 3, kind: "triage-vulnerability", repository: "acme/billing", subject: "yaml-lite", model: small, started: before(95), ended: before(93), total: total(12, 61_000, 40_000, 2_900, 0.08), agents: [agent("agent", total(12, 61_000, 40_000, 2_900, 0.08), 19, 93, "read_file")], maps: { answers: 6, failed: 0, characters: 7_100 } }),
    ],
  }),
  run("r4", "check", 320, 0.4, { start: { command: "check", version: "0.4.0", project: "acme-web" }, repositories: [{ name: "acme-web", findings: 4, urgent: 1, updates: 0, waiting: 0, postponed: 0, seconds: 22, weaknesses: 1 }] }),
  run("g1", "publish", 383, 1, { place: workflow, pulls: [{ repository: "acme/web", package: "old-parser", status: "created" }] }),
  run("g2", "run", 409, 25, {
    place: workflow, warnings: 1, total: total(39, 262_000, 188_000, 13_900, 0.74), answers: [answers[3]!],
    repositories: [{ name: "acme/web", findings: 4, urgent: 1, updates: 1, waiting: 0, postponed: 0, seconds: 611 }],
    works: [
      work({ work: 1, kind: "repair-update", repository: "acme/web", subject: "old-parser", model: strong, started: before(402), ended: before(391), budget_usd: 2, total: total(27, 204_000, 150_000, 11_200, 0.68), agents: [agent("agent", total(27, 204_000, 150_000, 11_200, 0.68), 44, 391, "run_tests")] }),
      work({ work: 2, kind: "triage-vulnerability", repository: "acme/web", subject: "dev-reload", model: small, started: before(408), ended: before(406), total: total(12, 58_000, 38_000, 2_700, 0.06), agents: [agent("agent", total(12, 58_000, 38_000, 2_700, 0.06), 17, 406, "read_file")] }),
    ],
  }),
  run("r5", "digest", 1_510, 0.2),
  run("r6", "eval", 2_960, 34, { state: "stopped", total: total(80, 410_000, 220_000, 20_000, 1.4) }),
];

const usage: DayUsage[] = Array.from({ length: 30 }, (_, index) => {
  const day = new Date(now - (29 - index) * 86_400_000);
  const name = `${day.getFullYear()}-${String(day.getMonth() + 1).padStart(2, "0")}-${String(day.getDate()).padStart(2, "0")}`;
  const busy = day.getDay() === 0 || day.getDay() === 6 ? 0.15 : 0.7 + 0.5 * Math.abs(Math.sin(index * 1.7));
  const row = (model: string, kind: string, cost: number, tokens: number, github?: boolean): DayUsage => ({
    day: name, model, kind, github, works: Math.ceil(busy * 6), total: total(Math.round(busy * 60), Math.round(tokens * busy), Math.round(tokens * busy * 0.68), Math.round(tokens * busy * 0.05), cost * busy),
  });
  return [row(strong, "repair-update", 1.9, 620_000), row(small, "triage-vulnerability", 0.6, 910_000), row(strong, "repair-update", 0.7, 210_000, true), ...(index > 17 ? [row(local, "triage-vulnerability", 0, 480_000)] : [])];
}).flat();

const weaknesses: Weakness[] = [
  { repository: "acme/shop", tool: "gitleaks", rule: "generic-api-key", title: "looks like a secret: generic api key", file: "config/settings.py", line: 12, severity: "critical", run: "r3", seen: before(96) },
  { repository: "acme/shop", tool: "gitleaks", rule: "private-key", title: "looks like a secret: private key", file: "deploy/old.pem", line: 1, severity: "critical", commit: "3f1c2ab90d7e4c55b1a6f0e2d8c94b7a61e0f3d2", run: "r3", seen: before(96) },
  { repository: "acme-web", folder: "~/work/acme-web", tool: "zizmor", rule: "template-injection", title: "code injection via template expansion", file: ".github/workflows/release.yml", line: 24, severity: "high", url: "https://docs.zizmor.sh/audits/#template-injection", run: "r4", seen: before(320) },
  { repository: "acme/shop", tool: "trivy", rule: "AWS-0107", title: "Security groups should not allow unrestricted ingress to SSH or RDP from any IP address", file: "infra/network.tf", line: 31, severity: "medium", url: "https://avd.aquasec.com/misconfig/aws-0107", run: "r3", seen: before(96) },
];

const activity: Activity = { version: "0.4.0", runs, usage, weaknesses, more_weaknesses: false };

const link = "https://github.com/yezz123/mendwire";
const hub: Hub = {
  checked: before(0.3), repositories: 4, problems: [],
  pulls: [
    { repository: "acme/shop", number: 412, title: "Update tiny-router to 2.1.4", url: link, draft: false, checks: "passed", created: before(57) },
    { repository: "acme/billing", number: 87, title: "Update yaml-lite to 2.0.0", url: link, draft: false, checks: "running", created: before(57) },
    { repository: "acme/web", number: 233, title: "Update old-parser to 1.0.0", url: link, draft: true, checks: "failed", created: before(4_100) },
  ],
  workflows: [
    { repository: "acme/security", name: "Mendwire", title: "Daily check", event: "schedule", state: "passed", url: link, started: before(410), ended: before(382) },
    { repository: "acme/security", name: "Weekly report", title: "Weekly report", event: "schedule", state: "passed", url: link, started: before(5_200), ended: before(5_198) },
  ],
  issues: [
    { repository: "acme/security", number: 19, title: "tiny-router: GHSA-0000-aaaa-1111 affects acme/shop", url: link, created: before(1_800) },
    { repository: "acme/security", number: 17, title: "yaml-lite: GHSA-0000-bbbb-2222 affects acme/billing", url: link, created: before(4_400) },
  ],
};

const access: AccessItem[] = [
  { group: "GitHub", name: "gh", state: "ready", text: "logged in as acme-dev" },
  { group: "GitHub", name: "GitHub App for acme", state: "optional", text: "there is none", fix: "Create one here, or with `mendwire access create-app`" },
  { group: "Repositories", name: "acme/shop", state: "ready", text: "pull requests come from the login of gh" },
  { group: "Repositories", name: "acme/billing", state: "ready", text: "pull requests come from the login of gh" },
  { group: "Repositories", name: "acme/legacy", state: "missing", text: "acme-dev cannot write to it", fix: "Ask an owner of acme for the right to push", link },
  { group: "Models", name: "EXAMPLE_API_KEY", state: "ready", text: "set, for triage and repairs" },
  { group: "Programs", name: "git", state: "ready", text: "installed" },
  { group: "Programs", name: "docker", state: "ready", text: "running" },
  { group: "Programs", name: "graphify", state: "optional", text: "not installed, and only needed for the map of the code" },
];

const blockers: Blocker[] = [
  { kind: "access", stops: true, title: "acme/legacy", text: "acme-dev cannot write to it", fix: "Ask an owner of acme for the right to push", link },
  { kind: "files", stops: false, title: "acme/shop", text: "2 serious problems in the project's own files", fix: "Revoke each secret where it was made. The page Triage says where they are", run: "r3", since: before(96) },
  { kind: "files", stops: false, title: "acme-web", text: "1 serious problem in the project's own files", fix: "Look at them on the page Triage", run: "r4", since: before(320) },
  { kind: "update", stops: false, title: "acme/web: old-parser 1.0.0", text: "the update breaks the project's tests", fix: "Make this update by hand, or let the agent repair it", run: "r3", since: before(75) },
  { kind: "triage", stops: false, title: "acme/billing", text: "2 questions without an answer", fix: "The next run asks again. If they stay, raise triage.max_budget_usd", run: "r3", since: before(75) },
  { kind: "pull request", stops: false, title: "acme/web#233", text: "Its checks fail: Update old-parser to 1.0.0", fix: "Read the log of the checks", link, since: before(4_100) },
];

const line = (run: string, command: string, minutes: number, level: string, message: string, values: Record<string, string> = {}): LogLine => ({
  run, command, time: before(minutes), level, message, values: Object.entries(values).map(([name, text]) => ({ name, text })),
});
const logs: LogLine[] = [
  line("r1", "run", 0.4, "INFO", "asking about a vulnerability", { repository: "acme/shop", package: "tiny-router" }),
  line("r1", "run", 3.5, "WARN", "the map could not be drawn, so the agent reads the files", { repository: "acme/web" }),
  line("r1", "run", 5.9, "INFO", "checking a repository", { repository: "acme/web" }),
  line("r2", "publish", 57.2, "INFO", "opened a pull request", { repository: "acme/shop", package: "tiny-router" }),
  line("r2", "publish", 57.1, "INFO", "opened a pull request", { repository: "acme/billing", package: "yaml-lite" }),
  line("r3", "run", 78, "WARN", "the agent could not repair the update", { repository: "acme/web", package: "old-parser", attempts: "3" }),
  line("r3", "run", 95.8, "ERROR", "the repository has no lockfile that Mendwire can read", { repository: "acme/legacy" }),
  { ...line("g2", "run", 400, "WARN", "the tests take longer than before", { repository: "acme/web", minutes: "9" }), place: workflow },
];

const answer: Record<string, unknown> = { "/api/activity": activity, "/api/github": hub, "/api/access": access, "/api/blockers": blockers, "/api/logs": logs };

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: Number(process.env.PORT ?? 4171),
  async fetch(request) {
    const { pathname } = new URL(request.url);
    if (answer[pathname]) return Response.json(answer[pathname], { headers: { Etag: '"sample"' } });
    const name = pathname.endsWith("/") ? `${pathname}index.html` : pathname;
    const file = Bun.file(resolve(import.meta.dir, `out/.${name}`));
    return (await file.exists()) ? new Response(file) : new Response(Bun.file(resolve(import.meta.dir, "out/404.html")), { status: 404 });
  },
});
console.log(`The page with invented data is on ${server.url}`);
