import type { Activity, Answer, DayUsage, Run, Total, Work } from "./types";

export const nothing = (): Total => ({ turns: 0, usage: { input: 0, cached: 0, output: 0 }, cost_usd: 0 });

export function add(sum: Total, more: Total): Total {
  sum.turns += more.turns;
  sum.usage.input += more.usage.input;
  sum.usage.cached += more.usage.cached;
  sum.usage.output += more.usage.output;
  sum.cost_usd += more.cost_usd;
  if (more.unknown) sum.unknown = true;
  return sum;
}

export const tokens = (total: Total) => total.usage.input + total.usage.output;

export const sum = (rows: { total: Total }[]) => rows.reduce((all, row) => add(all, row.total), nothing());

/** The days until today, as the server names them. */
export function lastDays(number: number, now: number): string[] {
  const today = new Date(now);
  return Array.from({ length: number }, (_, index) => {
    const day = new Date(today.getFullYear(), today.getMonth(), today.getDate() - (number - 1 - index));
    const two = (value: number) => String(value).padStart(2, "0");
    return `${day.getFullYear()}-${two(day.getMonth() + 1)}-${two(day.getDate())}`;
  });
}

export function between(usage: DayUsage[], days: string[]): DayUsage[] {
  const first = days[0] ?? "";
  const last = days.at(-1) ?? "";
  return usage.filter((row) => row.day >= first && row.day <= last);
}

export type Where = "all" | "here" | "github";
export const ranAt = (usage: DayUsage[], where: Where) => (where === "all" ? usage : usage.filter((row) => Boolean(row.github) === (where === "github")));

export function groupBy<K extends "model" | "kind" | "day">(usage: DayUsage[], key: K) {
  const groups = new Map<string, { name: string; works: number; total: Total }>();
  for (const row of usage) {
    const group = groups.get(row[key]) ?? { name: row[key], works: 0, total: nothing() };
    group.works += row.works;
    add(group.total, row.total);
    groups.set(row[key], group);
  }
  return [...groups.values()];
}

export const colors = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)", "var(--chart-4)", "var(--chart-5)"];
export const others = "Other models";

/**
 * Gives each model a color that stays when the range changes. The order is the one
 * in which the models came, and all after the fifth share one color.
 */
export function modelColors(usage: DayUsage[]): Map<string, string> {
  const found = new Map<string, string>();
  for (const { model } of usage) {
    if (!found.has(model)) found.set(model, colors[found.size] ?? "var(--chart-rest)");
  }
  return found;
}

export type Measure = "cost" | "tokens";
export const measured = (total: Total, by: Measure) => (by === "cost" ? total.cost_usd : tokens(total));

/** One row for each day, with a column for each model. */
export function byDay(usage: DayUsage[], days: string[], models: string[], by: Measure) {
  const named = new Set(models);
  const rows = new Map(days.map((day) => [day, { day, values: {} as Record<string, number>, total: 0 }]));
  for (const row of usage) {
    const target = rows.get(row.day);
    if (!target) continue;
    const name = named.has(row.model) ? row.model : others;
    const value = measured(row.total, by);
    target.values[name] = (target.values[name] ?? 0) + value;
    target.total += value;
  }
  return [...rows.values()];
}

/** All work of the agents, what runs now first and then the newest. */
export function works(activity: Activity): (Work & { run: Run; key: string })[] {
  return activity.runs
    .flatMap((run) => (run.works ?? []).map((work) => ({ ...work, run, key: `${run.id}/${work.work}` })))
    .sort((a, b) => Number(b.state === "running") - Number(a.state === "running") || Date.parse(b.started) - Date.parse(a.started));
}

export const priorities = ["critical", "high", "medium", "low", "unknown"];
export const rank = (priority: string) => (priorities.includes(priority) ? priorities.indexOf(priority) : priorities.length);

/**
 * The last answer about each vulnerability of each project. The runs are the
 * newest first. An answer from a workflow does not replace one of this computer.
 */
export function answers(activity: Activity): (Answer & { run: Run; key: string })[] {
  const found = new Map<string, Answer & { run: Run; key: string }>();
  for (const run of activity.runs) {
    for (const answer of run.answers ?? []) {
      const key = [run.place?.repository, answer.repository || run.start.project, answer.package, answer.vulnerability, answer.versions?.join()].join("|");
      if (!found.has(key)) found.set(key, { ...answer, repository: answer.repository || run.start.project, run, key });
    }
  }
  return [...found.values()].sort((a, b) => rank(a.priority) - rank(b.priority));
}
