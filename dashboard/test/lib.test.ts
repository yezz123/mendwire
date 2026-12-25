import { describe, expect, test } from "bun:test";

import { ago, compact, cost, dayName, duration, kindName, modelName, money } from "../lib/format";
import type { Activity, Answer, DayUsage, Run, Total } from "../lib/types";
import { answers, between, byDay, colors, lastDays, modelColors, others, ranAt, sum, tokens, works } from "../lib/usage";

const total = (input: number, cost_usd: number): Total => ({ turns: 1, usage: { input, cached: 0, output: 0 }, cost_usd });
const row = (day: string, model: string, cost: number): DayUsage => ({ day, model, kind: "triage-vulnerability", works: 1, total: total(100, cost) });
const run = (values: Partial<Run>): Run => ({
  id: "r", start: { command: "run", version: "1" }, state: "finished", started: "2026-12-01T10:00:00Z", total: total(0, 0),
  works: null, repositories: null, answers: null, updates: null, pulls: null, warnings: 0, ...values,
});

describe("texts", () => {
  test("small amounts do not look like nothing", () => {
    expect(money(0)).toBe("$0.00");
    expect(money(0.0042)).toBe("$0.0042");
    expect(money(12.345)).toBe("$12.35");
    expect(cost({ cost_usd: 0 })).toBe("$0.00");
    expect(cost({ cost_usd: 0, unknown: true })).toBe("unknown");
    expect(cost({ cost_usd: 1.5, unknown: true })).toBe("$1.50+");
  });
  test("times", () => {
    expect(duration(4_200)).toBe("4 s");
    expect(duration(200_000)).toBe("3 min 20 s");
    expect(duration(5_400_000)).toBe("1 h 30 min");
    expect(duration(-5)).toBe("0 s");
    const now = Date.parse("2026-12-24T12:00:00Z");
    expect(ago("2026-12-24T11:59:50Z", now)).toBe("just now");
    expect(ago("2026-12-24T09:00:00Z", now)).toBe("3 h ago");
    expect(ago("2026-12-22T12:00:00Z", now)).toBe("2 days ago");
    expect(ago("2026-12-22T12:00:00Z", 0)).toBe("");
  });
  test("names", () => {
    expect(dayName("2026-12-01")).toBe("Dec 1");
    expect(modelName("gateway/maker/model-x")).toBe("model-x");
    expect(modelName("")).toBe("unknown model");
    expect(kindName("repair-update")).toBe("Repair");
    expect(kindName("second-look")).toBe("Second look");
    expect(kindName("doubt-code")).toBe("Second look");
    expect(kindName("plan-run")).toBe("Plan");
    expect(kindName("check-access")).toBe("Access checks");
    expect(kindName("something-new")).toBe("something-new");
    expect(compact(9_999)).toBe("9,999");
    expect(compact(1_250_000)).toBe("1.3M");
  });
});

describe("usage", () => {
  const usage = [row("2026-12-01", "a", 1), row("2026-12-02", "b", 2), row("2026-12-02", "a", 3)];

  test("days end today, also across a month", () => {
    expect(lastDays(3, new Date(2026, 11, 1, 9).getTime())).toEqual(["2026-11-29", "2026-11-30", "2026-12-01"]);
  });
  test("only the days that are asked for count", () => {
    expect(sum(between(usage, ["2026-12-02", "2026-12-03"])).cost_usd).toBe(5);
    expect(tokens(sum(usage))).toBe(300);
  });
  test("a workflow and this computer count together or apart", () => {
    const both = [...usage, { ...row("2026-12-02", "a", 10), github: true }];
    expect((["all", "here", "github"] as const).map((where) => sum(ranAt(both, where)).cost_usd)).toEqual([16, 6, 10]);
  });
  test("a day without work stays in the chart", () => {
    const rows = byDay(usage, ["2026-12-01", "2026-12-02", "2026-12-03"], ["a"], "cost");
    expect(rows.map((one) => one.total)).toEqual([1, 5, 0]);
    expect(rows[1]?.values).toEqual({ a: 3, [others]: 2 });
  });
  test("a model keeps its color, and the sixth gets the one for the rest", () => {
    const found = modelColors(["a", "b", "c", "d", "e", "f", "a"].map((model) => row("2026-12-01", model, 1)));
    expect([...found.values()]).toEqual([...colors, "var(--chart-rest)"]);
  });
});

describe("the journal", () => {
  test("only the last answer about a vulnerability counts, and the urgent ones come first", () => {
    const answer = (verdict: string, priority: string, vulnerability = "V-1"): Answer => ({ repository: "acme/web", package: "p", vulnerability, verdict, priority });
    const activity: Activity = {
      version: "1", usage: [], weaknesses: [], more_weaknesses: false,
      runs: [run({ id: "new", answers: [answer("not affected", "low"), answer("affected", "critical", "V-2")] }), run({ id: "old", answers: [answer("affected", "high")] })],
    };
    expect(answers(activity).map((one) => [one.vulnerability, one.verdict, one.run.id])).toEqual([["V-2", "affected", "new"], ["V-1", "not affected", "new"]]);
  });
  test("a workflow cannot replace an answer of this computer", () => {
    const answer = (verdict: string): Answer => ({ repository: "acme/web", package: "p", vulnerability: "V-1", verdict, priority: "low" });
    const place = { repository: "acme/security", url: "https://github.com/acme/security/actions/runs/1" };
    const activity: Activity = {
      version: "1", usage: [], weaknesses: [], more_weaknesses: false,
      runs: [run({ id: "there", place, answers: [answer("not affected")] }), run({ id: "here", answers: [answer("affected")] })],
    };
    expect(answers(activity).map((one) => [one.run.id, one.verdict])).toEqual([["there", "not affected"], ["here", "affected"]]);
  });
  test("what runs now comes first, and an empty run changes nothing", () => {
    const work = (number: number, state: "running" | "finished", started: string) => ({
      work: number, kind: "k", model: "m", runs: "agent", budget_usd: 0, state, started, total: total(0, 0), agents: null, maps: { answers: 0, failed: 0, characters: 0 },
    });
    const activity: Activity = {
      version: "1", usage: [], weaknesses: [], more_weaknesses: false,
      runs: [run({}), run({ works: [work(1, "running", "2026-12-01T10:00:00Z"), work(2, "finished", "2026-12-01T11:00:00Z"), work(3, "finished", "2026-12-01T12:00:00Z")] })],
    };
    expect(works(activity).map((one) => one.work)).toEqual([1, 3, 2]);
  });
});
