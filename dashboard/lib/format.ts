import type { Total } from "./types";

const whole = new Intl.NumberFormat("en-US");
const short = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
const dollars = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" });
const cents = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 4 });
const day = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric" });
const moment = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const clock = new Intl.DateTimeFormat("en-US", { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });

export const count = (value: number) => whole.format(value);
export const compact = (value: number) => (value < 10_000 ? whole.format(value) : short.format(value));

/** Agents often cost less than a cent, which must not look like nothing. */
export const money = (value: number) => (value > 0 && value < 0.1 ? cents : dollars).format(value);

/** What agents cost, which nobody knows for a model without a price. */
export const cost = ({ cost_usd, unknown }: Pick<Total, "cost_usd" | "unknown">) => (!unknown ? money(cost_usd) : cost_usd > 0 ? `${money(cost_usd)}+` : "unknown");

export const plural = (value: number, one: string, many = `${one}s`) => `${count(value)} ${value === 1 ? one : many}`;

export const date = (value: string) => moment.format(new Date(value));
export const time = (value: string) => clock.format(new Date(value));

/** A day such as 2026-12-24 means the same day everywhere. */
export function dayName(value: string): string {
  const [year = 0, month = 1, number = 1] = value.split("-").map(Number);
  return day.format(new Date(year, month - 1, number));
}

export function duration(milliseconds: number): string {
  const seconds = Math.max(0, Math.round(milliseconds / 1000));
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return seconds % 60 && minutes < 10 ? `${minutes} min ${seconds % 60} s` : `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return minutes % 60 ? `${hours} h ${minutes % 60} min` : `${hours} h`;
  return plural(Math.floor(hours / 24), "day");
}

export function ago(value: string, now: number): string {
  if (!now) return "";
  const passed = now - Date.parse(value);
  if (passed < 45_000) return "just now";
  const minutes = Math.round(passed / 60_000);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  return `${plural(Math.round(hours / 24), "day")} ago`;
}

export const lasted = (started: string, ended: string | undefined, now: number) =>
  duration((ended ? Date.parse(ended) : now || Date.parse(started)) - Date.parse(started));

/** Models have long names such as "anthropic/claude-x". The last part is enough. */
export const modelName = (model: string) => model.split("/").at(-1) || "unknown model";

const kinds: Record<string, string> = {
  "triage-vulnerability": "Triage",
  "second-look": "Second look",
  "judge-code": "Code",
  "doubt-code": "Second look",
  "plan-run": "Plan",
  "repair-update": "Repair",
  "write-workaround": "Workaround",
  "answer-review": "Review",
  "show-mistake": "Test for a mistake",
  "repair-code": "Repair of code",
  "list-entries": "List of places",
  "check-access": "Access checks",
  "doubt-access": "Second look",
};
export const kindName = (kind: string) => kinds[kind] ?? kind;
