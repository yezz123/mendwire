"use client";

import { Ban, CircleCheck, CircleDashed, CircleDot, CircleHelp, CircleMinus, CirclePause, CircleX, ExternalLink, LoaderCircle, type LucideIcon, TriangleAlert } from "lucide-react";
import { cn } from "cn";
import type { ReactNode } from "react";

import { ago, date } from "@/lib/format";
import { useLive, useNow } from "@/lib/live";
import type { Place } from "@/lib/types";

export function Panel({ title, about, action, children, className, flush }: {
  title: string;
  about?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  /** For lists and tables, whose lines reach the edges. */
  flush?: boolean;
}) {
  return (
    <section className={cn("flex min-w-0 flex-col rounded-xl border bg-card", className)}>
      <div className="flex min-h-14 shrink-0 flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b px-4 py-2.5 sm:px-5">
        <div className="min-w-0">
          <h2 className="font-medium">{title}</h2>
          {about && <p className="text-sm text-muted-foreground">{about}</p>}
        </div>
        {action}
      </div>
      <div className={cn("min-w-0 flex-1", !flush && "p-4 sm:p-5")}>{children}</div>
    </section>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 px-6 py-10 text-center">
      <p className="font-medium">{title}</p>
      {children && <div className="max-w-md text-sm text-pretty text-muted-foreground">{children}</div>}
    </div>
  );
}

export function Loading({ lines = 3 }: { lines?: number }) {
  return (
    <div role="status" aria-label="Loading" className="space-y-3 p-4 sm:p-5">
      {Array.from({ length: lines }, (_, index) => (
        <div key={index} className="h-5 animate-pulse rounded bg-muted motion-reduce:animate-none" style={{ width: `${90 - index * 15}%` }} />
      ))}
    </div>
  );
}

type Tone = "good" | "busy" | "warn" | "bad" | "quiet";
const tones: Record<Tone, string> = { good: "text-good", busy: "text-busy", warn: "text-warn", bad: "text-bad", quiet: "text-muted-foreground" };

// Every state has a sign and a word, so nobody needs to see the color.
const states: Record<string, { icon: LucideIcon; tone: Tone; name?: string }> = {
  running: { icon: LoaderCircle, tone: "busy" },
  finished: { icon: CircleCheck, tone: "good" },
  failed: { icon: CircleX, tone: "bad" },
  stopped: { icon: Ban, tone: "warn" },

  passed: { icon: CircleCheck, tone: "good" },
  none: { icon: CircleMinus, tone: "quiet", name: "no checks" },

  ready: { icon: CircleCheck, tone: "good" },
  optional: { icon: CircleDashed, tone: "quiet" },
  missing: { icon: CircleHelp, tone: "bad" },
  broken: { icon: CircleX, tone: "bad", name: "does not work" },

  affected: { icon: TriangleAlert, tone: "bad" },
  "not affected": { icon: CircleCheck, tone: "good" },
  "not sure": { icon: CircleHelp, tone: "warn" },

  fixed: { icon: CircleCheck, tone: "good" },
  partial: { icon: CircleDot, tone: "warn" },
  "temporary workaround": { icon: CircleDot, tone: "warn" },
  unsupported: { icon: CircleMinus, tone: "warn" },
  waiting: { icon: CirclePause, tone: "quiet" },
  created: { icon: CircleCheck, tone: "good" },
  updated: { icon: CircleCheck, tone: "good" },

  critical: { icon: TriangleAlert, tone: "bad" },
  high: { icon: TriangleAlert, tone: "bad" },
  medium: { icon: CircleDot, tone: "warn" },
  low: { icon: CircleMinus, tone: "quiet" },
};

export function Badge({ state, children }: { state: string; children?: ReactNode }) {
  const { icon: Icon, tone, name } = states[state] ?? { icon: CircleMinus, tone: "quiet" as Tone };
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-sm font-medium whitespace-nowrap", tones[tone])}>
      <Icon className={cn("size-4 shrink-0", state === "running" && "animate-spin motion-reduce:animate-none")} aria-hidden="true" />
      {children ?? sentence(name ?? state)}
    </span>
  );
}

const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

export function Ago({ at, className }: { at: string; className?: string }) {
  const now = useNow();
  return (
    <time dateTime={at} title={date(at)} className={cn("whitespace-nowrap tabular-nums", className)}>
      {ago(at, now)}
    </time>
  );
}

/** A link to GitHub. The server lets no other address through, and this makes sure. */
export function Out({ href, children, className }: { href?: string; children: ReactNode; className?: string }) {
  if (!href?.startsWith("https://")) return <span className={className}>{children}</span>;
  return (
    <a href={href} target="_blank" rel="noreferrer" className={cn("group/out rounded-sm underline-offset-4 outline-none hover:underline focus-visible:ring-2", className)}>
      {children}
      <ExternalLink className="ml-1 inline size-3.5 align-[-0.1em] text-muted-foreground" aria-hidden="true" />
      <span className="sr-only"> (opens {href.startsWith("https://github.com/") ? "GitHub" : "an explanation"})</span>
    </a>
  );
}

/** Says where something ran. A workflow has a page on GitHub. */
export function Where({ place, className }: { place?: Place; className?: string }) {
  if (!place) return <span className={className}>This computer</span>;
  return (
    <Out href={place.url} className={className}>
      GitHub
      <span className="sr-only">, in a workflow of {place.repository}</span>
    </Out>
  );
}

/** Says which runs on GitHub the page does not have, so that no sum looks complete. */
export function Missing() {
  const { data } = useLive("/api/activity");
  if (!data?.missing?.length) return null;
  return (
    <Panel title="Runs on GitHub are missing" flush>
      <ul className="divide-y text-sm">
        {data.missing.map((text) => (
          <li key={text} className="px-4 py-3 break-words sm:px-5">
            {text}
          </li>
        ))}
      </ul>
    </Panel>
  );
}

export function Table({ head, children, label }: { head: (string | { name: string; right?: boolean; hide?: boolean })[]; children: ReactNode; label: string }) {
  return (
    // Without "relative", the hidden texts in the table would make the whole page wider on a phone.
    <div className="relative overflow-x-auto">
      <table className="w-full text-left text-sm" aria-label={label}>
        <thead>
          <tr className="border-b text-muted-foreground">
            {head.map((column) => {
              const { name, right, hide } = typeof column === "string" ? { name: column } : { right: false, hide: false, ...column };
              return (
                <th key={name} scope="col" className={cn("px-4 py-2.5 font-medium whitespace-nowrap first:pl-4 sm:first:pl-5 sm:last:pr-5", right && "text-right")}>
                  <span className={hide ? "sr-only" : undefined}>{name}</span>
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody className="divide-y">{children}</tbody>
      </table>
    </div>
  );
}

export const cell = "px-4 py-3 align-top sm:first:pl-5 sm:last:pr-5";
export const numberCell = cn(cell, "text-right tabular-nums whitespace-nowrap");

export function Choice<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: { value: T; name: string }[]; onChange: (value: T) => void }) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap rounded-lg border bg-muted p-0.5">
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={option.value === value}
          onClick={() => onChange(option.value)}
          className={cn(
            "min-h-8 rounded-md px-3 text-sm font-medium outline-none focus-visible:ring-2",
            option.value === value ? "bg-card text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
          )}
        >
          {option.name}
        </button>
      ))}
    </div>
  );
}
