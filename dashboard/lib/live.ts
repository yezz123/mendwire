"use client";

import { useCallback, useEffect, useState, useSyncExternalStore } from "react";

import type { AccessItem, Activity, Blocker, Hub, LogLine } from "./types";

type Answers = {
  "/api/activity": Activity;
  "/api/github": Hub;
  "/api/access": AccessItem[];
  "/api/blockers": Blocker[];
  "/api/logs": LogLine[];
};
type Path = keyof Answers;

// Mendwire looks at GitHub at most once a minute, whatever the page asks.
const every: Record<Path, number> = {
  "/api/activity": 3_000,
  "/api/logs": 3_000,
  "/api/blockers": 15_000,
  "/api/github": 30_000,
  "/api/access": 60_000,
};

export type Problem = "gone" | "key" | "broken";
type Seen<T> = { data?: T; problem?: Problem; busy: boolean };

/** One answer of the server, shared by everything on the page that shows it. */
class Source<T> {
  seen: Seen<T> = { busy: false };
  private tag: string | null = null;
  private timer?: ReturnType<typeof setTimeout>;
  private readers = new Set<() => void>();

  constructor(private path: string, private pause: number) {}

  subscribe = (reader: () => void) => {
    this.readers.add(reader);
    if (this.readers.size === 1) {
      document.addEventListener("visibilitychange", this.wake);
      void this.load();
    }
    return () => {
      this.readers.delete(reader);
      if (this.readers.size === 0) {
        document.removeEventListener("visibilitychange", this.wake);
        clearTimeout(this.timer);
      }
    };
  };

  // Nobody looks at a hidden page, so it asks nothing.
  private wake = () => {
    clearTimeout(this.timer);
    if (!document.hidden) void this.load();
  };

  load = async (fresh = false) => {
    if (this.seen.busy) return;
    this.set({ ...this.seen, busy: true });
    this.set({ ...(await this.ask(fresh)), busy: false });
    clearTimeout(this.timer);
    if (this.readers.size > 0 && !document.hidden) this.timer = setTimeout(() => void this.load(), this.pause);
  };

  private async ask(fresh: boolean): Promise<{ data?: T; problem?: Problem }> {
    const { data } = this.seen; // an old answer is better than none
    try {
      const answer = await fetch(this.path + (fresh ? "?fresh" : ""));
      if (answer.status === 401) return { data, problem: "key" };
      if (!answer.ok) return { data, problem: "broken" };
      const tag = answer.headers.get("Etag");
      if (data !== undefined && tag !== null && tag === this.tag) return { data };
      const next = (await answer.json()) as T;
      this.tag = tag;
      return { data: next };
    } catch {
      return { data, problem: "gone" };
    }
  }

  private set(seen: Seen<T>) {
    this.seen = seen;
    for (const reader of this.readers) reader();
  }
}

const sources = new Map<Path, Source<unknown>>();

function source<P extends Path>(path: P): Source<Answers[P]> {
  let found = sources.get(path);
  if (!found) sources.set(path, (found = new Source(path, every[path])));
  return found as Source<Answers[P]>;
}

const nothing: Seen<never> = { busy: false };

/** Follows one answer of the server. `again` asks for a new one right away. */
export function useLive<P extends Path>(path: P) {
  const from = source(path);
  const seen = useSyncExternalStore<Seen<Answers[P]>>(from.subscribe, () => from.seen, () => nothing);
  const again = useCallback(() => from.load(true), [from]);
  return { ...seen, again };
}

/** The time, for texts such as "2 minutes ago". It is 0 until the page has started. */
export function useNow(pause = 10_000): number {
  const [now, setNow] = useState(0);
  useEffect(() => {
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), pause);
    return () => clearInterval(timer);
  }, [pause]);
  return now;
}
