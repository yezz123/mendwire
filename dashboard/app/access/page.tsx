"use client";

import { Badge, Loading, Out, Panel } from "@/components/parts";
import { Code } from "@/components/shell";
import { Button } from "@/components/ui/button";
import { useLive } from "@/lib/live";
import type { AccessItem } from "@/lib/types";

const about: Record<string, string> = {
  GitHub: "How Mendwire opens GitHub",
  Repositories: "What it may do in each repository of mendwire.yml",
  Models: "The keys for the agents. Their values never leave the command",
  Programs: "What Mendwire starts on this computer",
};

export default function Access() {
  const { data, again, busy } = useLive("/api/access");
  if (!data) return <Loading lines={5} />;
  const groups = [...new Set(data.map((item) => item.group))];
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border bg-card p-4 sm:p-5">
        <div className="max-w-prose space-y-1">
          <h2 className="font-medium">Work with a GitHub App of your own</h2>
          <p className="text-sm text-pretty text-muted-foreground">
            Mendwire uses the login of gh when it is there. An app of your own has fewer rights, and only in the repositories that you choose. GitHub asks you before it creates the app, and its key stays on this computer.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" onClick={() => void again()} disabled={busy}>
            Check again
          </Button>
          <Button asChild>
            {/* This page is not a part of the app, so it is no Link. */}
            <a href="/app/new">Create a GitHub App</a>
          </Button>
        </div>
      </div>
      {groups.map((group) => (
        <Panel key={group} title={group} about={about[group]} flush>
          <ul className="divide-y">
            {data.filter((item) => item.group === group).map((item) => (
              <Item key={item.name} item={item} />
            ))}
          </ul>
        </Panel>
      ))}
    </>
  );
}

function Item({ item }: { item: AccessItem }) {
  return (
    <li className="grid gap-x-6 gap-y-1 px-4 py-3.5 text-sm sm:grid-cols-[minmax(9rem,14rem)_1fr_auto] sm:px-5">
      <p className="font-medium break-words">{item.link ? <Out href={item.link}>{item.name}</Out> : item.name}</p>
      <div className="min-w-0 space-y-0.5">
        <p className="break-words text-muted-foreground">
          <Code text={item.text} />
        </p>
        {item.fix && (
          <p className="max-w-prose break-words">
            <Code text={item.fix} />
          </p>
        )}
      </div>
      <Badge state={item.state} />
    </li>
  );
}
