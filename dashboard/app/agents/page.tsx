"use client";

import { cn } from "cn";
import { useState } from "react";

import { Ago, Badge, Empty, Loading, Missing, Panel } from "@/components/parts";
import { Code } from "@/components/shell";
import { WorkCard } from "@/components/work-card";
import { cost, kindName } from "@/lib/format";
import { useLive } from "@/lib/live";
import { works } from "@/lib/usage";

const most = 100;

export default function Agents() {
  const { data } = useLive("/api/activity");
  const [chosen, choose] = useState<string>();
  if (!data) return <Loading lines={4} />;
  const all = works(data);
  // Until the person chooses one, the page follows what runs now.
  const work = all.find((one) => one.key === chosen) ?? all[0];
  if (!work) {
    return (
      <>
        <Missing />
        <Panel title="Agents" flush>
          <Empty title="No agent has worked yet">
            <Code text="Agents answer if a vulnerability affects a project, and repair updates that break the tests. Turn on `triage` or `fix.agent` in mendwire.yml." />
          </Empty>
        </Panel>
      </>
    );
  }
  return (
    <>
      <Missing />
      <div className="grid items-start gap-6 xl:grid-cols-5">
        <Panel title="Who does what" className="xl:sticky xl:top-0 xl:order-2 xl:col-span-3">
          <WorkCard key={work.key} work={work} place={work.run.place} />
        </Panel>
        <Panel title="Jobs" about="What runs now, and then the newest" className="xl:col-span-2" flush>
          <ul className="divide-y">
            {all.slice(0, most).map((one) => (
              <li key={one.key}>
                <button
                  type="button"
                  aria-pressed={one === work}
                  onClick={() => choose(one.key)}
                  className={cn("flex w-full items-start justify-between gap-4 px-4 py-3 text-left text-sm outline-none focus-visible:ring-2 focus-visible:ring-inset sm:px-5", one === work ? "bg-accent" : "hover:bg-muted")}
                >
                  <span className="min-w-0">
                    <span className="block font-medium break-words">
                      {kindName(one.kind)}
                      {one.subject && `: ${one.subject}`}
                    </span>
                    <span className="block break-words text-muted-foreground">
                      {one.repository || one.run.start.project || "this folder"}
                      {one.run.place && ", on GitHub"}
                    </span>
                  </span>
                  <span className="shrink-0 text-right">
                    <Badge state={one.state} />
                    <span className="block text-muted-foreground tabular-nums">
                      {cost(one.total)}, <Ago at={one.started} />
                    </span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
          {all.length > most && <p className="border-t px-4 py-3 text-sm text-muted-foreground sm:px-5">Only the newest {most} are here.</p>}
        </Panel>
      </div>
    </>
  );
}
