"use client";

// The strip of numbers is based on dashboard1 by Shadcnblocks. See NOTICE.md.

import { ArrowDownRight, ArrowUpRight, Coins, GitPullRequest, Layers, type LucideIcon, TriangleAlert } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";

import { BlockerList } from "@/components/blocker-list";
import { Ago, Badge, Empty, Loading, Panel } from "@/components/parts";
import { Code } from "@/components/shell";
import { SpendChart } from "@/components/spend-chart";
import { WorkCard } from "@/components/work-card";
import { compact, cost, count, lasted, money } from "@/lib/format";
import { useLive, useNow } from "@/lib/live";
import { between, lastDays, sum, tokens, works } from "@/lib/usage";

export default function Overview() {
  const now = useNow();
  const { data: activity } = useLive("/api/activity");
  const { data: blockers } = useLive("/api/blockers");
  const { data: hub } = useLive("/api/github");

  if (activity && activity.runs.length === 0) return <Start />;

  const days = lastDays(14, now);
  const usage = activity?.usage ?? [];
  const week = sum(between(usage, days.slice(7)));
  const before = sum(between(usage, days.slice(0, 7)));
  const current = activity && works(activity)[0];
  const stops = blockers?.filter((blocker) => blocker.stops).length ?? 0;
  const failing = hub?.pulls.filter((pull) => pull.checks === "failed").length ?? 0;

  return (
    <>
      <div className="grid grid-cols-2 gap-y-6 rounded-xl border bg-card py-5 lg:grid-cols-4 lg:divide-x">
        <Number icon={TriangleAlert} name="Waiting for you" href="/blockers/" value={blockers && count(blockers.length)}>
          {stops ? `${count(stops)} ${stops === 1 ? "stops" : "stop"} work` : "Nothing stops work"}
        </Number>
        <Number icon={GitPullRequest} name="Open pull requests" href="/pulls/" value={hub && count(hub.pulls.length)}>
          {hub?.repositories === 0 ? "No mendwire.yml here" : failing ? `${count(failing)} with failing checks` : "No failing checks"}
        </Number>
        <Number icon={Coins} name="Cost in 7 days" href="/usage/" value={activity && cost(week)}>
          <Change now={week.cost_usd} before={before.cost_usd} show={money} />
        </Number>
        <Number icon={Layers} name="Tokens in 7 days" href="/usage/" value={activity && compact(tokens(week))}>
          <Change now={tokens(week)} before={tokens(before)} show={compact} />
        </Number>
      </div>

      <div className="grid gap-6 xl:grid-cols-5">
        <Panel title="Waiting for you" className="xl:col-span-2" flush action={<More href="/blockers/">All blockers</More>}>
          {!blockers ? <Loading /> : blockers.length ? <BlockerList blockers={blockers.slice(0, 4)} /> : <Empty title="Nothing waits for you">Problems with access, runs, updates and pull requests show up here.</Empty>}
        </Panel>
        <Panel title={current?.state === "running" ? "Agents at work" : "Last work of the agents"} className="xl:col-span-3" action={<More href="/agents/">All agents</More>}>
          {!activity ? <Loading /> : current ? <WorkCard work={current} place={current.run.place} /> : <Empty title="No agent has worked yet"><Code text="Agents work when triage or repairs are on in mendwire.yml." /></Empty>}
        </Panel>
      </div>

      <div className="grid gap-6 xl:grid-cols-5">
        <Panel title="Cost by day" about="The last 14 days, by model" className="xl:col-span-3" action={<More href="/usage/">All usage</More>}>
          {!activity || !now ? <Loading /> : week.cost_usd + before.cost_usd > 0 ? <SpendChart usage={usage} days={days} by="cost" /> : <Empty title="Nothing cost money in these days">Checks and updates are free. Only agents use tokens.</Empty>}
        </Panel>
        <Panel title="Last runs" className="xl:col-span-2" flush action={<More href="/runs/">All runs</More>}>
          {!activity ? (
            <Loading />
          ) : (
            <ul className="divide-y">
              {activity.runs.slice(0, 6).map((run) => (
                <li key={run.id} className="flex items-center justify-between gap-4 px-4 py-3 text-sm sm:px-5">
                  <div className="min-w-0">
                    <p className="truncate font-medium">
                      mendwire {run.start.command} {run.start.project}
                    </p>
                    <p className="text-muted-foreground">
                      <Ago at={run.started} />, {lasted(run.started, run.ended, now)}
                      {run.place && ", on GitHub"}
                    </p>
                  </div>
                  <Badge state={run.state} />
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </>
  );
}

function Start() {
  return (
    <section className="rounded-xl border bg-card p-6 sm:p-8">
      <h2 className="text-xl font-semibold tracking-tight">The journal is on, and still empty</h2>
      <p className="mt-2 max-w-prose text-pretty text-muted-foreground">
        From now on, Mendwire writes down what its commands do on this computer. Run one of these in a terminal, and watch it here.
      </p>
      <dl className="mt-6 grid gap-x-6 gap-y-3 sm:grid-cols-[max-content_1fr]">
        {[
          ["mendwire check", "Finds the vulnerabilities of the project in this folder. It needs no key."],
          ["mendwire run", "Checks the repositories of mendwire.yml, and prepares updates."],
          ["mendwire publish", "Opens pull requests with what the last run prepared."],
        ].map(([command, about]) => (
          <div key={command} className="contents">
            <dt>
              <Code text={`\`${command}\``} />
            </dt>
            <dd className="text-muted-foreground">{about}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-6">
        <Link href="/access/" className="font-medium text-primary underline-offset-4 hover:underline">
          See what Mendwire can open
        </Link>
      </p>
    </section>
  );
}

function Number({ icon: Icon, name, value, href, children }: { icon: LucideIcon; name: string; value?: string; href: string; children: ReactNode }) {
  return (
    <Link href={href} className="group space-y-2 px-4 outline-none sm:px-6">
      <p className="flex items-center gap-2 text-sm text-muted-foreground group-hover:text-foreground group-focus-visible:underline">
        <Icon className="size-4 shrink-0" aria-hidden="true" />
        {name}
      </p>
      <p className="font-display text-3xl leading-none font-semibold tracking-tight tabular-nums">{value ?? <span className="inline-block h-7 w-16 animate-pulse rounded bg-muted motion-reduce:animate-none" />}</p>
      <p className="text-sm text-muted-foreground">{value !== undefined && children}</p>
    </Link>
  );
}

// More or less is neither good nor bad, so it has no color.
function Change({ now, before, show }: { now: number; before: number; show: (value: number) => string }) {
  if (!before) return "Nothing the week before";
  const Icon = now >= before ? ArrowUpRight : ArrowDownRight;
  return (
    <span className="inline-flex items-center gap-1 tabular-nums">
      <Icon className="size-3.5 shrink-0" aria-label={now >= before ? "More" : "Less"} />
      {show(before)} the week before
    </span>
  );
}

function More({ href, children }: { href: string; children: ReactNode }) {
  return (
    <Link href={href} className="rounded-sm text-sm font-medium text-primary underline-offset-4 outline-none hover:underline focus-visible:ring-2">
      {children}
    </Link>
  );
}
