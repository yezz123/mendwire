"use client";

import { motion } from "motion/react";

import { Badge, Where } from "@/components/parts";
import { TeamGraph } from "@/components/team-graph";
import { compact, cost, kindName, lasted, modelName, money, plural } from "@/lib/format";
import { useNow } from "@/lib/live";
import type { Place, Work } from "@/lib/types";
import { tokens } from "@/lib/usage";

const runners: Record<string, string> = { agent: "one agent", team: "a team of agents", claude: "Claude Code" };

export function WorkCard({ work, place }: { work: Work; place?: Place }) {
  const now = useNow(1_000);
  const spent = work.budget_usd > 0 ? Math.min(1, work.total.cost_usd / work.budget_usd) : 0;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
        <div className="min-w-0">
          <h3 className="font-medium break-words">
            {kindName(work.kind)}
            {work.subject && `: ${work.subject}`}
          </h3>
          <p className="text-sm break-words text-muted-foreground">
            {work.repository && `${work.repository}, by `}
            {runners[work.runs] ?? work.runs} with {modelName(work.model)}
            {place && (
              <>
                , on <Where place={place} />
              </>
            )}
          </p>
        </div>
        <Badge state={work.state} />
      </div>
      <TeamGraph work={work} />
      <dl className="grid grid-cols-2 gap-x-6 gap-y-3 text-sm sm:grid-cols-4">
        <Fact name="Time">{lasted(work.started, work.ended, now)}</Fact>
        <Fact name="Tokens">{compact(tokens(work.total))}</Fact>
        <Fact name="Requests">{compact(work.total.turns)}</Fact>
        <Fact name="Map answers">{work.maps.answers ? compact(work.maps.answers) : "None"}</Fact>
      </dl>
      {work.budget_usd > 0 && (
        <div className="space-y-1.5">
          <p className="flex justify-between text-sm">
            <span className="text-muted-foreground">Budget</span>
            <span className="tabular-nums">
              {cost(work.total)} of {money(work.budget_usd)}
            </span>
          </p>
          <div className="h-1.5 overflow-hidden rounded-full bg-muted">
            <motion.div className="h-full origin-left rounded-full bg-primary" initial={false} animate={{ scaleX: spent }} transition={{ duration: 0.4, ease: "easeOut" }} />
          </div>
        </div>
      )}
      {work.error && <p className="max-w-prose text-sm break-words text-bad">{work.error}</p>}
      {(work.agents?.length ?? 0) > 0 && (
        <p className="sr-only">
          {work.agents!.map((agent) => `${agent.name}: ${plural(tokens(agent.total), "token")}, ${plural(agent.tools, "tool")}`).join("; ")}
        </p>
      )}
    </div>
  );
}

function Fact({ name, children }: { name: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-muted-foreground">{name}</dt>
      <dd className="font-medium tabular-nums">{children}</dd>
    </div>
  );
}
