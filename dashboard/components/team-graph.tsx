"use client";

import { motion } from "motion/react";
import { useId } from "react";

import { compact, count, money, plural } from "@/lib/format";
import type { Work } from "@/lib/types";
import { nothing, tokens } from "@/lib/usage";

const width = 640;
const box = { width: 196, height: 58 };
const gap = 14;

/** Draws which agent works for which: the lead on the left, and a wire to each helper. */
export function TeamGraph({ work }: { work: Work }) {
  const id = useId();
  const agents = work.agents ?? [];
  const lead = agents.find((agent) => agent.name === "lead") ?? agents[0] ?? { name: "agent", total: nothing(), tools: 0, seen: work.started };
  const helpers = agents.filter((agent) => agent !== lead);
  const height = Math.max(1, helpers.length) * (box.height + gap) - gap + 4;
  const middle = height / 2;
  // The agent that said something last is the one that works now.
  const active = work.state === "running" ? agents.reduce((last, agent) => (Date.parse(agent.seen) > Date.parse(last.seen) ? agent : last), lead) : undefined;

  return (
    <svg viewBox={`0 0 ${helpers.length ? width : box.width + 4} ${height}`} className={helpers.length ? "w-full max-w-2xl" : "w-full max-w-52"} role="img" aria-labelledby={id}>
      <title id={id}>{`${lead.name}${helpers.length ? ` asks ${helpers.map((agent) => agent.name).join(", ")}` : " works alone"}`}</title>
      {helpers.map((agent, index) => {
        const y = index * (box.height + gap) + box.height / 2 + 2;
        const wire = `M${box.width + 2} ${middle}C${box.width + 130} ${middle} ${width - box.width - 130} ${y} ${width - box.width - 2} ${y}`;
        return (
          <g key={agent.name} fill="none" strokeLinecap="round">
            <path d={wire} stroke="var(--border)" strokeWidth={2} />
            {agent === active && (
              <motion.path
                d={wire}
                stroke="var(--primary)"
                strokeWidth={2.5}
                strokeDasharray="10 14"
                initial={{ strokeDashoffset: 0 }}
                animate={{ strokeDashoffset: -24 }}
                transition={{ duration: 0.9, ease: "linear", repeat: Infinity }}
              />
            )}
          </g>
        );
      })}
      <Agent agent={lead} x={2} y={middle - box.height / 2} active={lead === active} />
      {helpers.map((agent, index) => (
        <Agent key={agent.name} agent={agent} x={width - box.width - 2} y={index * (box.height + gap) + 2} active={agent === active} />
      ))}
    </svg>
  );
}

function Agent({ agent, x, y, active }: { agent: NonNullable<Work["agents"]>[number]; x: number; y: number; active: boolean }) {
  return (
    <g transform={`translate(${x} ${y})`}>
      <title>{`${agent.name}: ${count(tokens(agent.total))} tokens, ${plural(agent.total.turns, "request")}, ${plural(agent.tools, "tool")}, ${money(agent.total.cost_usd)}`}</title>
      <rect width={box.width} height={box.height} rx={10} fill={active ? "var(--accent)" : "var(--card)"} stroke={active ? "var(--primary)" : "var(--border)"} strokeWidth={active ? 1.75 : 1.25} />
      <text x={14} y={25} fill="var(--foreground)" fontSize={14.5} fontWeight={600}>
        {agent.name}
      </text>
      <text x={14} y={44} fill="var(--muted-foreground)" fontSize={12.5}>
        {compact(tokens(agent.total))} tokens, {active && agent.last ? agent.last : plural(agent.tools, "tool")}
      </text>
    </g>
  );
}
