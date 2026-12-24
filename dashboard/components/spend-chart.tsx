"use client";

// Based on the stacked chart of dashboard1 by Shadcnblocks. See NOTICE.md.

import { Bar, BarChart, CartesianGrid, Tooltip, XAxis, YAxis } from "recharts";

import { ChartContainer } from "@/components/ui/chart";
import { compact, dayName, modelName, money } from "@/lib/format";
import type { DayUsage } from "@/lib/types";
import { between, byDay, groupBy, type Measure, measured, modelColors, others } from "@/lib/usage";

type Row = ReturnType<typeof byDay>[number];

export function SpendChart({ usage, days, by, className }: { usage: DayUsage[]; days: string[]; by: Measure; className?: string }) {
  const colors = modelColors(usage);
  const shown = groupBy(between(usage, days), "model")
    .filter((group) => measured(group.total, by) > 0)
    .map((group) => group.name);
  const named = shown.filter((model) => colors.get(model) !== "var(--chart-rest)");
  const series = named.length < shown.length ? [...named, others] : named;
  const rows = byDay(usage, days, named, by);
  const color = (name: string) => colors.get(name) ?? "var(--chart-rest)";
  const show = by === "cost" ? money : compact;

  return (
    <div className="space-y-4">
      {series.length > 1 && (
        <ul className="flex flex-wrap gap-x-5 gap-y-1.5 text-sm text-muted-foreground">
          {series.map((name) => (
            <li key={name} className="flex items-center gap-1.5">
              <span className="size-2.5 rounded-full" style={{ backgroundColor: color(name) }} />
              {name === others ? others : modelName(name)}
            </li>
          ))}
        </ul>
      )}
      <ChartContainer config={{}} className={className ?? "aspect-auto h-64 w-full"}>
        <BarChart data={rows} barCategoryGap="20%" maxBarSize={24} margin={{ top: 4, right: 0, bottom: 0, left: 0 }} accessibilityLayer>
          <CartesianGrid vertical={false} stroke="var(--border)" />
          <XAxis dataKey="day" axisLine={false} tickLine={false} tickMargin={8} minTickGap={28} tickFormatter={dayName} />
          <YAxis width={56} axisLine={false} tickLine={false} tickFormatter={(value: number) => (value === 0 ? "0" : show(value))} />
          <Tooltip cursor={{ fill: "var(--muted)" }} content={({ active, payload }) => (active && payload?.[0] ? <Day row={payload[0].payload as Row} series={series} color={color} show={show} /> : null)} />
          {series.map((name) => (
            <Bar
              key={name}
              dataKey={(row: Row) => row.values[name] ?? 0}
              name={name}
              stackId="day"
              fill={color(name)}
              // The line in the color of the panel keeps the parts apart.
              stroke="var(--card)"
              strokeWidth={1}
              radius={2}
              isAnimationActive={false}
            />
          ))}
        </BarChart>
      </ChartContainer>
    </div>
  );
}

function Day({ row, series, color, show }: { row: Row; series: string[]; color: (name: string) => string; show: (value: number) => string }) {
  return (
    <div className="min-w-44 rounded-lg border bg-popover px-3 py-2 text-sm shadow-md">
      <p className="flex justify-between gap-6 font-medium">
        {dayName(row.day)}
        <span className="tabular-nums">{show(row.total)}</span>
      </p>
      {series
        .filter((name) => row.values[name])
        .map((name) => (
          <p key={name} className="flex items-center gap-1.5 text-muted-foreground">
            <span className="size-2 rounded-full" style={{ backgroundColor: color(name) }} />
            {name === others ? others : modelName(name)}
            <span className="ml-auto pl-6 text-foreground tabular-nums">{show(row.values[name] ?? 0)}</span>
          </p>
        ))}
    </div>
  );
}
