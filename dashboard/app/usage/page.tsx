"use client";

import { useState } from "react";

import { cell, Choice, Empty, Loading, Missing, numberCell, Panel, Table } from "@/components/parts";
import { SpendChart } from "@/components/spend-chart";
import { compact, cost, count, dayName, kindName, modelName, money } from "@/lib/format";
import { useLive, useNow } from "@/lib/live";
import type { Total } from "@/lib/types";
import { between, groupBy, lastDays, type Measure, measured, ranAt, sum, tokens, type Where, works } from "@/lib/usage";

export default function UsagePage() {
  const now = useNow();
  const { data } = useLive("/api/activity");
  const [range, setRange] = useState<"7" | "30" | "90">("30");
  const [by, setBy] = useState<Measure>("cost");
  const [chosen, setWhere] = useState<Where>("all");
  if (!data || !now) return <Loading lines={4} />;

  const days = lastDays(Number(range), now);
  const both = data.usage.some((row) => row.github) && data.usage.some((row) => !row.github);
  const where = both ? chosen : "all";
  const usage = ranAt(data.usage, where);
  const rows = between(usage, days);
  const total = sum(rows);
  const maps = works(data)
    .filter((work) => work.maps.answers > 0 && (where === "all" || Boolean(work.run.place) === (where === "github")))
    .reduce((all, work) => ({ jobs: all.jobs + 1, answers: all.answers + work.maps.answers, characters: all.characters + work.maps.characters }), { jobs: 0, answers: 0, characters: 0 });

  return (
    <>
      <Missing />
      <div className="flex flex-wrap gap-3">
        <Choice label="Days" value={range} onChange={setRange} options={[{ value: "7", name: "7 days" }, { value: "30", name: "30 days" }, { value: "90", name: "90 days" }]} />
        <Choice label="Measure" value={by} onChange={setBy} options={[{ value: "cost", name: "Cost" }, { value: "tokens", name: "Tokens" }]} />
        {both && <Choice label="Where" value={where} onChange={setWhere} options={[{ value: "all", name: "Everywhere" }, { value: "here", name: "This computer" }, { value: "github", name: "GitHub" }]} />}
      </div>

      <Panel title={by === "cost" ? `${cost(total)} in ${range} days` : `${compact(tokens(total))} tokens in ${range} days`} about={total.unknown ? "By day and model. A model without a price cost more than this. Add its price to mendwire.yml, under providers." : "By day and model"}>
        {rows.length ? <SpendChart usage={usage} days={days} by={by} /> : <Empty title="No agent has worked in these days">Commands without agents cost nothing, and count here as nothing.</Empty>}
      </Panel>

      {rows.length > 0 && (
        <>
          <div className="grid gap-6 lg:grid-cols-3">
            <Panel title="By work">
              <Bars rows={groupBy(rows, "kind").map((group) => ({ name: kindName(group.name), value: measured(group.total, by) }))} show={by === "cost" ? money : compact} />
            </Panel>
            <Panel title="By kind of token">
              <Bars
                show={compact}
                rows={[
                  { name: "Read for the first time", value: total.usage.input - total.usage.cached },
                  { name: "Read again, for less", value: total.usage.cached },
                  { name: "Written", value: total.usage.output },
                ]}
              />
            </Panel>
            <Panel title="Map of the code">
              {maps.answers ? (
                <p className="text-sm text-pretty">
                  The map answered <strong className="tabular-nums">{count(maps.answers)}</strong> questions in {count(maps.jobs)} of the last jobs, with {compact(maps.characters)} characters. An agent that asks the map reads fewer whole files.
                </p>
              ) : (
                <p className="text-sm text-pretty text-muted-foreground">No agent asked the map. With graph: true in mendwire.yml and Graphify on this computer, agents ask it before they open files.</p>
              )}
            </Panel>
          </div>
          <Panel title="Numbers" about="The same as in the chart, for each day, model, kind of work and place" flush>
            <Table
              label="Usage by day, model and work"
              head={["Day", "Model", "Work", "Where", { name: "Jobs", right: true }, { name: "Requests", right: true }, { name: "Read", right: true }, { name: "Of that again", right: true }, { name: "Written", right: true }, { name: "Cost", right: true }]}
            >
              {[...rows].reverse().map((row) => (
                <tr key={[row.day, row.model, row.kind, row.github].join("|")}>
                  <td className={`${cell} whitespace-nowrap`}>{dayName(row.day)}</td>
                  <td className={cell}>{modelName(row.model)}</td>
                  <td className={cell}>{kindName(row.kind)}</td>
                  <td className={`${cell} whitespace-nowrap`}>{row.github ? "GitHub" : "This computer"}</td>
                  <td className={numberCell}>{count(row.works)}</td>
                  <Totals total={row.total} />
                </tr>
              ))}
            </Table>
          </Panel>
        </>
      )}
    </>
  );
}

function Totals({ total }: { total: Total }) {
  return (
    <>
      <td className={numberCell}>{count(total.turns)}</td>
      <td className={numberCell}>{count(total.usage.input)}</td>
      <td className={numberCell}>{count(total.usage.cached)}</td>
      <td className={numberCell}>{count(total.usage.output)}</td>
      <td className={numberCell}>{cost(total)}</td>
    </>
  );
}

function Bars({ rows, show }: { rows: { name: string; value: number }[]; show: (value: number) => string }) {
  const most = Math.max(...rows.map((row) => row.value), 1e-9);
  return (
    <dl className="space-y-3 text-sm">
      {rows.map((row) => (
        <div key={row.name} className="space-y-1.5">
          <div className="flex justify-between gap-4">
            <dt className="text-muted-foreground">{row.name}</dt>
            <dd className="font-medium tabular-nums">{show(row.value)}</dd>
          </div>
          <div className="h-2" aria-hidden="true">
            <div className="h-full min-w-0.5 rounded-r-sm bg-(--chart-1)" style={{ width: `${(row.value / most) * 100}%` }} />
          </div>
        </div>
      ))}
    </dl>
  );
}
