"use client";

import { AnimatePresence, motion } from "motion/react";
import { Fragment, useState } from "react";

import { Ago, Badge, cell, Empty, Loading, Missing, numberCell, Panel, Table, Where } from "@/components/parts";
import { Code } from "@/components/shell";
import { cost, count, duration, lasted, plural } from "@/lib/format";
import { useLive, useNow } from "@/lib/live";
import type { Run } from "@/lib/types";

export default function Runs() {
  const now = useNow(1_000);
  const { data } = useLive("/api/activity");
  const [open, setOpen] = useState<string>();
  return (
    <>
      <Missing />
      <Panel title="Commands" about="On this computer and in the workflows of your central repository, the newest first" flush>
        {!data ? (
          <Loading lines={4} />
        ) : data.runs.length === 0 ? (
          <Empty title="No runs yet">
            <Code text="Run `mendwire check` in a project, and it shows up here." />
          </Empty>
        ) : (
          <Table label="Commands" head={["Command", "State", "Where", "Started", { name: "Time", right: true }, { name: "Cost", right: true }, { name: "Details", hide: true }]}>
            {data.runs.map((run) => (
              <Fragment key={run.id}>
                <tr>
                  <td className={`${cell} min-w-44`}>
                    <p className="font-medium">
                      mendwire {run.start.command} {run.start.project}
                    </p>
                    <p className="text-muted-foreground">{summary(run)}</p>
                  </td>
                  <td className={cell}>
                    <Badge state={run.state} />
                  </td>
                  <td className={`${cell} whitespace-nowrap`}>
                    <Where place={run.place} />
                  </td>
                  <td className={cell}>
                    <Ago at={run.started} className="text-muted-foreground" />
                  </td>
                  <td className={numberCell}>{lasted(run.started, run.ended, now)}</td>
                  <td className={numberCell}>{cost(run.total)}</td>
                  <td className={cell}>
                    {(run.repositories?.length || run.error || run.cut) && (
                      <button
                        type="button"
                        aria-expanded={open === run.id}
                        onClick={() => setOpen(open === run.id ? undefined : run.id)}
                        className="rounded-sm font-medium text-primary underline-offset-4 outline-none hover:underline focus-visible:ring-2"
                      >
                        {open === run.id ? "Hide" : "Details"}
                      </button>
                    )}
                  </td>
                </tr>
                <AnimatePresence initial={false}>
                  {open === run.id && (
                    <tr className="border-t-0!">
                      <td colSpan={7} className="p-0">
                        <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.2, ease: "easeOut" }} className="overflow-hidden">
                          <Details run={run} />
                        </motion.div>
                      </td>
                    </tr>
                  )}
                </AnimatePresence>
              </Fragment>
            ))}
          </Table>
        )}
      </Panel>
    </>
  );
}

const inOwnFiles = (run: Run) => (run.repositories ?? []).reduce((sum, one) => sum + (one.weaknesses ?? 0), 0);

function summary(run: Run): string {
  const parts = [
    run.repositories?.length ? plural(run.repositories.length, "repository", "repositories") : "",
    inOwnFiles(run) ? plural(inOwnFiles(run), "problem") : "",
    run.updates?.length ? plural(run.updates.length, "update") : "",
    run.pulls?.length ? plural(run.pulls.length, "pull request") : "",
    run.works?.length ? `${plural(run.works.length, "job")} for agents` : "",
    run.warnings ? plural(run.warnings, "warning") : "",
  ].filter(Boolean);
  return parts.join(", ") || `Version ${run.start.version}`;
}

function Details({ run }: { run: Run }) {
  return (
    <div className="space-y-3 px-4 pb-4 sm:px-5">
      {run.error && <p className="max-w-prose break-words text-bad">{run.error}</p>}
      {run.cut && <p className="max-w-prose text-warn">A part of its journal is missing here, because it was too long or cannot be true.</p>}
      <ul className="space-y-2">
        {run.repositories?.map((repository) => (
          <li key={repository.name} className="rounded-lg bg-muted px-3 py-2">
            <p className="flex flex-wrap justify-between gap-x-4">
              <span className="font-medium">{repository.name}</span>
              <span className="text-muted-foreground tabular-nums">{duration(repository.seconds * 1000)}</span>
            </p>
            <p className="text-muted-foreground">
              {repository.error ||
                `${plural(repository.findings, "vulnerability", "vulnerabilities")}, ${count(repository.urgent)} urgent, ${plural(repository.updates, "update")}${repository.weaknesses ? `, ${plural(repository.weaknesses, "problem")} in its own files` : ""}${repository.waiting ? `, ${plural(repository.waiting, "question")} without an answer` : ""}${repository.postponed ? `, ${plural(repository.postponed, "update")} for the next run` : ""}`}
            </p>
            {repository.problems?.map((problem) => (
              <p key={problem} className="break-words text-warn">
                {problem}
              </p>
            ))}
          </li>
        ))}
      </ul>
    </div>
  );
}
