"use client";

import { AnimatePresence, motion } from "motion/react";
import { Fragment, useState } from "react";

import { Ago, Badge, cell, Choice, Empty, Loading, Out, Panel, Table, Where } from "@/components/parts";
import { Code } from "@/components/shell";
import { Button } from "@/components/ui/button";
import { plural } from "@/lib/format";
import { useLive } from "@/lib/live";
import { answers } from "@/lib/usage";

const step = 200;
type Show = "all" | "affected" | "not sure" | "not affected";

const reach: Record<string, string> = { easy: "Easy to reach", hard: "Hard to reach", unknown: "Reach unknown" };

export default function Triage() {
  const { data } = useLive("/api/activity");
  const { data: hub } = useLive("/api/github");
  const [show, setShow] = useState<Show>("all");
  const [open, setOpen] = useState<string>();
  const [most, setMost] = useState(step);
  const all = data ? answers(data) : [];
  const shown = all.filter((answer) => show === "all" || answer.verdict === show);
  const number = (verdict: Show) => all.filter((answer) => answer.verdict === verdict).length;

  return (
    <>
      <Panel
        title="Answers of the agents"
        about="The last answer about each vulnerability, the most urgent first"
        flush
        action={
          <Choice
            label="Show"
            value={show}
            onChange={setShow}
            options={[
              { value: "all", name: `All ${all.length}` },
              { value: "affected", name: `Affected ${number("affected")}` },
              { value: "not sure", name: `Not sure ${number("not sure")}` },
              { value: "not affected", name: `Not affected ${number("not affected")}` },
            ]}
          />
        }
      >
        {!data ? (
          <Loading lines={4} />
        ) : shown.length === 0 ? (
          <Empty title={all.length ? "No answer like this" : "No answers yet"}>{all.length === 0 && <Code text="Turn triage on in mendwire.yml, or run `mendwire triage` in a project." />}</Empty>
        ) : (
          <Table label="Answers of the agents" head={["Priority", "Package", "Answer", "Repository", "When", { name: "Details", hide: true }]}>
            {shown.slice(0, most).map((answer) => (
              <Fragment key={answer.key}>
                <tr>
                  <td className={cell}>
                    <Badge state={answer.priority} />
                  </td>
                  <td className={`${cell} min-w-44`}>
                    <p className="font-medium">
                      {answer.package} {answer.versions?.join(", ")}
                    </p>
                    <p className="text-muted-foreground">{answer.vulnerability}</p>
                  </td>
                  <td className={cell}>
                    <Badge state={answer.verdict} />
                    {answer.verdict === "affected" && answer.reach && <p className="text-muted-foreground">{reach[answer.reach] ?? answer.reach}</p>}
                  </td>
                  <td className={cell}>
                    <p>{answer.repository || "this folder"}</p>
                    {answer.run.place && (
                      <p className="text-muted-foreground">
                        on <Where place={answer.run.place} />
                      </p>
                    )}
                  </td>
                  <td className={cell}>
                    <Ago at={answer.run.started} className="text-muted-foreground" />
                  </td>
                  <td className={cell}>
                    <button
                      type="button"
                      aria-expanded={open === answer.key}
                      onClick={() => setOpen(open === answer.key ? undefined : answer.key)}
                      className="rounded-sm font-medium whitespace-nowrap text-primary underline-offset-4 outline-none hover:underline focus-visible:ring-2"
                    >
                      {open === answer.key ? "Hide" : "Why?"}
                    </button>
                  </td>
                </tr>
                <AnimatePresence initial={false}>
                  {open === answer.key && (
                    <tr className="border-t-0!">
                      <td colSpan={6} className="p-0">
                        <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.2, ease: "easeOut" }} className="overflow-hidden">
                          <div className="max-w-prose space-y-2 px-4 pb-4 sm:px-5">
                            <p>{answer.reason || "The agent gave no reason."}</p>
                            {answer.proof?.map((proof) => (
                              <p key={proof} className="rounded-md bg-muted px-3 py-2 text-xs break-words">
                                <code>{proof}</code>
                              </p>
                            ))}
                          </div>
                        </motion.div>
                      </td>
                    </tr>
                  )}
                </AnimatePresence>
              </Fragment>
            ))}
          </Table>
        )}
        {shown.length > most && (
          <div className="border-t p-3 text-center">
            <Button variant="outline" size="sm" onClick={() => setMost(most + step)}>
              Show more answers
            </Button>
          </div>
        )}
      </Panel>

      <Panel title="Problems in your own files" about="Secrets, unsafe settings and mistakes in the code, as the last checks found them. A secret itself is never here" flush>
        {!data ? (
          <Loading />
        ) : data.weaknesses.length === 0 ? (
          <Empty title="No problems that Mendwire knows of">
            <Code text="Run `mendwire check --also secrets,workflows,infrastructure,code` in a project to look for them." />
          </Empty>
        ) : (
          <Table label="Problems in your own files" head={["Severity", "Where", "Problem", "Repository", "When"]}>
            {data.weaknesses.map((one, index) => (
              <tr key={`${one.run}/${index}`}>
                <td className={cell}>
                  <Badge state={one.severity} />
                </td>
                <td className={`${cell} min-w-44 break-words`}>
                  <p className="font-medium">
                    {one.file}
                    {one.line ? `:${one.line}` : ""}
                  </p>
                  {one.commit && <p className="text-muted-foreground">in the old commit {one.commit.slice(0, 10)}</p>}
                </td>
                <td className={`${cell} min-w-44`}>
                  <p className="first-letter:uppercase">
                    <Out href={one.url}>{one.title}</Out>
                  </p>
                  <p className="text-muted-foreground">
                    {one.tool}/{one.rule}
                  </p>
                </td>
                <td className={cell} title={one.folder}>
                  <p>{one.repository}</p>
                  {one.place && (
                    <p className="text-muted-foreground">
                      on <Where place={one.place} />
                    </p>
                  )}
                </td>
                <td className={cell}>
                  <Ago at={one.seen} className="text-muted-foreground" />
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Panel>
      {data?.more_weaknesses && <p className="text-sm text-muted-foreground">There are more problems in your own files. The report of the command has all of them.</p>}

      <Panel title="Open issues" about="What the tracker follows on GitHub" flush>
        {!hub ? (
          <Loading />
        ) : hub.issues.length === 0 ? (
          <Empty title="No open issues">
            <Code text="With `tracker.repository` in mendwire.yml, each urgent vulnerability gets an issue with an owner and a deadline." />
          </Empty>
        ) : (
          <ul className="divide-y">
            {hub.issues.map((issue) => (
              <li key={`${issue.repository}#${issue.number}`} className="flex items-baseline justify-between gap-4 px-4 py-3 text-sm sm:px-5">
                <Out href={issue.url} className="min-w-0 font-medium break-words">
                  {issue.title}
                </Out>
                <Ago at={issue.created} className="shrink-0 text-muted-foreground" />
              </li>
            ))}
          </ul>
        )}
      </Panel>
      {hub && hub.issues.length >= 100 && <p className="text-sm text-muted-foreground">Only the newest {plural(100, "issue")} are here.</p>}
    </>
  );
}
