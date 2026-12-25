"use client";

import { Ago, Badge, cell, Empty, Loading, Out, Panel, Table, Where } from "@/components/parts";
import { Code } from "@/components/shell";
import { Button } from "@/components/ui/button";
import { lasted, plural } from "@/lib/format";
import { useLive, useNow } from "@/lib/live";

const most = 500;

export default function Pulls() {
  const now = useNow();
  const { data: hub, again, busy } = useLive("/api/github");
  const { data: activity } = useLive("/api/activity");
  const last = activity?.runs.find((run) => run.start.command === "run" && run.state !== "running");
  const updates = last?.updates ?? [];

  if (hub?.repositories === 0) {
    return (
      <Panel title="Open pull requests" flush>
        <Empty title="No mendwire.yml here">
          <Code text="Start `mendwire dashboard` in the folder with your mendwire.yml, or name the file with `--config`. Then this page shows the pull requests of its repositories." />
        </Empty>
      </Panel>
    );
  }
  return (
    <>
      {hub && hub.problems.length > 0 && (
        <Panel title="GitHub did not answer everything" flush>
          <ul className="divide-y text-sm">
            {hub.problems.map((problem) => (
              <li key={problem} className="px-4 py-3 break-words sm:px-5">
                {problem}
              </li>
            ))}
          </ul>
        </Panel>
      )}
      <Panel
        title="Open pull requests"
        about={hub && `By Mendwire, in ${plural(hub.repositories, "repository", "repositories")}`}
        flush
        action={
          <Button variant="outline" size="sm" onClick={() => void again()} disabled={busy}>
            Ask GitHub again
          </Button>
        }
      >
        {!hub ? (
          <Loading />
        ) : hub.pulls.length === 0 ? (
          <Empty title="No open pull requests">
            <Code text="`mendwire publish` opens them for the updates of the last run." />
          </Empty>
        ) : (
          <Table label="Open pull requests" head={["Pull request", "Checks", "Opened"]}>
            {hub.pulls.map((pull) => (
              <tr key={pull.repository + pull.number}>
                <td className={`${cell} min-w-44`}>
                  <Out href={pull.url} className="font-medium">
                    {pull.title}
                  </Out>
                  <p className="text-muted-foreground">
                    {pull.repository}#{pull.number}
                    {pull.draft && ", draft"}
                  </p>
                </td>
                <td className={cell}>
                  <Badge state={pull.checks} />
                </td>
                <td className={cell}>
                  <Ago at={pull.created} className="text-muted-foreground" />
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Panel>

      <Panel title="Updates of the last run" about={last?.place ? <>What it prepared, tested and could not do, on <Where place={last.place} /></> : "What it prepared, tested and could not do"} flush>
        {!activity ? (
          <Loading />
        ) : updates.length === 0 ? (
          <Empty title="No updates">
            <Code text="`mendwire run` prepares them, on this computer or in a workflow." />
          </Empty>
        ) : (
          <Table label="Updates of the last run" head={["Package", "Result", "Tests before", "Tests after", "Repository"]}>
            {updates.slice(0, most).map((update, index) => (
              <tr key={[update.repository, update.ecosystem, update.package, index].join("|")}>
                <td className={`${cell} min-w-44`}>
                  <p className="font-medium">{update.package}</p>
                  <p className="text-muted-foreground">
                    {update.from}
                    {update.to && ` to ${update.to}`}
                  </p>
                </td>
                <td className={cell}>
                  <Badge state={update.status} />
                  {update.reason && <p className="max-w-xs text-pretty text-muted-foreground">{update.reason}</p>}
                </td>
                <td className={cell}>{update.tests_before ? <Badge state={update.tests_before} /> : "Not run"}</td>
                <td className={cell}>{update.tests_after ? <Badge state={update.tests_after} /> : "Not run"}</td>
                <td className={cell}>{update.repository}</td>
              </tr>
            ))}
          </Table>
        )}
        {updates.length > most && <p className="border-t px-4 py-3 text-sm text-muted-foreground sm:px-5">Only the first {most} are here.</p>}
      </Panel>

      {hub && hub.workflows.length > 0 && (
        <Panel title="Workflow runs" about={`In ${hub.workflows[0]?.repository}, on GitHub Actions`} flush>
          <Table label="Workflow runs" head={["Workflow", "State", "Started", "Time"]}>
            {hub.workflows.map((run) => (
              <tr key={run.url + run.started}>
                <td className={cell}>
                  <Out href={run.url} className="font-medium">
                    {run.name}
                  </Out>
                  <p className="text-muted-foreground">{run.title}</p>
                </td>
                <td className={cell}>
                  <Badge state={run.state}>{run.state === "none" ? "Skipped" : undefined}</Badge>
                </td>
                <td className={cell}>
                  <Ago at={run.started} className="text-muted-foreground" />
                </td>
                <td className={`${cell} whitespace-nowrap tabular-nums`}>{lasted(run.started, run.ended, now)}</td>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
    </>
  );
}
