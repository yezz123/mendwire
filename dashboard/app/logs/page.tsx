"use client";

import { cn } from "cn";
import { Search } from "lucide-react";
import { useDeferredValue, useState } from "react";

import { Choice, Empty, Loading, Missing, Panel, Where } from "@/components/parts";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { date, plural, time } from "@/lib/format";
import { useLive } from "@/lib/live";

const step = 200;
const words: Record<string, { name: string; tone: string }> = {
  ERROR: { name: "Error", tone: "text-bad" },
  WARN: { name: "Warning", tone: "text-warn" },
  INFO: { name: "Info", tone: "text-muted-foreground" },
  DEBUG: { name: "Debug", tone: "text-muted-foreground" },
};

export default function Logs() {
  const { data } = useLive("/api/logs");
  const [level, setLevel] = useState<"all" | "problems">("all");
  const [text, setText] = useState("");
  const [most, setMost] = useState(step);
  const wanted = useDeferredValue(text).trim().toLowerCase();
  const found = (data ?? []).filter(
    (line) =>
      (level === "all" || line.level === "WARN" || line.level === "ERROR") &&
      (!wanted || [line.command, line.place ? "github" : "this computer", line.message, ...(line.values ?? []).flatMap((value) => [value.name, value.text])].join(" ").toLowerCase().includes(wanted)),
  );

  return (
    <>
      <Missing />
      <Panel
        title="Messages"
        about={data && `${plural(found.length, "message")}, the newest first`}
        flush
        action={
          <div className="flex flex-wrap items-center gap-3">
            <Choice label="Level" value={level} onChange={setLevel} options={[{ value: "all", name: "All" }, { value: "problems", name: "Warnings and errors" }]} />
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
              <Input type="search" value={text} onChange={(event) => setText(event.target.value)} aria-label="Find in the messages" placeholder="Find a package or text" className="h-9 w-56 pl-8" />
            </div>
          </div>
        }
      >
        {!data ? (
          <Loading lines={5} />
        ) : found.length === 0 ? (
          <Empty title={data.length ? "No message like this" : "No messages yet"} />
        ) : (
          <>
            <ol className="divide-y text-sm">
              {found.slice(0, most).map((line, index) => {
                const word = words[line.level] ?? { name: line.level, tone: "text-muted-foreground" };
                return (
                  <li key={`${line.run}-${line.time}-${index}`} className="grid gap-x-4 gap-y-0.5 px-4 py-2.5 sm:grid-cols-[5rem_4.5rem_6rem_1fr] sm:px-5">
                    <time dateTime={line.time} title={date(line.time)} className="text-muted-foreground tabular-nums">
                      {time(line.time)}
                    </time>
                    <span className={cn("font-medium", word.tone)}>{word.name}</span>
                    <span className="text-muted-foreground">
                      {line.command}
                      {line.place && (
                        <span className="ml-1 whitespace-nowrap sm:ml-0 sm:block">
                          on <Where place={line.place} />
                        </span>
                      )}
                    </span>
                    <div className="min-w-0">
                      <p className="break-words">{line.message}</p>
                      {line.values && line.values.length > 0 && (
                        <p className="text-muted-foreground">
                          {line.values.map((value) => (
                            <span key={value.name} className="mr-4 inline-block max-w-full break-words">
                              {value.name}: <span className="text-foreground">{value.text}</span>
                            </span>
                          ))}
                        </p>
                      )}
                    </div>
                  </li>
                );
              })}
            </ol>
            {found.length > most && (
              <div className="border-t p-3 text-center">
                <Button variant="outline" size="sm" onClick={() => setMost(most + step)}>
                  Show older messages
                </Button>
              </div>
            )}
          </>
        )}
      </Panel>
    </>
  );
}
