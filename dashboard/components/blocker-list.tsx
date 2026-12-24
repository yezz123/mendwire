"use client";

import { CircleAlert, Hourglass } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";

import { Ago, Out } from "@/components/parts";
import { Code } from "@/components/shell";
import type { Blocker } from "@/lib/types";

export function BlockerList({ blockers }: { blockers: Blocker[] }) {
  return (
    <ul className="divide-y">
      {/* One that is solved leaves in front of the person's eyes. */}
      <AnimatePresence initial={false}>
        {blockers.map((blocker) => {
          const Icon = blocker.stops ? CircleAlert : Hourglass;
          return (
            <motion.li key={[blocker.kind, blocker.title, blocker.text].join("|")} exit={{ opacity: 0, height: 0 }} transition={{ duration: 0.2 }} className="overflow-hidden">
              <div className="flex gap-3 px-4 py-3.5 sm:px-5">
                <Icon className={blocker.stops ? "mt-0.5 size-4 shrink-0 text-bad" : "mt-0.5 size-4 shrink-0 text-warn"} aria-label={blocker.stops ? "Stops work" : "Can wait"} />
                <div className="min-w-0 flex-1 space-y-0.5 text-sm">
                  <div className="flex items-baseline justify-between gap-4">
                    <p className="min-w-0 font-medium break-words">{blocker.link ? <Out href={blocker.link}>{blocker.title}</Out> : blocker.title}</p>
                    {blocker.since && <Ago at={blocker.since} className="shrink-0 text-muted-foreground" />}
                  </div>
                  <p className="max-w-prose break-words text-muted-foreground">
                    <Code text={blocker.text} />
                  </p>
                  {blocker.fix && (
                    <p className="max-w-prose break-words">
                      <Code text={blocker.fix} />
                    </p>
                  )}
                </div>
              </div>
            </motion.li>
          );
        })}
      </AnimatePresence>
    </ul>
  );
}
