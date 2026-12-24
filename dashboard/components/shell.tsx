"use client";

// Based on the frame of dashboard1 by Shadcnblocks. See NOTICE.md.

import { MotionConfig } from "motion/react";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";

import { AppSidebar } from "@/components/app-sidebar";
import { pageAt } from "@/components/pages";
import { SidebarProvider, SidebarTrigger } from "@/components/ui/sidebar";
import { TooltipProvider } from "@/components/ui/tooltip";
import { type Problem, useLive } from "@/lib/live";

const problems: Record<Problem, string> = {
  gone: "The command `mendwire dashboard` has stopped, so this page shows what it knew last. Start it again, and open the address that it prints.",
  key: "This page belongs to an earlier start of `mendwire dashboard`. Open the address that the command printed last.",
  broken: "Mendwire cannot read its journal right now. This page tries again by itself.",
};

export function Shell({ children }: { children: ReactNode }) {
  const page = pageAt(usePathname());
  const { problem } = useLive("/api/activity");
  return (
    <MotionConfig reducedMotion="user">
      <TooltipProvider delayDuration={200}>
        <SidebarProvider className="bg-sidebar">
          <a
            href="#main"
            className="sr-only focus:not-sr-only focus:absolute focus:top-4 focus:left-4 focus:z-50 focus:rounded-md focus:bg-background focus:px-3 focus:py-2 focus:text-sm focus:ring-2 focus:ring-ring"
          >
            Skip to the content
          </a>
          <AppSidebar />
          <div className="h-svh w-full min-w-0 overflow-hidden md:p-2">
            <div className="flex h-full flex-col overflow-hidden bg-background md:rounded-xl md:border">
              <header className="flex shrink-0 items-center gap-3 border-b px-4 py-3 sm:px-6">
                <SidebarTrigger className="md:hidden" />
                <h1 className="text-lg font-semibold tracking-tight">{page?.name ?? "Not found"}</h1>
                <p className="hidden truncate text-sm text-muted-foreground sm:block">{page?.about}</p>
              </header>
              {problem && (
                <p role="alert" className="shrink-0 border-b bg-accent px-4 py-2.5 text-sm text-pretty sm:px-6">
                  <Code text={problems[problem]} />
                </p>
              )}
              <main id="main" tabIndex={-1} className="flex-1 overflow-y-auto p-4 outline-none sm:p-6">
                <div className="mx-auto max-w-7xl space-y-6">{children}</div>
              </main>
            </div>
          </div>
        </SidebarProvider>
      </TooltipProvider>
    </MotionConfig>
  );
}

/** Shows the parts between backticks as code. */
export function Code({ text }: { text: string }) {
  return text.split("`").map((part, index) =>
    index % 2 ? (
      <code key={index} className="rounded bg-muted px-1 py-0.5 text-[0.9em] break-words">
        {part}
      </code>
    ) : (
      part
    ),
  );
}
