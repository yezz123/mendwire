"use client";

// Based on the sidebar of dashboard1 by Shadcnblocks. See NOTICE.md.

import { motion } from "motion/react";
import Link from "next/link";
import { usePathname } from "next/navigation";

import { Mark } from "@/components/logo";
import { groups } from "@/components/pages";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  SidebarTrigger,
  useSidebar,
} from "@/components/ui/sidebar";
import { useLive } from "@/lib/live";

export function AppSidebar() {
  const here = usePathname();
  const { setOpenMobile } = useSidebar();
  const { data: blockers } = useLive("/api/blockers");
  const { data: activity } = useLive("/api/activity");
  const running = activity?.runs.filter((run) => run.state === "running").length ?? 0;
  const badges: Record<string, { value: number; about: string }> = {
    "/blockers/": { value: blockers?.length ?? 0, about: "waiting" },
    "/runs/": { value: running, about: "running" },
  };

  return (
    <Sidebar variant="inset" collapsible="icon">
      <SidebarHeader>
        <div className="flex items-center gap-1 group-data-[collapsible=icon]:flex-col">
          <Link href="/" className="flex min-w-0 items-center gap-2 rounded-md p-1 outline-none focus-visible:ring-2" aria-label="Mendwire, overview">
            <Mark className="size-7 shrink-0" />
            <span className="truncate font-display text-lg font-semibold tracking-tight group-data-[collapsible=icon]:hidden">Mendwire</span>
          </Link>
          <SidebarTrigger className="ml-auto hidden md:inline-flex group-data-[collapsible=icon]:ml-0" />
        </div>
      </SidebarHeader>
      <SidebarContent>
        {groups.map((group) => (
          <SidebarGroup key={group.title}>
            <SidebarGroupLabel>{group.title}</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                {group.pages.map(({ path, name, icon: Icon }) => {
                  const badge = badges[path];
                  return (
                    <SidebarMenuItem key={path}>
                      {here === path && (
                        <motion.span layoutId="here" transition={{ duration: 0.2, ease: "easeOut" }} className="absolute inset-0 rounded-md bg-sidebar-accent" />
                      )}
                      <SidebarMenuButton asChild isActive={here === path} tooltip={name} className="relative bg-transparent data-[active=true]:bg-transparent">
                        <Link href={path} aria-current={here === path ? "page" : undefined} onClick={() => setOpenMobile(false)}>
                          <Icon className={here === path ? "text-primary" : "text-muted-foreground"} aria-hidden="true" />
                          <span>{name}</span>
                        </Link>
                      </SidebarMenuButton>
                      {badge && badge.value > 0 && (
                        <SidebarMenuBadge className="tabular-nums">
                          {badge.value}
                          <span className="sr-only"> {badge.about}</span>
                        </SidebarMenuBadge>
                      )}
                    </SidebarMenuItem>
                  );
                })}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        ))}
      </SidebarContent>
      <SidebarFooter className="px-3 pb-3 text-xs text-muted-foreground group-data-[collapsible=icon]:hidden">
        <p>Only this computer can open this page.</p>
        {activity && <p className="truncate">Version {activity.version}</p>}
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  );
}
