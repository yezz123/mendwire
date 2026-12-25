import { Activity, Bot, ChartColumnStacked, GitPullRequest, KeyRound, LayoutDashboard, ListChecks, type LucideIcon, ScrollText, TriangleAlert } from "lucide-react";

type Page = { path: string; name: string; about: string; icon: LucideIcon };

export const groups: { title: string; pages: Page[] }[] = [
  {
    title: "Work",
    pages: [
      { path: "/", name: "Overview", about: "What Mendwire does, and what waits for you", icon: LayoutDashboard },
      { path: "/blockers/", name: "Blockers", about: "What waits for you", icon: TriangleAlert },
      { path: "/triage/", name: "Triage", about: "What is wrong in your projects, and what matters", icon: ListChecks },
      { path: "/pulls/", name: "Pull requests", about: "What is open on GitHub", icon: GitPullRequest },
    ],
  },
  {
    title: "Behind it",
    pages: [
      { path: "/runs/", name: "Runs", about: "The commands, here and in workflows", icon: Activity },
      { path: "/agents/", name: "Agents", about: "Who works on what, and how far it is", icon: Bot },
      { path: "/usage/", name: "Usage", about: "Tokens and what they cost", icon: ChartColumnStacked },
      { path: "/logs/", name: "Logs", about: "The messages of the commands", icon: ScrollText },
      { path: "/access/", name: "Access", about: "The keys and programs that Mendwire needs", icon: KeyRound },
    ],
  },
];

export const pageAt = (path: string) => groups.flatMap((group) => group.pages).find((page) => page.path === path);
