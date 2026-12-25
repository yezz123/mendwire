---
name: dashboard
description: How to change the page of mendwire dashboard, run it with invented data and check it for everybody who uses it. Use when you work in the folder dashboard, in internal/dashboard or in internal/journal, or need a picture of the page.
---

# The dashboard

The page is a Next.js app with shadcn/ui and Motion, built into plain files. `mendwire dashboard` serves them, and answers with data from the journal, from GitHub and from this computer. [Its page in the docs](../../../docs/dashboard.md) says what people see.

## Run it

This shows the page with invented data, without Mendwire and without a key:

```bash
cd dashboard && bun install --frozen-lockfile --ignore-scripts && bun run build && bun run sample
```

It is then on `http://127.0.0.1:4171`. `PORT` changes the port. After a change, build again and load the page again.

## Rules

- **It only reads.** The page cannot start a run or change a setting. It hears whether a key is there, and never the key.
- **Only this computer can open it.** The address holds a new key at every start. Load nothing from another server: fonts, scripts and pictures are part of the build.
- **The journal may hold private code** in the reasons of the agents. Prompts, lines of code and keys stay out of it. Think twice before you add a field.
- **A journal from a workflow is text from a stranger,** because the code of a project could change it. `internal/dashboard/elsewhere.go` limits its size, and `Read` in `internal/journal` drops its links, folders and impossible times. It never hides or replaces something from this computer, so count the two apart. No blocker comes from it.
- **Both sides know the data.** The Go types are in `internal/dashboard`, `internal/journal` and `internal/access`, and the page has them in `dashboard/lib/types.ts`. When a field changes its meaning, raise `Protocol` in Go and in `dashboard/lib/protocol.json`.
- **`mendwire tui` shows the same** in a terminal, from the same `Source` in `internal/dashboard`. When you change what a page says, look at `internal/tui` as well.
- **New data needs an example** in `dashboard/sample.ts`, with invented names such as `acme/shop`.
- **Use the parts that are there,** in `dashboard/components/parts.tsx` and `dashboard/components/ui`. Colors and sizes come from `dashboard/app/globals.css`.
- **Parts by others** keep their terms. Add new ones to `dashboard/NOTICE.md`, and check first that the terms allow it.
- **Keep it calm.** Movement shows that something changed, and stops for people who ask for less motion.

## Check it

```bash
make test-dashboard
```

Then look at each page that you changed, with the invented data:

1. in light and in dark
2. at a width of 320 and of 1280 pixels
3. with the keyboard only: you reach everything, see where you are, and get out again
4. without data, while it loads, and with an error

**With [axe](https://github.com/dequelabs/axe-core):** it finds many problems for people with a screen reader or weak sight. Git ignores the folder `out` in `dashboard`, so nothing of this gets into a commit. In a second terminal, from the top folder, put axe there while the sample runs:

```bash
curl -fsSL https://registry.npmjs.org/axe-core/-/axe-core-4.14.1.tgz | tar -xzOf - package/axe.min.js > dashboard/out/axe.min.js
```

On each page, paste this into the console of the browser:

```js
await new Promise((done) => document.head.append(Object.assign(document.createElement("script"), { src: "/axe.min.js", onload: done })));
(await axe.run()).violations.map(({ id, nodes }) => [id, nodes.map((node) => node.target)]);
```

[ACCESSIBILITY.md](../../../ACCESSIBILITY.md) lists the problems that we know. A change must not add one. When you solve one, take it off the list.

## Pictures

The pictures are in `docs/dashboard`, one in light and one in dark. They show only invented data, and their description in the text says so. Make them again when the page looks different.
