// Builds the page into bin/mendwire-dashboard, where `mendwire dashboard` finds it.

import { cp, rename, rm } from "node:fs/promises";
import { resolve } from "node:path";
import { $ } from "bun";

import protocol from "./lib/protocol.json";
import { licenses } from "./licenses";

const here = import.meta.dir;
const target = resolve(here, "../bin/mendwire-dashboard");

await $`bun next build`.cwd(here).env({ ...process.env, NEXT_TELEMETRY_DISABLED: "1" });
await Bun.write(resolve(here, "out/mendwire.json"), JSON.stringify(protocol));
// The licenses ask that their text goes where the fonts, the block and the packages go.
await cp(resolve(here, "NOTICE.md"), resolve(here, "out/NOTICE.md"));
await Bun.write(resolve(here, "out/LICENSES.txt"), await licenses(here));

// A dashboard that runs now keeps its folder until the new one is complete.
await cp(resolve(here, "out"), `${target}.new`, { recursive: true });
await rm(target, { recursive: true, force: true });
await rename(`${target}.new`, target);
console.log(`Built ${target}`);
