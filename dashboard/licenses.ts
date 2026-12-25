// The licenses of the packages that the page is made of. They ask that their text
// goes where a copy goes, and a release holds one.

import { existsSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";

interface Package {
  name: string;
  version: string;
  license?: string;
  dependencies?: Record<string, string>;
}

const read = (folder: string): Promise<Package> => Bun.file(join(folder, "package.json")).json();

/** Where a package finds another one: in its own node_modules, or in one further up. */
function find(name: string, from: string): string {
  for (let folder = from; ; folder = dirname(folder)) {
    const found = join(folder, "node_modules", name);
    if (existsSync(join(found, "package.json"))) return found;
    if (folder === dirname(folder)) throw new Error(`${name} is not installed`);
  }
}

/**
 * All packages that the one in this folder needs, and those that they need. Some
 * only help to build the page. A few names too many do no harm, one too few would.
 */
export async function licenses(root: string): Promise<string> {
  const texts = new Map<string, string>();
  const seen = new Set<string>();
  const visit = async (folder: string) => {
    const about = await read(folder);
    if (folder !== root) {
      if (!about.license) throw new Error(`${about.name} does not say which license it has`);
      const title = `${about.name} ${about.version}, ${about.license}`;
      const files = readdirSync(folder).filter((entry) => /^(licen[cs]e|notice)/i.test(entry)).sort();
      const parts = await Promise.all(files.map((entry) => Bun.file(join(folder, entry)).text()));
      texts.set(title, [title, "-".repeat(title.length), ...parts.map((part) => `\n${part.trim()}`)].join("\n"));
    }
    for (const name of Object.keys(about.dependencies ?? {})) {
      const next = find(name, folder);
      if (seen.has(next)) continue;
      seen.add(next);
      await visit(next);
    }
  };
  await visit(root);
  return [...texts].sort(([a], [b]) => a.localeCompare(b)).map(([, text]) => `${text}\n`).join("\n");
}
