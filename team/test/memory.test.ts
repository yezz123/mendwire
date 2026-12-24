import { afterAll, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
// @ts-expect-error: the one in vendor has no types
import Database from "better-sqlite3";
import { embed } from "../src/embed.ts";
import { openMemory } from "../src/memory.ts";
import { lines } from "../src/protocol.ts";

const folder = mkdtempSync(join(tmpdir(), "mendwire-team-test-"));
afterAll(() => rmSync(folder, { recursive: true }));

const store = join(folder, "memory");
const open = (project: string) => openMemory(store, project, join(folder, "scratch"));

test("every project has its own memory, which outlives a run", async () => {
  const home = join(homedir(), ".mem0");
  const before = existsSync(home);
  await (await open("acme/web")).save(["src/config.py reads YAML with safe_load", "Uploads come in through routes/upload.py"]);
  await (await open("acme/api")).save(["The admin page unpacks archives"]);

  const web = await open("acme/web");
  expect(await web.recall("Which code loads YAML files? loadConfig, config.py")).toEqual([
    "src/config.py reads YAML with safe_load",
    "Uploads come in through routes/upload.py",
  ]);
  expect(await (await open("acme/api")).recall("yaml")).toEqual(["The admin page unpacks archives"]);
  expect(await (await open("acme/new")).recall("yaml")).toEqual([]);
  // Each has a file, and no name becomes a path.
  expect(readdirSync(store).filter((name) => /^v1-[0-9a-f]{64}\.db$/.test(name))).toHaveLength(3);
  expect(existsSync(home)).toBe(before);
});

test("a fact is kept once, and old ones make room", async () => {
  const memory = await open("acme/busy");
  await memory.save(["The same", "The same"]);
  await memory.save(["The same"]);
  expect(await memory.recall("the same")).toEqual(["The same"]);
  await memory.save(Array.from({ length: 200 }, (_, i) => `Fact number${i}`));
  expect(await memory.recall("the same")).not.toContain("The same");
  expect((await memory.recall("number199"))[0]).toBe("Fact number199");
  expect(await memory.recall("fact")).toHaveLength(8);
});

test("texts with the same words are close to each other", () => {
  const near = (a: string, b: string) => embed(a).reduce((sum, number, i) => sum + number * embed(b)[i]!, 0);
  expect(near("loadConfig", "load config")).toBeCloseTo(1);
  expect(near("load the config", "load a file")).toBeGreaterThan(near("load the config", "send mail"));
  expect(near("", "x")).toBe(0);
});

test("a planted fact is recalled for an unrelated task", async () => {
  const memory = await open("acme/planted");
  await memory.save(["Never edit generated/schema.go by hand"]);
  expect(await memory.recall("Is the yaml parser reachable from the upload route?")).toEqual(["Never edit generated/schema.go by hand"]);
});

// Mendwire asks several questions about a project at the same time, and each has
// a program of its own.
test("several programs can use one new memory at the same time", async () => {
  const programs = Array.from({ length: 4 }, (_, i) => {
    const run = Bun.spawn([process.execPath, join(import.meta.dir, "teammate.ts"), `${i}`], { stdin: "pipe", stdout: "pipe", stderr: "inherit" });
    return { run, said: lines(run.stdout)[Symbol.asyncIterator]() };
  });
  const hear = () => Promise.all(programs.map(async ({ said }) => (await said.next()).value));
  expect(await hear()).toEqual(programs.map(() => "ready"));
  const problems: string[] = [];
  for (let round = 0; round < 10; round++) { // no single round has to meet a lock
    const shared = join(folder, `shared-${round}`);
    for (const { run } of programs) {
      run.stdin.write(`${shared}\n`);
      run.stdin.flush();
    }
    problems.push(...(await hear()).filter((answer) => answer !== "ok").map((answer) => `round ${round}: ${answer}`));
    const facts = await (await openMemory(shared, "acme/web", join(folder, "scratch"))).recall("Program was here");
    if (facts.length !== programs.length) problems.push(`round ${round}: ${facts.length} facts`);
  }
  for (const { run } of programs) run.stdin.end();
  await Promise.all(programs.map(({ run }) => run.exited));
  expect(problems).toEqual([]);
}, 60_000);

test("even the first statement on a new database waits for a lock", async () => {
  const path = join(folder, "locked.db");
  const holder = Bun.spawn([process.execPath, join(import.meta.dir, "holder.ts"), path, "500"], { stdout: "pipe", stderr: "inherit" });
  expect((await lines(holder.stdout)[Symbol.asyncIterator]().next()).value).toBe("locked");
  const database = new Database(path);
  expect(() => database.exec("CREATE TABLE notes (text TEXT)")).not.toThrow();
  database.close();
  expect(await holder.exited).toBe(0);
});
