import { afterAll, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
// @ts-expect-error: the one in vendor has no types
import Database from "better-sqlite3";
import { embed } from "../src/embed.ts";
import { indexFacts } from "../src/memory.ts";
import { allKinds as kinds, type Fact, lines } from "../src/protocol.ts";

const folder = mkdtempSync(join(tmpdir(), "mendwire-team-test-"));
afterAll(() => rmSync(folder, { recursive: true }));

const fact = (text: string, more: Partial<Fact> = {}): Fact => ({ kind: "entry", text, file: "a.py", line: 1, ...more });

test("the closest facts come first, by what they say and by their file", async () => {
  const yaml = fact("It reads YAML with safe_load", { file: "src/config.py", line: 7 });
  const uploads = fact("Uploads come in here", { file: "routes/upload.py" });
  const home = join(homedir(), ".mem0");
  const before = existsSync(home);
  const scratch = mkdtempSync(join(folder, "scratch-"));
  const recall = await indexFacts([uploads, yaml], scratch);
  expect(await recall("Which code loads YAML files?", kinds)).toEqual([yaml, uploads]);
  expect(await recall("Look at routes/upload.py", kinds)).toEqual([uploads, yaml]);
  // The index is only for this job, and nothing is written elsewhere.
  expect(readdirSync(scratch)).not.toEqual([]);
  expect(existsSync(home)).toBe(before);
});

test("an agent gets eight facts at most, and only of the kinds it asks for", async () => {
  const many = kinds.flatMap((kind) => Array.from({ length: 50 }, (_, i) => fact(`Fact number${i}`, { kind })));
  const recall = await indexFacts(many, mkdtempSync(join(folder, "scratch-")));
  const found = await recall("number49", ["test"]);
  expect(found).toHaveLength(8);
  expect(await recall("number49", kinds)).toHaveLength(10); // with two decisions
  expect(found[0]).toEqual(fact("Fact number49", { kind: "test" }));
  expect(found.every(({ kind }) => kind === "test")).toBe(true);
  expect((await recall("number49", ["data", "style"])).slice(0, 2).map(({ text }) => text)).toEqual(["Fact number49", "Fact number49"]);
});

test("a decision is found by the package it is about", async () => {
  const text = (name: string) => `The update of \`${name}\` to \`2.0.0\` was closed without merging.`;
  const [next, express] = ["next", "express"].map((name, i): Fact => ({ kind: "decision", text: text(name), link: `https://github.com/acme/web/pull/${i}` }));
  const uploads = fact("Uploads come in here");
  const recall = await indexFacts([uploads, next!, express!], mkdtempSync(join(folder, "scratch-")));
  expect((await recall("Is the request parser of express reachable?", ["decision"]))[0]).toEqual(express!);
  expect(await recall("Is the request parser of express reachable?", ["entry"])).toEqual([uploads]);
  expect((await recall("undefined", kinds)).map(({ text }) => text)).toHaveLength(3); // a missing file is no word
  expect(await recall("undefined", ["decision"])).toEqual(await recall("nothing", ["decision"]));
});

// What people decided says something about one package, and facts about the whole project.
test("decisions take no place of a fact, and only the two closest ones come", async () => {
  const facts = Array.from({ length: 5 }, (_, i) => fact(`The style number${i}`, { kind: "style" }));
  const decisions = Array.from({ length: 12 }, (_, i): Fact => ({
    kind: "decision", text: `The update of \`package${i}\` to \`2.0.${i}\` was closed without merging.`, link: `https://github.com/acme/web/pull/${i}`,
  }));
  const recall = await indexFacts([...decisions, ...facts], mkdtempSync(join(folder, "scratch-")));
  const task = "Adapt the code: the update of package7 to 2.0.7 removed a function";
  for (const about of [task, "package7", "nothing"]) {
    const found = await recall(about, ["style", "test", "decision"]);
    expect(found.filter(({ kind }) => kind === "style").toSorted((a, b) => (a.text < b.text ? -1 : 1))).toEqual(facts);
    expect(found).toHaveLength(7);
    if (about !== "nothing") expect(found.find(({ kind }) => kind === "decision")).toEqual(decisions[7]!);
  }
  expect(await recall(task, ["style", "test"])).toHaveLength(5);
  expect(await recall(task, ["decision"])).toHaveLength(2);

  const many = await indexFacts([...decisions, ...facts, ...facts], mkdtempSync(join(folder, "scratch-")));
  expect(await many(task, ["style", "decision"])).toHaveLength(10);
});

test("a fact is recalled for an unrelated task, when there is room", async () => {
  const known = fact("Never edit generated/schema.go by hand", { kind: "style" });
  const recall = await indexFacts([known], mkdtempSync(join(folder, "scratch-")));
  expect(await recall("Is the yaml parser reachable from the upload route?", kinds)).toEqual([known]);
  expect(await recall("Is the yaml parser reachable from the upload route?", ["test"])).toEqual([]);
});

test("texts with the same words are close to each other", () => {
  const near = (a: string, b: string) => embed(a).reduce((sum, number, i) => sum + number * embed(b)[i]!, 0);
  expect(near("loadConfig", "load config")).toBeCloseTo(1);
  expect(near("load the config", "load a file")).toBeGreaterThan(near("load the config", "send mail"));
  expect(near("", "x")).toBe(0);
});

test("even the first statement on a new database waits for a lock", async () => {
  const path = join(folder, "locked.db");
  const holder = Bun.spawn([process.execPath, join(import.meta.dir, "holder.ts"), path, "500"], { stdout: "pipe", stderr: "inherit" });
  expect((await lines(holder.stdout)[Symbol.asyncIterator]().next()).value).toBe("locked");
  const database = new Database(path);
  expect(() => database.exec("CREATE TABLE notes (text TEXT)")).not.toThrow();
  database.close();
  expect(await holder.exited).toBe(0);
});
