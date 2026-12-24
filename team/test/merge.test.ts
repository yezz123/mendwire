import { expect, test } from "bun:test";
import { merge, type Stored } from "../src/merge.ts";
import type { StoredFact } from "../src/protocol.ts";

const limits = { added: 3, kept: 5 };
const fact = (text: string, day = 1, more: Partial<StoredFact> = {}): StoredFact => ({
  kind: "entry", text, file: "api/files.go", line: 41, proof: "a hash", learned: `2026-12-${String(day).padStart(2, "0")}`, ...more,
});
const stored = (id: string, ...rest: Parameters<typeof fact>): Stored => ({ id, ...fact(...rest) });

/** What the database holds after a push, the oldest first. */
function after(before: readonly Stored[], facts: readonly StoredFact[], number = "new"): Stored[] {
  const { add, drop } = merge(before, facts, limits);
  return [...before.filter(({ id }) => !drop.includes(id)), ...add.map((one, i) => ({ id: `${number}${i}`, ...one }))];
}
const texts = (facts: readonly StoredFact[]) => facts.map(({ text }) => text);

const uploads = "Uploads come in through POST /files.";

// A lost fact is worse than a double one, so only signs that carry no meaning may
// differ. No other word, no other order, and no other sign.
test.each([
  [uploads, "uploads come in through `POST /files`", true],
  [uploads, "Uploads  come in\u00a0through `POST` /files", true],
  [uploads, "Uploads: come in, through “POST /files”;", false],
  ["The values are separated by `;`, not by `,`.", "The values are separated by `,`, not by `;`.", false],
  ["Names with `:` are refused.", "Names with `;` are refused.", false],
  ["Paths with `..` are refused.", "Paths with `.` are refused.", false],
  ["The tests run with `go test ./...`", "The tests run with `go test ./`", false],
  ["Strings use ' and not \"", "Strings use \" and not '", false],
  ["The page needs role!=admin.", "The page needs `role != admin`", true],
  ["Müşteriler ödemeyi burada yapar.", "müşteriler ödemeyi burada yapar", true],
  ["Tokens are checked in the gateway but not in the worker.", "Tokens are checked in the worker but not in the gateway.", false],
  ["The page needs role != admin.", "The page needs role == admin.", false],
  ["The page needs role != admin.", "The page needs role = admin.", false],
  ["The names are encrypted before they go to the archive.", "The names are not encrypted before they go to the archive.", false],
  ["A visitor (not an admin) can upload.", "A visitor, not an admin can upload.", false],
  ["Version 1.2 is needed.", "Version 12 is needed.", false],
  ["The limit is 5.", "The limit is -5.", false],
  ["Paths with ../ are refused.", "Paths with / are refused.", false],
  ["Only .env is read.", "Only env is read.", false],
  ["It listens on ::1.", "It listens on 1.", false],
  [uploads, "Uploads come in through PUT /files.", false],
  [uploads, "Uploads come in through POST /files?", false],
  [uploads, "File uploads arrive through POST /files.", false], // it is the same, but nobody can tell
  ["!", "?", false],
])("%s and %s", (old, now, same) => {
  const { add, drop, replaced } = merge([stored("old", old, 1)], [fact(now, 2)], limits);
  expect({ add: texts(add), drop, replaced }).toEqual({ add: [now], drop: same ? ["old"] : [], replaced: same ? 1 : 0 });
});

test("the same words about another file or of another kind are another fact", () => {
  const other = "Uploads come in through `POST /files`";
  expect(merge([stored("old", uploads)], [fact(other, 2, { file: "web/files.go" })], limits)).toMatchObject({ drop: [], added: 1 });
  expect(merge([stored("old", uploads)], [fact(other, 2, { kind: "test" })], limits)).toMatchObject({ drop: [], added: 1 });
});

test("the same text takes the new place of a line that moved to another file", () => {
  const moved = fact(uploads.toUpperCase(), 2, { file: "web/files.go" });
  expect(merge([stored("old", uploads)], [moved], limits)).toMatchObject({ add: [moved], drop: ["old"], added: 1, replaced: 1 });
});

test("an older fact, or one of the same day, is known", () => {
  for (const day of [3, 4]) {
    expect(merge([stored("old", uploads, 4)], [fact("Uploads come in through `POST /files`", day)], limits)).toMatchObject({ add: [], drop: [], known: 1 });
  }
});

test("the later one of two facts in the folder stays, wherever it stands", () => {
  const early = fact(uploads, 1), late = fact("Uploads come in through `POST /files`", 2), last = fact("uploads come in through POST /files", 2);
  expect(merge([], [early, late], limits)).toMatchObject({ add: [late], known: 1 });
  expect(merge([], [late, early], limits)).toMatchObject({ add: [late], known: 1 });
  expect(merge([], [early, late, last], limits)).toMatchObject({ add: [last], known: 2 });
});

test("a push takes the latest facts and stores the oldest of them first", () => {
  const facts = ["a", "b", "c", "d", "e"].map((text, i) => fact(text, i < 2 ? 9 : 5 - i));
  expect(merge([], facts, limits)).toMatchObject({ add: [facts[2], facts[0], facts[1]], added: 3, dropped: 2 });
});

test("what a broken push left twice becomes one again", () => {
  const both = [stored("old", uploads, 1), stored("new", "Uploads come in through `POST /files`", 2)];
  expect(merge(both, [fact(both[1]!.text, 2)], limits)).toMatchObject({ add: [], drop: ["old"], known: 1, replaced: 0 });
});

// The server can still store a fact after the push that sent it has given up.
test("a fact that is stored twice on one day becomes one again", () => {
  const both = [stored("a", uploads, 2), stored("b", uploads, 2)];
  expect(merge(both, [fact(uploads, 2)], limits)).toMatchObject({ add: [], drop: ["a"], known: 1, removed: 0 });
  expect(merge(both, [], limits)).toMatchObject({ add: [], drop: ["a"], removed: 0 });
});

test("the oldest facts make room, and an even older one does not come in", () => {
  const before = ["a", "b", "c", "d", "e"].map((text, i) => stored(text, text, 10 + i));
  expect(merge(before, [fact("new", 20)], limits)).toMatchObject({ drop: ["a"], added: 1, removed: 1 });
  expect(merge(before, [fact("ancient", 1)], limits)).toMatchObject({ add: [], drop: [], added: 0, dropped: 1, removed: 0 });
});

// With three ways to say the same in two files and on a few days, a push meets
// facts that are the same as two others, which are not the same as each other.
test("the same folder never changes anything the second time", () => {
  let seed = 7;
  const pick = (count: number) => (seed = (seed * 48271) % 2147483647) % count;
  const some = (count: number) => Array.from({ length: count }, () => fact(["Uploads: here.", "uploads here", "Uploads `here`"][pick(3)]!, 1 + pick(4), { file: `${pick(2)}.go` }));
  for (let round = 0; round < 3000; round++) {
    const before = some(pick(5)).map((one, i) => ({ id: `${i}`, ...one }));
    const facts = some(pick(4)); // no more than one push can add
    const once = after(before, facts);
    const again = merge(once, facts, limits);
    expect({ before, facts, add: again.add, drop: again.drop }).toEqual({ before, facts, add: [], drop: [] });
  }
});
