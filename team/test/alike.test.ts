import { expect, test } from "bun:test";
import { type Place, score, share } from "../src/alike.ts";
import { embed } from "../src/embed.ts";

const near = (a: string, b: string) => {
  const [x, y] = [embed(a), embed(b)];
  return x.reduce((sum, number, i) => sum + number * y[i]!, 0);
};

// The score is where most of the facts that agents put in slightly other words are
// still alike. No score can tell a fact from its opposite, so a person has to.
test.each([
  ["Uploads come in through POST /files.", "Uploads come in through `POST /files`", true],
  ["Handlers get the user from the header X-User-Id, which the gateway sets.", "The handler reads the user from the header X-User-Id that the gateway sets.", true],
  ["Handlers get the user from the header X-User-Id, which the gateway sets.", "The user comes from the X-User-Id header set by the gateway.", true],
  ["Errors are wrapped with fmt.Errorf and %w.", "Errors are wrapped with `fmt.Errorf` and `%w`, never returned as they are.", true],
  ["The tests need a running Redis.", "The tests need a running Redis on port 6379.", true],
  ["The tests run with `make test`, which starts Postgres in Docker.", "Tests run with `make test`, and it starts a Postgres in Docker first.", true],
  // These are not the same, and a person has to see it.
  ["Every route is behind the login of the gateway.", "No route is behind the login of the gateway.", true],
  ["The tests need a running Redis.", "The tests need a running Postgres.", true],
  // These are the same, and nobody finds them.
  ["Every route is behind the login of the gateway.", "Every request goes through the login of the gateway first.", false],
  ["The tests need a running Redis.", "Tests need Redis to run.", false],
  // A little lower, and these would be alike.
  ["The API reads the config from the environment.", "The API sends the report to the bank.", false],
  ["Payments are stored in the table payments, with the card number encrypted.", "Patients are stored in the table patients, with the name encrypted.", false],
  ["Errors are wrapped with fmt.Errorf and %w.", "Errors are logged with slog and then returned.", false],
])("%s and %s", (a, b, alike) => {
  expect(near(a, b) >= score).toBe(alike);
});

/** Facts, each with a letter as its text and those that are the closest ones in other repositories. */
const places = (of: Record<string, [string, string]>): Place[] => {
  const letters = Object.keys(of);
  return letters.map((text, id) => ({ id, kind: "entry", text, repository: of[text]![0], alike: [...of[text]![1]].map((letter) => letters.indexOf(letter)) }));
};
const three = ["acme/api", "acme/shop", "acme/web"];

test("a fact counts when three repositories have it, and two are too few", () => {
  const facts = places({ a: ["acme/web", "bc"], b: ["acme/api", "ac"], c: ["acme/shop", "ab"], d: ["acme/web", "e"], e: ["acme/api", "d"] });
  expect(share(facts)).toEqual([{ kind: "entry", text: "a", repositories: three }]);
});

// Otherwise a chain of small differences could join facts that have nothing in common.
test("everything in a group is like the one that is shown", () => {
  const facts = places({ a: ["acme/a", "b"], b: ["acme/b", "ac"], c: ["acme/c", "bd"], d: ["acme/d", "ce"], e: ["acme/e", "d"] });
  expect(share(facts)).toEqual([{ kind: "entry", text: "b", repositories: ["acme/a", "acme/b", "acme/c"] }]);
});

// The closest fact of b in acme/web is a, and that of a in acme/api is not b.
test("a fact counts for one group only", () => {
  const facts = places({ a: ["acme/web", "cd"], b: ["acme/api", "ad"], c: ["acme/api", "ad"], d: ["acme/shop", "ac"] });
  expect(share(facts)).toEqual([{ kind: "entry", text: "a", repositories: three }]);
});

test("the ten facts that the most repositories share are shown, and that is all", () => {
  const groups = Array.from({ length: 12 }, (_, group) => Array.from({ length: 3 + group }, (_, i) => ({ id: group * 100 + i, group, i })));
  const facts = groups.flatMap((group) =>
    group.map(({ id, group: number, i }): Place => ({ id, kind: "entry", text: `${number}-${i}`, repository: `acme/r${i}`, alike: group.map((other) => other.id).filter((other) => other !== id) })),
  );
  expect(share(facts).map(({ text, repositories }) => [text, repositories.length])).toEqual(Array.from({ length: 10 }, (_, i) => [`${11 - i}-0`, 14 - i]));
});

// The two others are not like each other, and still say the same as the first one.
test("a fact between two others makes a group with both", () => {
  const [a, b, c] = [
    "Handlers read the user from the header X-User-Id.",
    "Handlers read the user from the header X-User-Id, which our gateway sets after login.",
    "All handlers read the user from the header X-User-Id and never trust any cookie.",
  ];
  expect([near(a!, b!), near(a!, c!), near(b!, c!)].map((likeness) => likeness >= score)).toEqual([true, true, false]);
  const facts = places({ b: ["acme/api", "a"], a: ["acme/web", "bc"], c: ["acme/shop", "a"] });
  expect(share(facts)).toEqual([{ kind: "entry", text: "a", repositories: three }]);
});
