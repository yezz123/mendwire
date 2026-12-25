import type { Fact, Shared } from "./protocol.ts";

/**
 * How alike two facts have to be, from 0 to 1. test/alike.test.ts has the examples
 * behind it. With less, facts count that only have a few words in common. With more,
 * people see fewer of those that agents put in other words, and still see some that
 * say the opposite.
 */
export const score = 0.75;
/** How many repositories have to share a fact. */
const fewest = 3;
const most = 10; // facts to show

/** A fact in the database, and the closest one in each other repository that has one like it. */
export type Place = Pick<Fact, "kind" | "text"> & { id: number; repository: string; alike: readonly number[] };

/**
 * Returns the facts that enough repositories have in common, the most shared first. A
 * group is one fact and those that are like it, because a chain of facts that are each
 * like the next one can end at something else.
 */
export function share(facts: readonly Place[]): Shared[] {
  const left = new Map(facts.map((fact) => [fact.id, fact]));
  const shared: Shared[] = [];
  while (shared.length < most) {
    let [best, count]: [Place | undefined, number] = [undefined, fewest - 1];
    for (const fact of left.values()) {
      const repositories = 1 + fact.alike.reduce((sum, id) => sum + Number(left.has(id)), 0);
      if (repositories > count) [best, count] = [fact, repositories];
    }
    if (!best) break;
    const group = [best, ...best.alike.flatMap((id) => left.get(id) ?? [])];
    shared.push({ kind: best.kind, text: best.text, repositories: group.map(({ repository }) => repository).sort() });
    for (const { id } of group) left.delete(id);
  }
  return shared;
}
