import type { Pushed, StoredFact } from "./protocol.ts";

/** A fact, and the moment since which the database has it, or one that says the same. */
type Dated = StoredFact & { since?: string };

/** A fact in the database, with its ID there. */
export type Stored = Dated & { id: string };

/** What a push changes for one repository. */
export interface Changes extends Omit<Pushed, "name"> {
  /** The facts to store, the oldest first. */
  add: Dated[];
  /** The IDs of those to delete, once the others are stored. */
  drop: string[];
}

/**
 * Compares what the database knows about one repository with what a push brings. The
 * same facts can come again: then nothing changes, unless there were more new ones than
 * one push may add. Decisions count only when Mendwire has read all of them.
 */
export function merge(stored: readonly Stored[], pushed: readonly StoredFact[], limits: { added: number; kept: number }, decided = false): Changes {
  const facts = compare(stored.filter(isOther), pushed.filter(isOther), limits);
  if (!decided) return facts;
  const decisions = replace(stored.filter(isDecision), pushed.filter(isDecision));
  return {
    add: [...facts.add, ...decisions.add],
    drop: [...facts.drop, ...decisions.drop],
    added: facts.added + decisions.added,
    replaced: facts.replaced + decisions.replaced,
    known: facts.known + decisions.known,
    dropped: facts.dropped,
    removed: facts.removed + decisions.removed,
  };
}

const isDecision = ({ kind }: StoredFact): boolean => kind === "decision";
const isOther = (fact: StoredFact): boolean => !isDecision(fact);

/** Makes the stored decisions the same as those on GitHub. One that is missing there is no longer true. */
function replace(stored: readonly Stored[], now: readonly StoredFact[]): Changes {
  const left = [...stored];
  const add = now.filter((one) => {
    const place = left.findIndex(({ link, text, learned }) => link === one.link && text === one.text && learned === one.learned);
    if (place >= 0) left.splice(place, 1);
    return place < 0;
  });
  const about = (facts: readonly StoredFact[], { link }: StoredFact) => facts.some((other) => other.link === link);
  return {
    add,
    drop: left.map(({ id }) => id),
    added: add.length,
    replaced: add.filter((one) => about(left, one)).length,
    known: now.length - add.length,
    dropped: 0,
    removed: left.filter((one) => !about(now, one)).length,
  };
}

function compare(stored: readonly Stored[], pushed: readonly StoredFact[], limits: { added: number; kept: number }): Changes {
  // The server can still store a fact after the push that sent it has given up. The
  // next push then stores it again.
  let shelf = stored.map(entry).filter((one, i, all) => !all.slice(i + 1).some((other) => isTheSame(one, other)));
  const add: Entry[] = [];
  const replacing = new Set<Entry>();
  const settled: Entry[] = []; // those of the push that are in the database now
  let [known, dropped] = [0, 0];
  // The later one of two that say the same is the one to keep, and the latest
  // ones count when there are too many.
  for (const one of latestFirst(pushed.map(entry))) {
    const same = shelf.filter((other) => saysTheSame(one, other));
    const older = same.filter(({ fact }) => fact.learned < one.fact.learned);
    if (older.length < same.length || settled.some((other) => saysTheSame(one, other))) {
      known++; // an older one is only there when a push broke
    } else if (add.length === limits.added) {
      dropped++;
      continue;
    } else {
      const since = older.flatMap(({ fact }) => fact.since ?? []).sort()[0];
      if (since) one.fact = { ...one.fact, since };
      add.unshift(one);
      if (older.length > 0) replacing.add(one);
    }
    settled.push(one);
    shelf = shelf.filter((other) => !older.includes(other));
  }
  const stay = new Set(latestFirst([...shelf, ...add]).slice(0, limits.kept));
  const added = add.filter((one) => stay.has(one));
  return {
    add: added.map(({ fact }) => fact),
    drop: stored.filter((fact) => ![...stay].some((one) => one.fact === fact)).map(({ id }) => id),
    added: added.length,
    replaced: added.filter((one) => replacing.has(one)).length,
    known,
    dropped: dropped + add.length - added.length,
    removed: shelf.filter((one) => !stay.has(one)).length,
  };
}

/** A fact with what decides whether another one says the same. */
interface Entry {
  fact: Dated;
  text: string;
  words: string;
}

const entry = (fact: Dated): Entry => ({
  fact,
  text: JSON.stringify([fact.kind, fact.text.toLowerCase().split(/\s+/).join(" ").trim()]),
  words: JSON.stringify([fact.kind, fact.file, words(fact.text)]),
});

/**
 * Two facts of one kind say the same when they have the same text, because a line
 * can move to another file. About the same file, they can also differ in signs
 * that carry no meaning. When in doubt they do not say the same: a lost fact is
 * worse than a double one.
 */
const saysTheSame = (a: Entry, b: Entry): boolean => a.text === b.text || a.words === b.words;

const isTheSame = (a: Entry, b: Entry): boolean => a.text === b.text && a.words === b.words && a.fact.learned === b.fact.learned;

/**
 * Splits a text into its words and signs. Letter case, spaces, backticks and the
 * full stop at the very end carry no meaning. Every other sign counts, because
 * != is not ==, and a file with ; between its values is not one with a comma.
 */
const words = (text: string): string[] =>
  text
    .toLowerCase()
    .replaceAll("`", "")
    .replace(/(?<=[\p{L}\p{N})])\.\s*$/u, "")
    .match(/[\p{L}\p{M}\p{N}]+|\S/gu) ?? [];

/** Of two from one day, the one further back in the list is the later one. */
const latestFirst = (entries: readonly Entry[]): Entry[] =>
  entries.toReversed().sort(({ fact: a }, { fact: b }) => (a.learned < b.learned ? 1 : a.learned > b.learned ? -1 : 0));
