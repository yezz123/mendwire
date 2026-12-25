// The facts of all repositories in a Postgres with pgvector. Only this file talks
// to the database.
import type { Memory } from "mem0ai/oss";
import { Client } from "pg";
import { Refusal, type Settings, settings } from "./address.ts";
import { type Place, score, share } from "./alike.ts";
import { dimensions } from "./embed.ts";
import { startMem0 } from "./memory.ts";
import { merge, type Stored } from "./merge.ts";
import type { Pushed, Shared, StoreAnswer, StoredFact, StoreRequest } from "./protocol.ts";

const connecting = 10_000; // milliseconds
const idling = 120_000;
const day = 86_400_000;

/** Does what one request asks. */
export async function store(request: StoreRequest): Promise<StoreAnswer> {
  const clock = new Clock(request.limits.seconds);
  const access = settings(request.address, request.ca);
  const client = await clock.watch(connect(access));
  const answer =
    request.action === "pull"
      ? { pulled: await clock.watch(pull(client, request)) }
      : request.action === "share"
        ? { shared: await clock.watch(compare(client, request, clock)) }
        : await push(client, access, request, clock);
  await within(1000, client.end()).catch(() => {}); // only a goodbye
  return answer;
}

/** Knows how much time is left for the whole work. */
class Clock {
  private readonly end: number;

  constructor(seconds: number) {
    this.end = performance.now() + seconds * 1000;
  }

  get left(): number {
    return Math.max(1, Math.floor(this.end - performance.now()));
  }

  watch<T>(work: Promise<T>): Promise<T> {
    return within(this.left, work, tooLong);
  }
}

/** Reads without mem0, which creates tables whenever it starts. The reader may not. */
async function pull(client: Client, { repositories }: StoreRequest): Promise<StoreAnswer["pulled"]> {
  const { rows } = await client.query("SELECT to_regclass('mendwire.facts') IS NOT NULL AS stored");
  const pulled = [];
  for (const { name } of repositories) {
    const facts = rows[0].stored ? await kept(client, name) : []; // there is no table before the first push
    pulled.push({ name, facts: facts.map(({ id, since, ...fact }): StoredFact => fact) });
  }
  return pulled;
}

/** Returns the facts about a repository, the oldest first. */
async function kept(client: Client, repository: string): Promise<Stored[]> {
  const { rows } = await client.query(
    "SELECT id, payload FROM mendwire.facts WHERE payload->>'user_id' = $1 ORDER BY payload->>'learned', payload->>'createdAt', id",
    [owner(repository)],
  );
  return rows.map(({ id, payload: { kind, data, file, line, proof, link, learned, createdAt, since = createdAt } }) => ({ id, kind, text: data, file, line, proof, link, learned, since }));
}

/** GitHub does not tell upper from lower case in a name. */
const owner = (repository: string) => `repo:${repository.toLowerCase()}`;

/**
 * Stores what is new. When the time is over or the connection breaks, the answer
 * still says what was stored until then.
 */
async function push(client: Client, access: Settings, { limits, repositories, scratch }: StoreRequest, clock: Clock): Promise<StoreAnswer> {
  const { index, expired } = await clock.watch(
    alone(client, clock, async () => {
      const index = await openFacts(access, scratch); // two that make the tables of mem0 at once would fail
      const { rowCount } = await client.query("DELETE FROM mendwire.facts WHERE payload->>'learned' <= $1", [addDays(new Date().toISOString(), -limits.days)]);
      return { index, expired: rowCount ?? 0 };
    }),
  );
  const pushed: Pushed[] = [];
  try {
    for (const repository of repositories) pushed.push(await clock.watch(alone(client, clock, () => update(client, index, repository, limits))));
    return { pushed, expired };
  } catch (error) {
    return { pushed, expired, problem: problem(error) };
  }
}

/**
 * Finds facts that several of these repositories have in common. It only reads: two
 * facts that are alike can say the opposite, so a person has to decide. A new fact does
 * not count yet, so that one bad run cannot fill the list at once.
 *
 * mem0 can only look for one text at a time, and in one repository. This is a single
 * question to pgvector with the vectors that mem0 stored. All of them have the length 1,
 * so that <#>, which is quicker than <=>, gives the same likeness. The turn to real[]
 * and back makes the server unpack each vector once, and not again for each pair. The
 * answer has at most one number for each fact and each other repository. It also has the
 * facts with a single one like them, which can be a part of the group of that one.
 */
async function compare(client: Client, { repositories }: StoreRequest, { left }: Clock): Promise<Shared[]> {
  const names = new Map(repositories.map(({ name }) => [owner(name), name]));
  // With the usual 4 MB, the server reads the vectors from its disk for each pair.
  await client.query(`SET statement_timeout = ${Math.ceil(left * 0.95)}; SET work_mem = '64MB'`);
  const { rows } = await client.query(
    `WITH fact AS MATERIALIZED (
        SELECT row_number() OVER (ORDER BY coalesce(payload->>'since', payload->>'createdAt'), id)::int AS id,
          payload->>'kind' AS kind, payload->>'data' AS text, payload->>'user_id' AS owner, vector::real[]::vector AS vector
        FROM mendwire.facts
        WHERE payload->>'user_id' = ANY($1) AND payload->>'kind' <> 'decision' AND coalesce(payload->>'since', payload->>'createdAt') <= $2
      ), one AS MATERIALIZED (
        SELECT * FROM fact WHERE NOT EXISTS (
          SELECT FROM fact older WHERE older.owner = fact.owner AND older.kind = fact.kind AND older.id < fact.id AND older.vector <#> fact.vector <= $3
        )
      ), closest AS (
        SELECT DISTINCT ON (a.id, b.owner) a.id, b.id AS other FROM one a JOIN one b ON a.kind = b.kind AND a.owner <> b.owner
        WHERE a.vector <#> b.vector <= $3 ORDER BY a.id, b.owner, a.vector <#> b.vector, b.id
      )
      SELECT id, kind, text, owner, alike FROM one JOIN (SELECT id, array_agg(other) AS alike FROM closest GROUP BY id) more USING (id) ORDER BY id`,
    [[...names.keys()], new Date(Date.now() - day).toISOString(), -score],
  );
  return share(rows.map(({ owner, ...fact }): Place => ({ ...fact, repository: names.get(owner)! })));
}

/**
 * Does one part of a push in a transaction, while no other push works. Two at
 * once would store the same facts twice.
 *
 * Nobody tells the server when a computer vanishes, and it would keep the lock of
 * that one for hours. So each part has a transaction of its own, and the server
 * ends one that has been quiet for too long. Another push waits for that.
 */
async function alone<T>(client: Client, { left }: Clock, work: () => Promise<T>): Promise<T> {
  const [idle, wait] = [Math.min(idling, left), Math.ceil(left * 0.95)]; // to say why, before the time is over
  await client.query(`BEGIN; SET LOCAL idle_in_transaction_session_timeout = ${idle}; SET LOCAL lock_timeout = ${wait}`);
  await client.query("SELECT pg_advisory_xact_lock(hashtext('mendwire'))");
  const result = await work();
  await client.query("COMMIT");
  return result;
}

/**
 * Changes the facts about one repository. mem0 writes over a connection of its
 * own, and each fact counts at once. What has to go is deleted last: a push that
 * breaks can leave a fact twice, but never loses one.
 */
async function update(client: Client, index: Memory, { name, facts = [], decided }: StoreRequest["repositories"][number], limits: StoreRequest["limits"]): Promise<Pushed> {
  const { add, drop, ...numbers } = merge(await kept(client, name), facts, limits, decided);
  for (const { text, ...metadata } of add) {
    await index.add([{ role: "user", content: text }], {
      userId: owner(name),
      infer: false,
      metadata,
      expirationDate: addDays(metadata.learned, limits.days - 1), // mem0 still counts this day
    });
  }
  if (drop.length > 0) await client.query("DELETE FROM mendwire.facts WHERE id = ANY($1)", [drop]);
  return { name, ...numbers };
}

/** Returns the day some days after another one, such as 2026-12-24. */
function addDays(day: string, days: number): string {
  const date = new Date(day);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

/** Opens a connection for a user that the SQL in the docs made. */
export async function connect(access: Settings, limit = connecting): Promise<Client> {
  const client = new Client(access);
  client.on("error", ignore);
  await within(limit, client.connect());
  const { rows } = await client.query("SELECT current_schema() = 'mendwire' AS ready");
  if (!rows[0].ready) throw new Refusal("the database is not set up for this user: docs/memory-database.md has the SQL for it and says which user is for what");
  return client;
}

/** Starts mem0 with a connection of its own. It creates its tables when they are missing. */
export async function openFacts(access: Settings, scratch: string, limit = connecting): Promise<Memory> {
  const config = { collectionName: "facts", dimension: dimensions, embeddingModelDims: dimensions, ...access };
  const facts = await startMem0(scratch, { provider: "pgvector", config });
  // mem0 only prints that it could not connect. The first use says so.
  await within(limit, facts.getAll({ filters: { user_id: "nobody" }, topK: 1 }));
  (facts as unknown as { vectorStore: { client: Client } }).vectorStore.client.on("error", ignore);
  return facts;
}

/**
 * Without a listener, a connection that breaks between two questions would end the
 * program, which still has to say what it stored. The next question fails anyway.
 */
const ignore = () => {};

async function within<T>(limit: number, work: Promise<T>, late = "the server of the database did not answer in time"): Promise<T> {
  let timer: Timer | undefined;
  const end = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Refusal(late)), limit);
  });
  return Promise.race([work, end]).finally(() => clearTimeout(timer));
}

const tooLong = "the work in the database took too long";
const unknownAuthority = "nobody here knows who signed the certificate of the database's server: when it has an authority of its own, name the file with that certificate in MENDWIRE_MEMORY_CA";
const unreachable = "the server of the database cannot be reached";
const hungUp = "the server of the database ended the connection";

/** What the codes and the messages of an error mean. */
const meanings: Record<string, string> = {
  "28P01": "the server of the database refused the user or the password",
  "28000": "the server of the database does not let this user in",
  "3D000": "the server has no database with this name",
  "42501": "this user may not do that in the database",
  "55P03": "another push is at work in the database: try again later",
  "57014": tooLong, // the limit of a statement
  "25P03": hungUp,
  "57P01": hungUp,
  "Connection terminated": hungUp,
  "Connection terminated unexpectedly": hungUp,
  "Client has encountered a connection error and is not queryable": hungUp,
  ECONNRESET: hungUp,
  ECONNREFUSED: unreachable,
  EHOSTUNREACH: unreachable,
  ENETUNREACH: unreachable,
  ENOTFOUND: unreachable,
  EAI_AGAIN: unreachable,
  ETIMEDOUT: unreachable,
  "The server does not support SSL connections": "the server of the database offers no encryption",
  DEPTH_ZERO_SELF_SIGNED_CERT: unknownAuthority,
  SELF_SIGNED_CERT_IN_CHAIN: unknownAuthority,
  UNABLE_TO_GET_ISSUER_CERT: unknownAuthority,
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: unknownAuthority,
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: unknownAuthority,
  CERT_HAS_EXPIRED: "the certificate of the database's server has expired",
  ERR_TLS_CERT_ALTNAME_INVALID: "the certificate of the database's server is for another host",
};

/**
 * Says what went wrong in our own words. The errors of pg, mem0 and Postgres can
 * name the server, the user and the database, so nobody gets to see them.
 */
export function problem(error: unknown): string {
  if (error instanceof Refusal) return error.message;
  const { code, message } = (error ?? {}) as { code?: unknown; message?: unknown };
  const known = meanings[String(code)] ?? meanings[String(message)];
  if (known) return known;
  return typeof code === "string" && /^[A-Z0-9_]+$/.test(code) ? `the database failed with the code ${code}` : "the database failed";
}
