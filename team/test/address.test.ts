import { expect, test } from "bun:test";
import { Client } from "pg";
import { Refusal, settings } from "../src/address.ts";

const secret = "w:r/i@t?e#%";
const encoded = encodeURIComponent(secret);
const good = `postgres://writer:${encoded}@db.example.com:6543/facts`;

/** What a client does with the settings. */
const client = (address: string, ca?: string) => new Client(settings(address, ca)) as Omit<Client, "ssl"> & { ssl: unknown };

test("an address becomes a connection that is always checked", () => {
  for (const address of [good, `${good}?sslmode=verify-full`, good.replace("postgres:", "postgresql:"), ` ${good}\n`]) {
    const { host, port, user, password, database, ssl } = client(address);
    expect({ host, port, user, password, database, ssl }).toEqual({
      host: "db.example.com", port: 6543, user: "writer", password: secret, database: "facts", ssl: { rejectUnauthorized: true },
    });
  }
  expect(client("postgres://reader:r@localhost/my-facts_2").port).toBe(5432);
  expect(client(good, "a certificate").ssl).toEqual({ rejectUnauthorized: true, ca: "a certificate" });
});

// pg reads the parameters of an address after everything else, so `host` there
// beats the host that was checked, and `ssl` beats the settings of the program.
const parameters = ["sslmode=disable", "sslmode=require", "sslmode=verify-ca", "sslmode=no-verify", "sslmode=", "sslmode=verify-full&sslmode=disable",
  "ssl=0", "ssl=false", "ssl=true", "ssl=no-verify", "sslcert=/a", "sslkey=/a", "sslrootcert=/a", "sslnegotiation=direct", "SSLMODE=verify-full"];
const others = ["uselibpqcompat=true", "host=evil.example.com", "host=/tmp", "hostaddr=10.0.0.1", "port=1", "user=me", "password=mine", "database=other",
  "options=-c%20search_path%3Dpublic", "sslmode=verify-full&host=evil.example.com", "w:r/i@t"];

test.each([
  ["another protocol", good.replace("postgres:", "https:"), "start with postgres://"],
  ["no protocol", "db.example.com", "start with postgres://"],
  ["nothing", "", "start with postgres://"],
  ["no host", `postgres://writer:${encoded}@/facts`, ""],
  ["a socket", `postgres://writer:${encoded}@%2Ftmp/facts`, "name a host"],
  ["two hosts", good.replace(":6543", ",two.example.com"), "name a host"],
  ["an IP address", good.replace("db.example.com", "10.1.2.3"), "not an IP address"],
  ["an IP address of version 6", good.replace("db.example.com", "[::1]"), "not an IP address"],
  ["an IP address as one number", good.replace("db.example.com", "2130706433"), "not an IP address"],
  ["an IP address in hexadecimal", good.replace("db.example.com", "0x7f.0x1"), "not an IP address"],
  ["no user", `postgres://:${encoded}@db.example.com/facts`, "name a user"],
  ["no password", "postgres://writer@db.example.com/facts", "hold a password"],
  ["an empty password", "postgres://writer:@db.example.com/facts", "hold a password"],
  ["no database", `postgres://writer:${encoded}@db.example.com`, "name a database"],
  ["an empty database", `postgres://writer:${encoded}@db.example.com/`, "name a database"],
  ["two databases", `${good}/more`, "name a database"],
  ["a password that is not encoded", `postgres://writer:${secret}@db.example.com/facts`, "%40"],
  ["a percent sign that is not encoded", "postgres://writer:50%off@db.example.com/facts", "%40"],
  ["a part after #", `${good}#part`, "%40"],
  ...parameters.map((text) => [text, `${good}?${text}`, "sslmode=verify-full"]),
  ...others.map((text) => [text, `${good}?${text}`, "sslmode=verify-full"]),
])("%s is refused, and the error shows no part of the address", (_, address, want) => {
  let error: unknown;
  try {
    settings(address);
  } catch (caught) {
    error = caught;
  }
  expect(error).toBeInstanceOf(Refusal);
  expect((error as Error).message).toContain(want);
  const shown = JSON.stringify(error, Object.getOwnPropertyNames(error));
  for (const part of [secret, encoded, "w:r", "50%off", "writer", "db.example.com", "evil", "10.1.2.3", "/facts"]) expect(shown).not.toContain(part);
});
