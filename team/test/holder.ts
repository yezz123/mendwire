// Locks a database for a while, and says when it has the lock.
import { Database } from "bun:sqlite";

const database = new Database(process.argv[2]);
database.run("BEGIN EXCLUSIVE");
console.log("locked");
await Bun.sleep(Number(process.argv[3]));
database.run("COMMIT");
