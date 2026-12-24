import { Database } from "bun:sqlite";

/**
 * Several programs can use the memory of one project at the same time. A
 * database waits up to 5 seconds for a lock, before it even reads the file.
 */
export default class extends Database {
  constructor(...options) {
    super(...options);
    this.run("PRAGMA busy_timeout = 5000");
  }
}
