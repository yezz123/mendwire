// Small servers that begin like a Postgres, for the first moments of a connection.
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { type AddressInfo, connect, createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer as createSecureServer } from "node:tls";

/** Makes a certificate for one host. It is its own authority. */
function certificate(host: string): { key: string; cert: string } {
  const folder = mkdtempSync(join(tmpdir(), "mendwire-team-test-"));
  try {
    const file = (name: string) => join(folder, name);
    writeFileSync(file("openssl.cnf"), `[req]\ndistinguished_name = name\n[name]\n[names]\nsubjectAltName = DNS:${host}\n`);
    const run = Bun.spawnSync(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", `/CN=${host}`,
      "-config", file("openssl.cnf"), "-extensions", "names", "-keyout", file("key"), "-out", file("cert")]);
    if (!run.success) throw new Error(run.stderr.toString());
    return { key: readFileSync(file("key"), "utf8"), cert: readFileSync(file("cert"), "utf8") };
  } finally {
    rmSync(folder, { recursive: true });
  }
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
  server.unref();
  return (server.address() as AddressInfo).port;
}

/** A server that gives this answer when a client asks for encryption, or none at all. */
export const answers = (answer?: string): Promise<number> =>
  listen(createServer((socket) => {
    socket.on("error", () => {});
    socket.once("data", () => answer && socket.write(answer));
  }));

/** A server with encryption, which hangs up as soon as a client trusts it. */
export async function encrypted(host: string): Promise<{ port: number; ca: string }> {
  const own = certificate(host);
  const inside = createSecureServer(own, (socket) => {
    socket.on("error", () => {});
    socket.once("data", () => socket.destroy());
  });
  inside.on("tlsClientError", () => {});
  const secure = await listen(inside);
  // A client of Postgres first asks in plain text whether there is encryption.
  const port = await listen(createServer((socket) => {
    socket.on("error", () => {});
    socket.once("data", () => {
      const behind = connect(secure, "127.0.0.1", () => {
        socket.write("S");
        socket.pipe(behind).pipe(socket);
      });
      behind.on("error", () => {});
    });
  }));
  return { port, ca: own.cert };
}
