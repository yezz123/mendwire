/** Something that went wrong, in our own words. They never name the server, the user or the password. */
export class Refusal extends Error {}

/** What a client needs to open a connection. Both clients, pg and mem0, get the same. */
export interface Settings {
  connectionString: string;
  ssl: { rejectUnauthorized: true; ca?: string };
}

const unreadable = "the address of the database cannot be read: in the user and in the password, write every special character as a code, such as %40 for @";
const encryption = "the address of the database can have no parameter but sslmode=verify-full: every connection is encrypted and checks the server";

// The last part of a name never begins with a digit, but that of an IP address
// does, also when somebody writes it as one number or in hexadecimal.
const hostName = /^([a-z0-9_-]+\.)*[a-z][a-z0-9-]*$/i;

/**
 * Checks the address of a database, and returns the only way to connect to it:
 * encrypted, to a server that shows a certificate for its name. The certificate
 * has to be from a public authority, or from the one in ca. SSL_CERT_FILE and
 * NODE_EXTRA_CA_CERTS add authorities too, as in every program on that computer.
 *
 * pg would take much more from an address: a parameter named host beats the host
 * in front of it, and sslmode=disable beats the settings of a program. So pg never
 * sees the address itself, only one that is put together from the checked parts.
 */
export function settings(address: string, ca?: string): Settings {
  if (!/^\s*postgres(ql)?:\/\//i.test(address)) throw new Refusal("the address of the database has to start with postgres://");
  let url: URL;
  try {
    url = new URL(address);
  } catch {
    throw new Refusal(unreadable); // the error itself repeats the address
  }
  if (url.hash !== "") throw new Refusal(unreadable);
  for (const [name, value] of url.searchParams) {
    if (name !== "sslmode" || value !== "verify-full") throw new Refusal(encryption);
  }
  const { hostname, port } = url;
  if (hostname === "" || /[%,]/.test(hostname)) throw new Refusal("the address of the database has to name a host");
  // Bun accepts any certificate that it can verify when it connects to a number.
  if (!hostName.test(hostname)) throw new Refusal("the address of the database has to name its host, not an IP address, because a certificate is for a name");
  const [user, password, database] = [url.username, url.password, url.pathname.slice(1)].map(decoded) as [string, string, string];
  if (user === "") throw new Refusal("the address of the database has to name a user");
  if (password === "") throw new Refusal("the address of the database has to hold a password");
  if (!/^[\w.-]+$/.test(database)) throw new Refusal("the address of the database has to name a database, with only letters, digits and . _ -");
  return {
    connectionString: `postgres://${encodeURIComponent(user)}:${encodeURIComponent(password)}@${hostname}:${port || 5432}/${database}`,
    ssl: { rejectUnauthorized: true, ...(ca && { ca }) },
  };
}

function decoded(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    throw new Refusal(unreadable);
  }
}
