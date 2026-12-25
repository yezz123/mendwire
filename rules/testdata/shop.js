const child_process = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const cors = require("cors");
const ejs = require("ejs");
const jwt = require("jsonwebtoken");
const libxml = require("libxmljs");
const serialize = require("node-serialize");

app.get("/products", async (req, res) => {
  const name = req.query.name;
  // ruleid: javascript-sql-injection
  await db.query(`SELECT * FROM products WHERE name = '${name}'`);
  // ruleid: javascript-sql-injection
  await db.query("SELECT * FROM products WHERE name = '" + req.body.name + "'");
  // ok: javascript-sql-injection
  await db.query("SELECT * FROM products WHERE name = $1", [name]);
  // ok: javascript-sql-injection
  await db.query(sql`SELECT * FROM products WHERE name = ${name}`);
  // ok: javascript-sql-injection
  await db.query(`SELECT * FROM products WHERE id = ${parseInt(req.query.id)}`);
  // ruleid: javascript-nosql-injection
  await Product.findOne(req.body);
  // ok: javascript-nosql-injection
  await Product.findOne({ name: String(req.body.name) });
});

app.get("/run", (req, res) => {
  // ruleid: javascript-command-injection
  child_process.exec("ping -c 1 " + req.query.host);
  // ok: javascript-command-injection
  child_process.execFile("ping", ["-c", "1", req.query.host]);
  // ruleid: javascript-code-injection
  eval(req.body.code);
  // ok: javascript-code-injection
  eval("1 + 1");
  // ruleid: javascript-template-injection
  ejs.render(req.body.page);
  // ok: javascript-template-injection
  ejs.render("Hello <%= name %>", { name: req.body.name });
  // ruleid: javascript-unsafe-deserialization
  serialize.unserialize(req.cookies.cart);
  // ok: javascript-unsafe-deserialization
  JSON.parse(req.cookies.cart);
});

app.get("/files", (req, res) => {
  // ruleid: javascript-path-traversal
  fs.readFile(path.join("/data", req.query.file), done);
  // ok: javascript-path-traversal
  fs.readFile(path.join("/data", path.basename(req.query.file)), done);
  // ruleid: javascript-path-traversal
  res.sendFile("/data/" + req.query.file);
  // ok: javascript-path-traversal
  res.sendFile(req.query.file, { root: "/data" });
});

app.get("/fetch", async (req, res) => {
  // ruleid: javascript-server-side-request
  await fetch(req.query.address);
  // ok: javascript-server-side-request
  await fetch(`https://api.example.com/products/${req.query.id}`);
  // ruleid: javascript-tls-not-checked
  new https.Agent({ rejectUnauthorized: false });
  // ok: javascript-tls-not-checked
  new https.Agent({ rejectUnauthorized: true });
});

app.get("/page", (req, res) => {
  // ruleid: javascript-cross-site-scripting
  res.send(`<h1>${req.query.name}</h1>`);
  // ok: javascript-cross-site-scripting
  res.send(`<h1>${escapeHtml(req.query.name)}</h1>`);
  // ruleid: javascript-open-redirect
  res.redirect(req.query.next);
  // ok: javascript-open-redirect
  res.redirect(`/products/${req.query.id}`);
  // ruleid: javascript-pattern-from-input
  new RegExp(req.query.pattern);
  // ok: javascript-pattern-from-input
  new RegExp(escapeRegExp(req.query.pattern));
});

app.get("/plain", (req, res) => {
  res.setHeader("Content-Type", "text/plain");
  // ok: javascript-cross-site-scripting
  res.send(`Hello ${req.query.name}`);
});

function greet() {
  const name = new URLSearchParams(window.location.search).get("name");
  // ruleid: javascript-browser-scripting
  document.getElementById("name").innerHTML = "Hello " + name;
  // ok: javascript-browser-scripting
  document.getElementById("name").textContent = "Hello " + name;
}

function settings(password, token, text) {
  // ruleid: javascript-xml-external-entities
  libxml.parseXml(text, { noent: true });
  // ok: javascript-xml-external-entities
  libxml.parseXml(text);
  // ruleid: javascript-token-not-checked
  jwt.verify(token, key, { algorithms: ["HS256", "none"] });
  // ok: javascript-token-not-checked
  jwt.verify(token, key, { algorithms: ["HS256"] });
  // ruleid: javascript-any-site-with-cookies
  app.use(cors({ origin: true, credentials: true }));
  // ok: javascript-any-site-with-cookies
  app.use(cors({ origin: "https://shop.example.com", credentials: true }));
  // ruleid: javascript-weak-password-hash
  crypto.createHash("md5").update(password).digest("hex");
  // ok: javascript-weak-password-hash
  crypto.createHash("md5").update(token).digest("hex");
}

app.get("/checked", (req, res) => {
  const order = req.query.order;
  if (!["name", "price"].includes(order)) return res.sendStatus(400);
  // ok: javascript-sql-injection
  pool.query("SELECT * FROM products ORDER BY " + order);
  const name = req.query.name;
  if (!/^[a-z]+$/.test(name)) return res.sendStatus(400);
  // ok: javascript-path-traversal
  fs.readFile("pictures/" + name, () => {});
});

app.get("/missing", (req, res) => {
  res.writeHead(404, { "Content-Type": "text/plain;charset=UTF-8" });
  // ok: javascript-cross-site-scripting
  res.end(`There is no ${req.query.name}`);
});

app.get("/next", (req, res) => {
  const next = req.query.next;
  // ok: javascript-open-redirect
  if (isAllowedAddress(next)) return res.redirect(next);
  // ruleid: javascript-open-redirect
  res.redirect(req.query.other);
});

async function load() {
  const answer = await fetch("/parts?" + location.search);
  // ok: javascript-browser-scripting
  document.body.innerHTML = await answer.text();
  // ruleid: javascript-browser-scripting
  document.body.innerHTML = location.search;
}
