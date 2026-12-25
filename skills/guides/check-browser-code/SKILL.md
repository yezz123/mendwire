---
name: check-browser-code
description: Use when the weak part handles HTML, page addresses, nested objects, or data from other sites.
license: MIT
metadata:
  author: Cloudflare, Inc.
  source: https://github.com/cloudflare/security-audit-skill
  version: ff8913ca900023b4b50b7d0db54fb9c321d7d29f
---

# Check code for the browser

## Does it run there?

The same package can run in a browser, on a server, or only while the project is
built. Find out which, because it decides who can send the input. A part that
ends up in the page meets every visitor. A build tool usually meets only files
of the project.

## What makes it dangerous

**Script injection.** Outside text reaches a place that reads it as HTML, as
code or as an address: `innerHTML`, `document.write`, an attribute such as
`href`, or a framework's way around its own escaping. Outside text is also the
page's address, the referrer, stored data, messages, and what other users wrote.
A value that the framework escapes is harmless in the page's text, but not
always in an attribute or an address.

**Prototype pollution.** Outside data decides the names of the keys, and a deep
merge or a write by path copies them, for example `__proto__` or `constructor`.
Look for a request body, a query or a parsed file that goes in whole. Reading
JSON or a shallow copy is not enough. What the changed value then does often sits
in another package, so not finding that shows only that an attack is harder.

**Messages between pages.** A handler acts on a message without comparing the
exact origin. A check for a part of the name is no check.

**Requests from other sites.** The server returns private data to any origin
that asks, together with the visitor's cookies. The same goes for a socket that
accepts cookies and does not check the origin.

**Workers and storage.** A stored answer or a stored right outlives the logout,
and another account in the same browser gets it.

## What can stop it

- Escaping, a sanitizer or a content policy counts only when you see it switched
  on in the code, for this place. A policy that the server adds outside the
  project cannot be seen: say that you do not know it.
- A sanitizer that is itself the vulnerable package stops nothing.
- An attack on the attacker's own page or data harms nobody else.
