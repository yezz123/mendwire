---
name: check-sign-in-and-http
description: Use when the weak part decides who somebody is, what they may do, or how a web request is read or cached.
license: MIT
metadata:
  author: Cloudflare, Inc.
  source: https://github.com/cloudflare/security-audit-skill
  version: ff8913ca900023b4b50b7d0db54fb9c321d7d29f
---

# Check sign-in and web requests

## Tokens and sign-in

First find out which side the project is on: does it issue tokens, or check them?
A weak part on the other side does not run here.

- **Signed tokens.** Look at the call that checks the signature. Does the project
  name the allowed algorithms and the key itself, or does the token choose them?
  Are the issuer, the audience and the expiry checked? Reading a token without a
  check is only harmless when nothing is decided with it.
- **Sign-in through another service.** Look at how the answer is tied to the
  session that asked for it, and at which addresses it may return to.
- **Signed documents.** The part whose signature was checked must be the part
  that is used.

## Access rules and routes

- A rule by path can read the address differently than the router: an encoded
  slash, a double slash, `..`, upper case, or a slash at the end. Find out whether
  the rule or the router belongs to the vulnerable package.
- Look for routes that are registered outside the rule or before it, and for a
  second check in the handler itself. A second check on every route can rule the
  weak part out.
- A rule in the project proves nothing about a rule that the vulnerable package
  skips.

## Headers, borders of requests, and caches

- Some flaws need two programs that read one request differently, such as a proxy
  and a server. The code often shows only one of them.
- For a header such as the forwarded address or the host, find out what the
  project decides with it: a link, a tenant, a right.
- For a cache, compare what an answer depends on with what its key holds. A
  cookie or a header that is missing in the key can give one person's answer to
  another.

## What you cannot see

Proxies, certificates, secrets and the settings of a sign-in service often live
outside the project. When the answer depends on one of them, name it, and do not
guess.
