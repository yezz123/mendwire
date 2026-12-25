---
name: check-denial-of-service
description: Use when the weak part can use up time, memory or connections, or can crash.
license: MIT
metadata:
  author: Cloudflare, Inc.
  source: https://github.com/cloudflare/security-audit-skill
  version: ff8913ca900023b4b50b7d0db54fb9c321d7d29f
---

# Check for denial of service

A small input makes the program do very much work, keep very much, or stop.

## What makes it dangerous

You need two things: a way for outside input to the weak part, and somebody else
who is harmed.

- **Work that grows too fast:** patterns that try again and again, deep nesting,
  many aliases or references, sorting and joining without a limit.
- **Data that grows when it is unpacked:** archives, images, compressed bodies.
  The limit has to count after unpacking, and at every level.
- **Things that pile up:** unfinished uploads, streams, sessions, open files, and
  work that goes on after the client has left.
- **A crash:** one bad input ends a process that serves others as well.

## What decides the reach

- Can anybody send the input, or only somebody who has signed in? Work before the
  sign-in is the worst case.
- Is there a limit in front of the weak part, in the code: on the size, the
  length, the depth, the number or the time? It must be low enough. A limit on the
  size of a body rarely stops a slow pattern, because a short text is enough.
- A time limit often cannot stop work that never pauses.
- A general limit on requests does not help when one request is enough.

## What rules it out

- The weak function, format or option is never used.
- Only the project's own files get there, for example in a build or a test.
- The program works only for the person who started it, on that person's own
  input. A library has no such excuse, because others use it in services.

A proxy or a platform may limit requests outside the project. You cannot see that,
so it rules nothing out.

Work this out by reading. Describe the growth, not an input that causes it.
