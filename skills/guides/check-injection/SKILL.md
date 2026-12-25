---
name: check-injection
description: Use when input can become part of a query, command, template, path, address, archive or stored object.
license: MIT
metadata:
  author: Cloudflare, Inc.
  source: https://github.com/cloudflare/security-audit-skill
  version: ff8913ca900023b4b50b7d0db54fb9c321d7d29f
---

# Check for injection and unsafe files

These weak parts turn a text from outside into something that a program acts on.

## What makes it dangerous

| Weak part | Dangerous when | Ruled out when |
| --- | --- | --- |
| query, command | outside text becomes a part of it, or one of its options | values go in as parameters, or as a list of arguments without a shell |
| template | outside text is the template itself, not only a value in it | all templates are files of the project, and escaping is on |
| file path | outside text picks the path, also with `..`, an absolute path, an encoded character or a link | the path is resolved first, and then checked against its folder |
| archive | an archive from outside is unpacked with the names that it holds | the project only opens archives that it made itself |
| request to another server | outside text picks the host, also through a redirect or a second name lookup | the host is fixed, or checked against a list again after each redirect |
| stored object | outside data is loaded in a format that can create any object | the format only holds plain data, or a list allows a few types |

## Where input hides

- Names are input too: field names, keys, headers, and the names of files in an
  upload or an archive.
- Data can be saved safely, and used in a dangerous way later by other code.
  Follow it through the database, the cache or the queue.
- It also comes from imports, logs, messages and the answers of other services.
- A setting that only the operator can write is not outside input. Say so when
  every way to the weak part starts there.

## Before you decide

- A check counts when every way to the weak part passes it, before the use.
- Frameworks often escape by themselves. Look whether this place turns that off.
- The project may call the weak part through a function of its own. Search for
  that function as well, and for all who call it.
