---
name: check-native-code
description: Use when it is about an overflow, memory used after it was freed, or a parser in C, C++ or unsafe Rust.
license: MIT
metadata:
  author: Cloudflare, Inc.
  source: https://github.com/cloudflare/security-audit-skill
  version: ff8913ca900023b4b50b7d0db54fb9c321d7d29f
---

# Check native code

The error is in compiled code inside the package or below it, not in the project.
The project matters because it decides which data gets there.

## Find the way in

1. **Name the part.** Which format, function or mode does the advisory name? A
   library for images reads many formats, and often only one is broken.
2. **Find the call that hands data over.** That is the project's line. It may use
   a comfortable wrapper, such as "open an image" or "unpack", without a word from
   the advisory. Then the format is chosen by the data itself.
3. **Follow the data.** Uploads, downloads, messages and files from other people
   come from outside. Pictures and fonts in the project itself do not.

## What to check

- Does the project limit the formats before the data gets there? A check of the
  file's name or its declared type does not: the library looks at the content.
- Lengths and numbers count as input when they come from outside: a width, a
  count or an offset.
- Does the package bring its own copy of the native library, or use the one of the
  system? An advisory about the system's copy may not concern the package, and
  the other way round. If the project does not show it, you do not know it.
- Some errors exist only on one system, one processor or with one build option.
  That counts only when the project fixes it, for example in its image.
- Errors between threads need shared use. Look whether several requests share one
  object.

## What it means

- A language that manages memory does not protect against an error in a native
  part that it calls.
- An error that only stops the program is less than one that writes to memory.
  Do not claim more than the advisory does, and do not make it smaller.
- That the native part is there at all proves nothing. That the project never
  hands it outside data can.
