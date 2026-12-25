---
name: find-every-case
description: Use when one place is found and there may be more, such as further calls, copies or wrappers.
license: CC-BY-SA-4.0
metadata:
  author: Trail of Bits
  source: https://github.com/trailofbits/skills
  version: c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5
---

# Find every case

The same mistake is rarely there only once. People copy code, and use a difficult
function wrongly in the same way everywhere.

## Steps

1. **Write down the cause in one sentence:** which operation, which input, and
   what is missing. For an update: which name or behaviour changed. That sentence
   is what you search for.
2. **Search for exactly the place that you know.** If the search does not find it,
   you have not understood the cause yet.
3. **Make the search wider, one thing at a time.** First the same call with other
   values. Then its other names and its wrappers. Then other functions that do the
   same. Read the matches after each step. Stop when most of them have nothing to
   do with the cause.
4. **Decide about each match:** same cause, or not, and why.

## Where the others hide

- in other folders, languages and packages of the same project, not only next to
  the first one
- behind a different import, an alias, a re-export or a subclass
- in calls whose name is put together from texts, and in settings files
- in the path for errors, for old clients, or for administrators
- in tests and scripts that use the same thing
- in odd values: nothing, an empty text, zero, or an empty list

## Mistakes

- **Too narrow:** only the module of the first place, or only one spelling.
- **Too fast:** several things made wider at once, so that nobody can tell where
  the wrong matches come from.
- **Only one shape:** the same cause can look different, for example as a missing
  check in one place and a check that is the wrong way round in another.
