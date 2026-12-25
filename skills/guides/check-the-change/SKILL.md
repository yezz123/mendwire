---
name: check-the-change
description: Use when a workaround is written, before the last message.
license: CC-BY-SA-4.0
metadata:
  author: Trail of Bits
  source: https://github.com/trailofbits/skills
  version: c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5
---

# Check the change

A change is good when the weak part cannot be reached any more, and everything
else works as before. That the first example no longer works shows neither.

## Is the weak part closed?

- Read every way in again that you found, now with the change. Does each of them
  pass the new check, also the paths for errors and for old clients?
- Think of a second input with the same cause: another spelling, an encoded
  character, upper case, nothing, an empty text, a very long one, a list instead of
  a text. Does the check stop it?
- Does the check look at the same value that is used afterwards? A value that is
  decoded, joined or read again after the check was not checked.
- What happens when the check itself fails? It has to refuse, not let through.

## Does everything else still work?

- Which input was allowed before and is refused now? That should be only what
  triggers the weak part.
- Do all callers handle a refusal, or does an error now stop the program?
- Did anything change that has nothing to do with the cause? Take it back.

## Thoughts that lead to mistakes

| Thought | Better |
| --- | --- |
| "The change is tiny." | Read its callers and its paths for errors. |
| "The tests pass." | Do they reach the changed line? |
| "It is how others solved it." | That is a hint, not a proof. |
| "I see no other way in." | Search once more, with other names. |

Name in your last message what the change does not cover, and what you could not
check.
