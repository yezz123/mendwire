---
name: doubt-the-answer
description: Use when the evidence is thin, two signs contradict each other, or no path shows the answer.
license: CC-BY-SA-4.0
metadata:
  author: Trail of Bits
  source: https://github.com/trailofbits/skills
  version: c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5
---

# Doubt the answer

An answer is ready when it survives an honest try to prove it wrong. Look for what
speaks against it, not for more of the same.

## Say it again in your own words

Name four things: the weak part, the input that triggers it, who can send that
input, and what harm follows. If you cannot, read the advisory again. Many wrong
answers end here.

## Try to break "affected"

- Is there a whole path from the input to the weak part, or only code that looks
  dangerous? Read each step.
- Does a condition on the way make the bad case impossible? Then point at it.
- Does the input come from a person outside, or from the project itself?
- Does this code run in production, or only in a test or an example?

## Try to break "not affected"

- Did you search for the other names: aliases, wrappers, defaults, settings, and
  old and new spellings?
- Can another package of the project call the weak part?
- Did you read every use, or stop at the first harmless one?
- Does the check that you rely on stand on every path, and before the weak part?
- Would your proof still stand if the advisory's example looked different?

## Thoughts that lead to mistakes

| Thought | Better |
| --- | --- |
| "It looks dangerous, so it is." | A pattern is a reason to look, not a result. |
| "Nobody would use it like that." | Show that nobody can. |
| "Something in front of it surely checks that." | Find the check, or do not count on it. |
| "Other code like this was safe." | This place has its own callers. |
| "It is rated critical, so it must matter." | The rating does not know this project. |

When a question stays open that decides the answer, you do not know. Say what is
missing.
