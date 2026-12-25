# Guides by others

The code of Mendwire has the [MIT license](https://github.com/yezz123/mendwire/blob/main/LICENSE),
and so has `check-ai-use`, which we wrote ourselves. The other guides in this folder
are based on the work of others and keep the license of their source. Each of them
names its source and the exact version at the top.

## From Cloudflare

`check-injection`, `check-browser-code`, `check-sign-in-and-http`,
`check-denial-of-service` and `check-native-code` are based on the reference files of
[cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill/tree/ff8913ca900023b4b50b7d0db54fb9c321d7d29f/skills/security-audit).

> MIT License
>
> Copyright (c) 2025-2026 Cloudflare, Inc.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

## From Trail of Bits

These have the
[Creative Commons Attribution-ShareAlike 4.0 International license](https://creativecommons.org/licenses/by-sa/4.0/),
like the [skills](https://github.com/trailofbits/skills/tree/c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5)
that they are based on. If you change one and pass it on, keep this license and the
credit. Trail of Bits does not endorse Mendwire.

| Guide | Based on |
| --- | --- |
| `doubt-the-answer` | `fp-check` |
| `find-every-case` | `variant-analysis` |
| `check-the-change` | `post-patch-validation` and `patching-bugs` |

## What Mendwire changed

The guides of others are shortened and written again in plain words. They leave out scripts,
commands and the names of tools and vendors. Their questions are about whether a known
vulnerability affects a project, and no longer about finding new ones.
