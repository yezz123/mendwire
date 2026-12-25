# Accessibility

Everybody should be able to use Mendwire and to work on it, also with a keyboard, a screen reader, large text or little time to read. This page says what works today, what does not, and how to tell us.

## What we aim for

Our goal is [WCAG 2.2](https://www.w3.org/TR/WCAG22/), level AA. That is a goal and not a promise: nobody outside this project has checked it.

| Part | What works today |
| --- | --- |
| ⌨️ Command line | The commands print plain text, without colors or moving parts. `mendwire check --format json` and `--format markdown` give the same result without a table drawn with spaces. |
| 🖥️ `mendwire tui` | You use it with the keyboard only. Each state has a sign and a word, not only a color. With `NO_COLOR` it has no colors, and its signs do not move. |
| 📊 Dashboard | You can reach and use every control with the keyboard, and see where you are. A link jumps over the menu. Each state has a sign and a word, not only a color. The page follows your setting for light or dark. The numbers of the chart on the page Usage are also in a table. |
| 📖 Documentation | Plain Markdown with real headings, lists and tables. Each picture has a description. |

On 24 December 2026 we looked at the nine pages of the dashboard with [axe](https://github.com/dequelabs/axe-core) 4.14, in light and dark, and walked through the controls with a keyboard. **Nobody has tried a screen reader yet.** If you use one, your report helps us a lot.

## What does not work yet

`mendwire tui` fills the whole screen and draws it again and again, which a screen reader may not read well. You do not need it: each command that it starts also works alone, as plain text.

The rest is in the dashboard:

- **Page titles:** every page has the title "Mendwire", so tabs and the history of the browser look the same.
- **Menu:** the menu at the side is not marked as navigation, so a screen reader cannot jump to it.
- **Two lists on the page Usage,** "By work" and "By kind of token", are built in a way that a screen reader may not read as lists.
- **Movement:** when your system asks for less motion, most of it stops. The moving line in the picture of a team does not.
- **Narrow windows and large zoom:** the pages Runs and Triage then scroll sideways as a whole. On Pull requests and Usage only the tables do, but not every browser lets you scroll them with the keyboard.

## Tell us about a problem

[Open an issue](https://github.com/yezz123/mendwire/issues/new?template=accessibility.yml). Say what you wanted to do and what got in the way. The rest is up to you, and you never need to say anything about yourself.

A problem that keeps somebody from using Mendwire counts as a serious bug. This is a small project, so we cannot promise a date, but we answer in the issue and say what happens next.

## When you change something

- **Dashboard:** use it once with the keyboard only, in light and dark, and in a narrow window. Give each control a name, and never let a color say something alone. The [skill for the dashboard](.agents/skills/dashboard/SKILL.md) says how to run it with invented data and how to check it with axe.
- **Command line:** a result must make sense as plain text. If you add color or movement, leave both out when the output is not a terminal or when `NO_COLOR` is set.
- **Documentation:** short sentences, headings in order, links that say where they lead, and a description for each picture.

The maintainers look after this page. If something here is wrong or out of date, that is a bug too.
