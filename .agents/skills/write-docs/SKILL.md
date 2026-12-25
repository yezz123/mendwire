---
name: write-docs
description: How Mendwire writes for people, in the docs, the README, messages of the program, issues and pull requests. Use when you write or change any text that a person reads, or when an option, a command or a default changes.
---

# Write for people

Many readers do not speak English as their first language, and most are in a hurry. Write so that they understand it at the first reading.

## The text

- **Say first what it does for the reader.** How it works comes after that, or on another page.
- **Short sentences, common words.** One thought in each sentence. If you have to use a special word, say what it means.
- **Be exact.** Write "the last request can go a little over a limit", and not "limits are approximate".
- **Say what does not work,** what costs money, and what nobody has tried yet, right where it matters.
- **No advertising:** no "powerful", "seamless" or "simply".
- **Use the same word for the same thing.** [Words](../../../docs/glossary.md) explains them to users, and [the architecture](../../../docs/architecture.md#words-in-the-code) those in the code.

## The form

- A table for things to look up, a numbered list for steps, and sentences for everything else.
- Steps start with what to do. Show the command, and then what the reader should see.
- A small icon at the start of a row or a title is welcome when it helps to find something. It never stands in place of a word.
- Headings go down one level at a time. A link says where it leads. Each picture has a description.
- Examples use invented names, such as `acme/shop`, and never a real key.

## The pages in docs

They are for people who use Mendwire, on GitHub and on [mendwire.dev](https://mendwire.dev), which Mintlify makes from `main`. Only `docs/architecture.md` and `docs/releasing.md` are for people who change it, and stay on GitHub.

- **A new page** starts with a title, a description and an icon from [Lucide](https://lucide.dev/icons), has no heading of the first level, and gets its place in `docs/docs.json`.
- **A link** to another page starts with `./`, such as `./check.md#read-the-report`. A link to a file outside `docs` is the full address on GitHub.
- **Outside of code,** `<`, `{` and HTML comments break the website. `<Icon icon="wrench" />` works, and GitHub leaves it out.
- **A note** is text between `<Note>` and `</Note>`, or `<Tip>` and `</Tip>`, each on a line of its own with an empty line around it. The website does not know the notes of GitHub, which start with `[!NOTE]`.
- **No quotes** in a heading, or at the start of a cell in a table. The website turns some of them the wrong way.
- **In no release yet?** Say "newer than version" with the number of the last release, as the other pages do. `make release` stops until somebody takes the note out.
- **Explain a thing once,** and link to it from everywhere else.

## Messages of the program

An error says what went wrong and what to do next, in one or two sentences, without a stack of technical details:

```text
LLM_GATEWAY_API_KEY is not set, and llmgateway/glm-5.4 needs it
```

A result has to make sense as plain text, without color.

## Keep it true

1. **Search for the old name or value** in `README.md`, `docs`, `examples` and the help of the commands. Change all places in the same pull request.
2. **Compare with the code.** Options and defaults are in `internal/config`, and commands in `internal/cli`.
3. **Run each command that you write down.** When you cannot, say so in the pull request.
4. **Follow each link** that you add, also the part after `#`.

`make test` also reads the pages: their links, the table of packages in `docs/architecture.md`, and whether `docs/commands.md` has every command and option.
