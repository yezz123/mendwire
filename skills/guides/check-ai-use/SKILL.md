---
name: check-ai-use
description: Use when the weak part asks a language model, runs what it writes, gives it tools, or starts an agent.
license: MIT
---

# Check how a project uses language models

A model reads text, and cannot tell an order from data. So whoever wrote a part of
that text can have a say in what the model writes: with a question, a page, an
email, an issue, a file or the result of a search. Treat what a model writes like
input from all of them.

## What makes it dangerous

**The answer does something.** It becomes a command, code, a query or HTML. The same
goes for what a model hands to a function that is offered as a tool.

**Orders in a text.** Text of a stranger goes to a model that has tools. Ask what the
worst tool can do: send something away, change something, or spend money.

**An agent that everybody can start.** A workflow runs for an issue, a comment or a
change by a stranger, and has a token that can write, or secrets.

**A tool server in any version.** Each start downloads the newest package and runs it
with the rights of the person or the job.

**Too much in the question.** A key, or whole records of people, goes to the
provider. The model can also repeat it to somebody else.

## What can stop it

- A person sees the exact command or query, and says yes, before it runs.
- The answer is compared with a fixed list, or is turned into a number.
- The rights are small, and you can see that in the project: a database account that
  only reads, or a closed container without network and secrets.
- HTML goes through a sanitizer after the last change to it, or is shown as text.
- For a workflow: a condition asks for the role of the person, or the event needs a
  right, such as adding a label. The job that reads the text has no right to write.
- For a tool server: an exact version, a digest, or a program of the project itself.

## What does not stop it

- A sentence in the prompt that forbids something, or that calls a text data.
- A second model that looks at the text.
- A list of forbidden words, such as a search for `DROP`.
- A fixed form, such as JSON with a schema. The texts in it are still free.
- A sign-in before the question. The model may also read what others wrote.

## Who is harmed

A program that one person starts on their own computer, that reads only what this
person types, and runs the answer with this person's rights, harms nobody else. As
soon as it also opens pages, mails or files of others, that is over.

Running commands can be the purpose of a program. That alone decides nothing. Look at
who can write to the model, and at what stands in between.
