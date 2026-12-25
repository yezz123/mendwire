---
name: add-lockfile
description: How to teach Mendwire another dependency file, from reading it to updating it. Use when you add or change support for a lockfile, a manifest, a package manager or a file that names a runtime.
---

# Add a lockfile

Mendwire can read a file without being able to update it, as with `bun.lock`. Reading comes first, and it is useful alone.

## 1. Know the format

Make real files with the real package manager, in a temporary folder. You need at least these cases:

- a package that only development needs
- a workspace with two projects
- the same package in two versions
- a package from Git, from a folder and from a private registry
- the oldest version of the format that people still use

Shorten them for the tests, and use invented names in place of private ones.

## 2. Read it

1. **Write the parser** in `internal/inventory`, in a file named after the tool. It has the type `parser`: it gets the name and the content, and returns components or an error.
2. **Decode with `decodeJSON`, `decodeTOML` or `parseYAML`.** They stop at files that would take too much memory.
3. **Make each component with `pkg`.** It leaves out versions that are none, such as a link to a folder.
4. **Set the scope** when the file says what only development needs. Leave it empty when you cannot be sure.
5. **Return an error for what you do not understand,** such as a newer format. It becomes a problem in the result. An empty list would look like a project without vulnerabilities.
6. **Register the parser** in `parsersByName`, or in `parserFor` when it needs more than the text of the file. Both are in `internal/inventory/inventory.go`.
7. **Name the file in two more lists:** `manifests` in `internal/inventory/manifest.go`, so that its manifest counts as locked, and `developmentGroups` in `internal/inventory/scope.go`, if it has one group for development.

A new registry also needs its name from OSV.dev in `internal/model/model.go`.

## 3. Update it, if the tool can

Add an entry to `tools` in `internal/fix/tools.go`:

- `attempts` start with the gentlest command. The next one only gets what is still vulnerable.
- `sync` brings the lockfile in line after somebody changed the manifest.
- **Install scripts and plugins stay off,** in every command. An update must not run code of a package. When the tool cannot promise that, Mendwire only reads the file.
- Change only the lockfile and the version in the manifest, and install nothing.

`internal/triage/project.go` has to know the file too, so that nobody takes a line of it as a proof. Names that end in `.lock` are known already.

## 4. Test it

| Test | What to add |
| --- | --- |
| `TestParsersReadEveryFormat` in `internal/inventory/project_test.go` | the cases from step 1 |
| `FuzzParsersDoNotPanic` in the same file | the name, **at the end** of the list, because the examples below it count from the start; and one example |
| `TestDependencyFilesAreKnownEverywhere` in `internal/pipeline/dependency_files_test.go` | the name. It then tells you which package does not know the file |
| `TestCommands` in `internal/fix/tools_test.go` | the exact commands, if there is an update |

Then try it on a real project, and compare the number of packages with what the package manager lists:

```bash
make build && bin/mendwire check path/to/project
```

For an update, also run `bin/mendwire fix` in a copy of a project, and look at the whole diff.

## 5. Tell people

Add the file to the table in `docs/what-it-checks.md`, under **Check**, and under **Fix** only when both work. `docs/fix.md` says which program an update needs.
