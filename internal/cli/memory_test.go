package cli

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/memory"
)

const databasePassword = "correct/horse battery"

// databaseAddress has the password as an address needs it, with codes.
const databaseAddress = "postgres://some_reader:correct%2Fhorse%20battery@db.example.com/some_facts"

// database plays the program mendwire-team with the argument "memory". It gives
// one answer, and keeps what it was asked.
type database struct {
	missing          bool
	answer, messages string
	err              error

	command execx.Command
	asked   struct {
		Version      int
		Action       string
		Address, CA  string
		Limits       map[string]int
		Repositories []struct {
			Name  string
			Facts []memory.Fact
		}
		Scratch string
	}
}

func (d *database) Available(string) bool { return !d.missing }

func (d *database) Run(_ context.Context, command execx.Command) (string, error) {
	d.command = command
	if err := json.Unmarshal([]byte(command.Stdin), &d.asked); err != nil {
		return "", err
	}
	_, err := command.Stdout.Write([]byte(d.answer))
	return d.messages, errors.Join(err, d.err)
}

// databaseApp returns an app with two repositories, whose program is a fake.
func databaseApp(t *testing.T, program *database) (app *testApp, config string) {
	t.Helper()
	app = newApp(t)
	app.Runner = program
	app.Getenv = environment(map[string]string{memoryReadVariable: databaseAddress, memoryWriteVariable: databaseAddress})
	return app, settings(t, "version: 1\nrepositories:\n  - name: acme/web\n  - name: Acme/API\n")
}

// day returns the day some days ago, as facts have it.
func day(ago int) string { return time.Now().UTC().AddDate(0, 0, -ago).Format(time.DateOnly) }

func fact(text string, ago int) memory.Fact {
	return memory.Fact{Kind: memory.Entry, Text: text, File: "api/files.go", Line: 41, Proof: memory.ProofOf("api/files.go", text), Learned: day(ago)}
}

func pemOf(certificate *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}))
}

func encode(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAPullFillsTheFolderOfARun(t *testing.T) {
	t.Parallel()
	good, old := fact("Uploads come in through POST /files.", 3), fact("Too old.", 90)
	keyed := fact("The token is ghp_0123456789abcdefghij.", 2)
	program := &database{answer: `{"pulled":[{"name":"acme/web","facts":[` + encode(t, good) + `,` + encode(t, old) + `,` + encode(t, keyed) +
		`,{"line":99999999999999999999},{"kind":"entry","text":"No proof."}]},{"name":"Acme/API","facts":[]}]}`}
	app, config := databaseApp(t, program)
	folder, summary := filepath.Join(t.TempDir(), "facts"), filepath.Join(t.TempDir(), "summary.md")
	text := app.do(ExitOK, "memory", "pull", "-c", config, "-o", folder, "--summary", summary)
	if text != "acme/web: 2 loaded, 3 left out\nAcme/API: 0 loaded, 0 left out\n" {
		t.Errorf("it says %q", text)
	}
	contains(t, read(t, summary), "| Repository | loaded | left out |", "| `acme/web` | 2 | 3 |", "| `Acme/API` | 0 | 0 |")

	keyed.Text = "The token is [removed]."
	if facts, err := memory.Load(folder, "acme/web", time.Now()); err != nil || !slices.Equal(facts, []memory.Fact{good, keyed}) {
		t.Errorf("the folder has %+v, %v", facts, err)
	}
	if entries, err := os.ReadDir(folder); err != nil || len(entries) != 1 {
		t.Errorf("the folder holds %v, %v", entries, err)
	}
	asked := program.asked
	if asked.Version != 4 || asked.Action != "pull" || asked.Address != databaseAddress || asked.CA != "" || len(asked.Repositories) != 2 ||
		!maps.Equal(asked.Limits, map[string]int{"added": 20, "kept": 200, "days": 90, "seconds": 140}) || asked.Scratch != program.command.Dir {
		t.Errorf("the program was asked %+v", asked)
	}
	if _, err := os.Stat(asked.Scratch); err == nil {
		t.Error("the scratch folder is still there")
	}
}

func TestAPullLeavesAFolderWithFilesAlone(t *testing.T) {
	t.Parallel()
	program := &database{answer: `{"pulled":[{"name":"acme/web"},{"name":"Acme/API"}]}`}
	app, config := databaseApp(t, program)
	folder := project(t, map[string]string{"something": "else"})
	contains(t, app.do(ExitError, "memory", "pull", "-c", config, "-o", folder), "has files already")
	if program.asked.Address != "" {
		t.Error("the database was asked for nothing")
	}
	app.do(ExitOK, "memory", "pull", "-c", config, "-o", t.TempDir()) // an empty one is fine
}

// Everything in this folder was written by a job that ran other people's code.
func TestAPushSendsOnlyWhatIsRight(t *testing.T) {
	t.Parallel()
	program := &database{answer: `{"pushed":[{"name":"acme/web","added":2,"replaced":1,"known":3,"dropped":4,"removed":5}],"expired":6}`}
	app, config := databaseApp(t, program)
	folder, summary := t.TempDir(), filepath.Join(t.TempDir(), "summary.md")
	good, keyed, wrong := fact("Uploads come in through POST /files.", 3), fact("The token is ghp_0123456789abcdefghij.", 2), fact("Wrong.", 1)
	for name, facts := range map[string][]memory.Fact{"acme/web": {good, keyed}, "evil/other": {good}} {
		if _, err := memory.Put(folder, name, facts, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	// One file holds more than its writer would let through, and the other one is
	// about another repository than its name says.
	files, err := filepath.Glob(filepath.Join(folder, "*.json"))
	if err != nil || len(files) != 2 {
		t.Fatal(files, err)
	}
	var web, evil string
	for _, name := range files {
		if strings.Contains(read(t, name), "acme/web") {
			web = name
		} else {
			evil = name
		}
	}
	wrong.Proof = "no proof"
	raw := `{"version":1,"repository":"acme/web","facts":[` + encode(t, good) + `,` + strings.Replace(encode(t, keyed), "[removed]", "ghp_0123456789abcdefghij", 1) + `,` + encode(t, wrong) + `]}`
	if err := os.WriteFile(web, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := memory.Save(folder, "Acme/API", []memory.Fact{good}, time.Now()); err != nil {
		t.Fatal(err)
	}
	files, _ = filepath.Glob(filepath.Join(folder, "*.json"))
	files = slices.DeleteFunc(files, func(name string) bool { return name == web || name == evil })
	if err := os.WriteFile(files[0], []byte(read(t, evil)), 0o600); err != nil {
		t.Fatal(err)
	}

	text := app.do(ExitError, "memory", "push", "-c", config, "-i", folder, "--summary", summary)
	contains(t, text, "acme/web: 2 new, 1 replaced, 3 known, 4 dropped, 1 left out, 5 removed\n", "Acme/API: the memory file is of no use: it is about another repository\n",
		"Ignored 1 file about something else.\n", "Deleted 6 facts older than 90 days.\n", "mendwire: some files could not be used\n")
	contains(t, read(t, summary), "| `acme/web` | 2 | 1 | 3 | 4 | 1 | 5 |", "Ignored 1 file", "Deleted 6 facts", "it is about another repository")
	keyed.Text = "The token is [removed]."
	if asked := program.asked; asked.Action != "push" || len(asked.Repositories) != 1 || asked.Repositories[0].Name != "acme/web" ||
		!slices.Equal(asked.Repositories[0].Facts, []memory.Fact{good, keyed}) {
		t.Errorf("the program was asked %+v", asked)
	}
	for _, part := range []string{"Uploads", "evil", "token"} {
		if strings.Contains(text+read(t, summary), part) {
			t.Errorf("%q of a fact or a foreign file is shown in:\n%s", part, text)
		}
	}
}

func TestAPushWithoutFactsStillDeletesOldOnes(t *testing.T) {
	t.Parallel()
	program := &database{answer: `{"pushed":[{"name":"Acme/API"}],"expired":0}`}
	app, config := databaseApp(t, program)
	text := app.do(ExitOK, "memory", "push", "-c", config, "-i", t.TempDir(), "--repository", "acme/api")
	if text != "Acme/API: 0 new, 0 replaced, 0 known, 0 dropped, 0 left out, 0 removed\n" || program.asked.Action != "push" {
		t.Errorf("it says %q after %+v", text, program.asked)
	}
	contains(t, app.do(ExitError, "memory", "push", "-c", config, "-i", filepath.Join(t.TempDir(), "nowhere")), "nowhere")
}

// A push can end in the middle. What it stored before stays in the database.
func TestAPushSaysWhichRepositoriesItDidNotFinish(t *testing.T) {
	t.Parallel()
	program := &database{answer: `{"pushed":[{"name":"acme/web","added":2}],"expired":1,"problem":"the work in the database took too long"}`}
	app, config := databaseApp(t, program)
	summary := filepath.Join(t.TempDir(), "summary.md")
	text := app.do(ExitError, "memory", "push", "-c", config, "-i", t.TempDir(), "--summary", summary)
	contains(t, text, "acme/web: 2 new, 0 replaced, 0 known, 0 dropped, 0 left out, 0 removed\n", "Acme/API: not finished\n",
		"Deleted 1 fact older than 90 days.\n", "mendwire: mendwire-team: the work in the database took too long\n")
	contains(t, read(t, summary), "| `acme/web` | 2 |", "Acme/API: not finished")

	program.answer = `{"pushed":[],"problem":"no server at ` + databaseAddress + `"}`
	text = app.do(ExitError, "memory", "push", "-c", config, "-i", t.TempDir())
	contains(t, text, "acme/web: not finished\nAcme/API: not finished\n", "no server at [removed]")
}

func TestAPushThatFailsStillSaysWhichFilesAreBroken(t *testing.T) {
	t.Parallel()
	program := &database{messages: "the server of the database cannot be reached\n", err: errors.New("exit status 1")}
	app, config := databaseApp(t, program)
	folder := t.TempDir()
	breakFile(t, folder, "Acme/API", `{"version": 1, "repos`)
	contains(t, app.do(ExitError, "memory", "push", "-c", config, "-i", folder),
		"Acme/API: the memory file is of no use: it is broken", "acme/web: not finished\n", "some files could not be used", "cannot be reached")
}

// A job with project code wrote the file, and a log has to stay readable.
func TestABrokenFileCannotFillTheLog(t *testing.T) {
	t.Parallel()
	for _, content := range []string{
		`{"version": ` + strings.Repeat("9", 3_000_000) + `}`,
		`{"version": 1, "repository": "acme/web", "facts": [{"line": 1` + strings.Repeat("0", 3_000_000) + `}]}`,
	} {
		app, config := databaseApp(t, &database{answer: `{"pushed":[{"name":"Acme/API"}]}`})
		folder := t.TempDir()
		breakFile(t, folder, "acme/web", content)
		text := app.do(ExitError, "memory", "push", "-c", config, "-i", folder)
		if len(text) > 1000 {
			t.Errorf("it says %d characters", len(text))
			continue
		}
		contains(t, text, "acme/web: the memory file is of no use: it is broken")
	}
}

// breakFile writes something else into the file of a repository.
func breakFile(t *testing.T, folder, repository, content string) {
	t.Helper()
	if err := memory.Save(folder, repository, []memory.Fact{fact("Soon gone.", 1)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(folder, "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	if err := os.WriteFile(files[0], []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMoreRepositoriesGetMoreTime(t *testing.T) {
	t.Parallel()
	for count, want := range map[int]int{1: 130, 20: 320, 78: 900, 300: 900} {
		var config, answer strings.Builder
		for i := range count {
			fmt.Fprintf(&config, "  - name: acme/r%d\n", i)
			fmt.Fprintf(&answer, `,{"name":"acme/r%d"}`, i)
		}
		program := &database{answer: `{"pushed":[` + answer.String()[1:] + `]}`}
		app, _ := databaseApp(t, program)
		app.do(ExitOK, "memory", "push", "-c", settings(t, "version: 1\nrepositories:\n"+config.String()), "-i", t.TempDir())
		// The program needs a moment after its limit, to say what it did.
		if got := program.asked.Limits["seconds"]; got != want || program.command.Timeout < time.Duration(want+5)*time.Second {
			t.Errorf("%d repositories get %d seconds, and the program is stopped after %v", count, got, program.command.Timeout)
		}
	}
}

// Other users of a computer can see the arguments of a program, and everything
// that a program starts gets its environment.
func TestTheAddressIsOnlyInTheInputOfTheProgram(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the program is a shell script")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\n{ env; echo \"arguments: $*\"; } > '" + dir + "/seen'\ncat > '" + dir + "/input'\n" +
		"echo 'connect to " + databaseAddress + " failed' >&2\necho 'the password " + databasePassword + " (correct%2Fhorse%20battery) is wrong at db.example.com' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "mendwire-team"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv(memoryReadVariable, databaseAddress)
	t.Setenv(memoryWriteVariable, databaseAddress)
	for _, args := range [][]string{{"pull", "-o", filepath.Join(dir, "facts")}, {"push", "-i", t.TempDir()}} {
		app, config := databaseApp(t, nil)
		app.Runner, app.Getenv = execx.System{}, os.Getenv
		text := app.do(ExitError, append([]string{"memory", "-c", config}, args...)...)
		contains(t, text, "the password [removed] ([removed]) is wrong at [removed]")
		contains(t, read(t, filepath.Join(dir, "seen")), "arguments: memory\n", "PATH=")
		contains(t, read(t, filepath.Join(dir, "input")), databaseAddress)
		for _, part := range []string{"horse", "db.example.com", "some_reader", "some_facts"} {
			if strings.Contains(text+read(t, filepath.Join(dir, "seen")), part) {
				t.Errorf("%v: %q is shown in:\n%s%s", args, part, text, read(t, filepath.Join(dir, "seen")))
			}
		}
	}
}

func TestAProgramThatDoesNotAnswerWellIsAnError(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		program database
		want    string
	}{
		"of an earlier release": {database{messages: "this mendwire-team speaks version 3, and Mendwire version 4: install both from the same release\n", err: errors.New("exit status 1")}, "speaks version 3, and Mendwire version 4: install both from the same release"},
		"that is missing":       {database{missing: true}, "mendwire-team is not installed"},
		"with a broken answer":  {database{answer: `{"pulled":[` + databaseAddress}, "no answer that can be read"},
		"that forgets one":      {database{answer: `{"pulled":[{"name":"acme/web"}],"pushed":[{"name":"acme/web"}]}`}, "nothing about Acme/API"},
	} {
		for _, args := range [][]string{{"pull", "-o", filepath.Join(t.TempDir(), "facts")}, {"push", "-i", t.TempDir()}} {
			app, config := databaseApp(t, &tt.program)
			text := app.do(ExitError, append([]string{"memory", "-c", config}, args...)...)
			contains(t, text, tt.want)
			if strings.Contains(text, "horse") || strings.Contains(text, "some_reader") {
				t.Errorf("%s: the address is shown in %s", name, text)
			}
		}
	}
}

func TestTheMemoryCommandsSayWhatIsMissing(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"empty.yml": "version: 1\n", "key.crt": "no certificate"})
	app, config := databaseApp(t, &database{})
	folders := map[string]string{"pull": "--output", "push": "--input"}
	for action, flag := range folders {
		folder := t.TempDir()
		contains(t, app.do(ExitError, "memory", action, "-c", config), `required flag(s) "`+strings.TrimPrefix(flag, "--")+`" not set`)
		contains(t, app.do(ExitError, "memory", action, "-c", filepath.Join(dir, "empty.yml"), flag, folder), "lists no repositories")
		contains(t, app.do(ExitError, "memory", action, "-c", config, flag, folder, "--repository", "acme/other"), "acme/other is not in the configuration")
	}
	for action, variable := range map[string]string{"pull": memoryReadVariable, "push": memoryWriteVariable} {
		folder := t.TempDir()
		app.Getenv = environment(nil)
		contains(t, app.do(ExitError, "memory", action, "-c", config, folders[action], folder), variable+" is not set")
		for _, file := range []string{"key.crt", "nowhere.crt"} {
			app.Getenv = environment(map[string]string{variable: databaseAddress, memoryCAVariable: filepath.Join(dir, file)})
			contains(t, app.do(ExitError, "memory", action, "-c", config, folders[action], folder), memoryCAVariable, file)
		}
	}
	app.do(ExitError, "memory", "pul")
}

// A program with the address of the database has no use for a token that can
// write to GitHub.
func TestTheMemoryCommandsRefuseTheWriteToken(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"pull", "-o", t.TempDir()}, {"push", "-i", t.TempDir()}} {
		program := &database{}
		app, config := databaseApp(t, program)
		app.Getenv = environment(map[string]string{memoryReadVariable: databaseAddress, memoryWriteVariable: databaseAddress, writeTokenVariable: "ghp_write"})
		contains(t, app.do(ExitError, append([]string{"memory", "-c", config}, args...)...), writeTokenVariable+" is set", "keep the write token in the publish job")
		if program.asked.Address != "" {
			t.Errorf("%v started the program", args)
		}
	}
}

func TestTheServersOwnAuthorityGoesToTheProgram(t *testing.T) {
	t.Parallel()
	program := &database{answer: `{"pulled":[{"name":"acme/web"},{"name":"Acme/API"}]}`}
	app, config := databaseApp(t, program)
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	certificate := pemOf(server.Certificate())
	file := filepath.Join(project(t, map[string]string{"ca.crt": certificate}), "ca.crt")
	app.Getenv = environment(map[string]string{memoryReadVariable: databaseAddress, memoryCAVariable: file})
	app.do(ExitOK, "memory", "pull", "-c", config, "-o", t.TempDir())
	if program.asked.CA != certificate {
		t.Errorf("the program got %q", program.asked.CA)
	}
}

// Whoever runs or reads the code of a project must not be able to reach the
// facts about all the others.
func TestCommandsThatSeeProjectCodeRefuseADatabase(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0")})
	config := settings(t, "version: 1\ntracker: {repository: acme/security}\nrepositories:\n  - name: acme/web\n")
	for _, args := range [][]string{
		{"run", "-o", t.TempDir()},
		{"triage", dir},
		{"fix", dir},
		{"triage", "--issue", "7"},
		{"eval", "--output", t.TempDir()},
		{"eval", "questions", dir, "--output", filepath.Join(t.TempDir(), "questions.json")},
	} {
		for _, variable := range []string{memoryReadVariable, memoryWriteVariable} {
			app := newApp(t)
			app.Getenv = environment(map[string]string{variable: databaseAddress})
			text := app.do(ExitError, append(args, "-c", config)...)
			contains(t, text, variable+" is set", "keep the address of the database in the jobs of `mendwire memory`")
			if strings.Contains(text, "horse") {
				t.Errorf("%v shows the address: %s", args, text)
			}
		}
	}
}

// The dashboard shows the journal, and a person may share a picture of it.
func TestNothingAboutTheDatabaseGetsIntoTheJournal(t *testing.T) {
	t.Parallel()
	program := &database{messages: "connect to " + databaseAddress + " failed\n", err: errors.New("exit status 1")}
	app, config := databaseApp(t, program)
	app.Journal = t.TempDir()
	folder := t.TempDir()
	if err := memory.Save(folder, "acme/web", []memory.Fact{fact("Uploads come in through POST /files.", 1)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	app.do(ExitError, "memory", "push", "-c", config, "-i", folder)
	app.do(ExitError, "memory", "pull", "-c", config, "-o", t.TempDir())
	program.answer, program.messages, program.err = `{"pushed":[{"name":"acme/web","added":1},{"name":"Acme/API"}]}`, "", nil
	app.do(ExitOK, "memory", "push", "-c", config, "-i", folder)
	if runs := journals(t, app); len(runs) != 0 {
		t.Errorf("the memory commands wrote down %+v", runs)
	}

	app.do(ExitError, "run", "-c", config, "-o", t.TempDir()) // it refuses the address
	runs := journals(t, app)
	if len(runs) != 1 {
		t.Fatalf("%d journals: %+v", len(runs), runs)
	}
	contains(t, runs[0].Error, memoryReadVariable+" is set")
	text := read(t, filepath.Join(app.Journal, runs[0].ID+".jsonl"))
	for _, part := range []string{"horse", "db.example.com", "some_reader", "some_facts", "Uploads"} {
		if strings.Contains(text, part) {
			t.Errorf("%q is in the journal:\n%s", part, text)
		}
	}
}

// The whole design rests on this: what runs project code cannot reach the
// database, and what can reach it holds no other key.
func TestEachJobOfTheExampleHoldsOneKindOfSecret(t *testing.T) {
	t.Parallel()
	var workflow struct {
		Permissions map[string]string
		Jobs        map[string]any
	}
	if err := yaml.Unmarshal([]byte(read(t, "../../examples/central-with-memory/.github/workflows/mendwire.yml")), &workflow); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(workflow.Permissions, map[string]string{"contents": "read"}) {
		t.Errorf("a job without permissions of its own has %v", workflow.Permissions)
	}
	run := fmt.Sprint(workflow.Jobs["run"])
	secret := regexp.MustCompile(`secrets\.\w+|github\.token|\w+: write|actions/cache`)
	for name, want := range map[string][]string{
		"memory":   {"secrets.MENDWIRE_MEMORY_READ_URL"},
		"run":      {"actions/cache", "github.token", "secrets.LLM_GATEWAY_API_KEY", "secrets.MENDWIRE_READ_TOKEN"},
		"publish":  {"github.token", "issues: write", "secrets.MENDWIRE_WRITE_TOKEN"},
		"remember": {"secrets.MENDWIRE_MEMORY_WRITE_URL"},
		"digest":   {"github.token", "issues: write", "secrets.MENDWIRE_WRITE_TOKEN"},
	} {
		job, exists := workflow.Jobs[name]
		if !exists {
			t.Errorf("there is no job %s", name)
			continue
		}
		text, err := yaml.Marshal(job)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Compact(slices.Sorted(slices.Values(secret.FindAllString(string(text), -1)))); !slices.Equal(got, want) {
			t.Errorf("%s holds %v, want %v", name, got, want)
		}
		delete(workflow.Jobs, name)
	}
	if !strings.Contains(run, "needs.memory.result != 'success'") || !strings.Contains(run, "The team starts without") {
		t.Error("a run does not say that it has no facts, when the job memory failed")
	}
	if len(workflow.Jobs) > 0 {
		t.Errorf("nobody checks the jobs %v", slices.Collect(maps.Keys(workflow.Jobs)))
	}
}
