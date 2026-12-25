package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
)

type memoryOptions struct {
	configPath string
	only       []string // empty means all
	folder     string
	decisions  string // the folder of the job that publishes, or empty
	summary    string
}

func (a *App) memoryCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "memory",
		Short: "Move what teams of agents learned from and to a database",
		Long: "A team of agents keeps facts about each repository in the folder " + teamVariable + ".\n" +
			"In a workflow that folder is gone after the run. Pull fills it from a Postgres with\n" +
			"pgvector before a run, and push stores what is new in it afterwards. Both run in jobs of\n" +
			"their own, so that no job with project code can reach the database. Without a database\n" +
			"nobody needs them. docs/memory-database.md says how to set one up.",
		// Without these two, a mistyped subcommand would print the help and pass.
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error { return command.Help() },
	}
	command.AddCommand(a.memoryPullCommand(), a.memoryPushCommand())
	return command
}

func (a *App) memoryPullCommand() *cobra.Command {
	var options memoryOptions
	command := &cobra.Command{
		Use:   "pull",
		Short: "Fill a new folder with the facts from the database",
		Long: "Pull reads the facts about the configured repositories and writes one file for each that\n" +
			"has some. It never changes the database.\n\n" +
			"It reads the address of the database from " + memoryReadVariable + ", which should name\n" +
			"a user who can only read. " + memoryCAVariable + " can name a file with the certificate of\n" +
			"the server's own authority.",
		Example: "  mendwire memory pull --output facts\n  " + teamVariable + "=facts mendwire run",
		Args:    cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			store, names, err := a.memory(options, memoryReadVariable)
			if err != nil {
				return err
			}
			done, err := pull(command.Context(), store, names, options.folder)
			return errors.Join(err, a.tell(done, options.summary))
		},
	}
	command.Flags().StringVarP(&options.folder, "output", "o", "", "a new folder for the facts")
	_ = command.MarkFlagRequired("output")
	options.addFlags(command)
	return command
}

func (a *App) memoryPushCommand() *cobra.Command {
	var options memoryOptions
	command := &cobra.Command{
		Use:   "push",
		Short: "Store what is new in a folder in the database",
		Long: "Push checks the folder as untrusted, because the run that wrote it executed project code.\n" +
			"It stores new facts about the configured repositories, and deletes all that are older than\n" +
			strconv.Itoa(memory.MaxDays) + " days. A fact that is missing in the folder stays in the database.\n\n" +
			"What people decided about pull requests only comes from --decisions, the folder that\n" +
			"`mendwire publish --memory` wrote. The file about a repository in there replaces all that\n" +
			"is stored about its decisions. Without a file, or without the folder, they stay.\n\n" +
			"At the end, push looks for facts that at least three repositories share, and that are in\n" +
			"the database for a day. The file of --summary lists them, for a person to decide.\n\n" +
			"It reads the address of the database from " + memoryWriteVariable + ". " + memoryCAVariable + "\n" +
			"can name a file with the certificate of the server's own authority.",
		Example: "  mendwire memory push --input facts\n  mendwire memory push --input facts --decisions decisions --summary summary.md",
		Args:    cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			store, names, err := a.memory(options, memoryWriteVariable)
			if err != nil {
				return err
			}
			start := time.Now()
			done, err := push(command.Context(), store, names, options)
			if err = errors.Join(err, a.tell(done, options.summary)); !done.stored {
				return err
			}
			// By now everybody can see what is stored, also when this breaks.
			more := account{more: true}
			more.shared, more.notes = shared(command.Context(), store, names, agent.StoreTime(len(names))-time.Since(start))
			return errors.Join(err, a.tell(more, options.summary))
		},
	}
	command.Flags().StringVarP(&options.folder, "input", "i", "", "the folder with the facts")
	_ = command.MarkFlagRequired("input")
	command.Flags().StringVar(&options.decisions, "decisions", "", "the folder with what people decided, from the job that publishes")
	options.addFlags(command)
	return command
}

func (o *memoryOptions) addFlags(command *cobra.Command) {
	flags := command.Flags()
	flags.StringVarP(&o.configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	flags.StringVar(&o.summary, "summary", "", "also write a Markdown summary to this file")
	flags.StringArrayVar(&o.only, "repository", nil, "only handle this configured repository (repeatable)")
}

// memory returns the database that a variable names, and the names of the repositories
// that a command is about.
func (a *App) memory(options memoryOptions, variable string) (agent.Store, []string, error) {
	if a.Getenv(writeTokenVariable) != "" {
		return agent.Store{}, nil, fmt.Errorf("%s is set: this command has the address of the database, so keep the write token in the publish job", writeTokenVariable)
	}
	cfg, err := centralConfig(options.configPath, options.only)
	if err != nil {
		return agent.Store{}, nil, err
	}
	store, err := a.store(variable)
	return store, namesOf(cfg), err
}

// namesOf returns the names of the configured repositories.
func namesOf(cfg config.Config) []string {
	names := make([]string, len(cfg.Repositories))
	for i, repository := range cfg.Repositories {
		names[i] = repository.Name
	}
	return names
}

// tell says what a command did, also when it failed in the middle.
func (a *App) tell(done account, summary string) error {
	if len(done.rows)+len(done.notes)+len(done.shared) == 0 { // it did not get far
		return nil
	}
	var err error
	if summary != "" {
		err = done.write(summary)
	}
	_, printed := fmt.Fprint(a.Stdout, report.Printable(done.text()))
	return errors.Join(err, printed)
}

// store returns the database that a variable names.
func (a *App) store(variable string) (agent.Store, error) {
	store := agent.Store{Runner: a.Runner, Address: a.Getenv(variable)}
	if store.Address == "" {
		return store, fmt.Errorf("%s is not set: docs/memory-database.md says how to set up a database", variable)
	}
	if path := a.Getenv(memoryCAVariable); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return store, fmt.Errorf("%s: %w", memoryCAVariable, err)
		}
		if !x509.NewCertPool().AppendCertsFromPEM(data) {
			return store, fmt.Errorf("%s: %s holds no certificate", memoryCAVariable, path)
		}
		store.CA = string(data)
	}
	return store, nil
}

func pull(ctx context.Context, store agent.Store, names []string, folder string) (account, error) {
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return account{}, err
	}
	switch entries, err := os.ReadDir(folder); {
	case err != nil:
		return account{}, err
	case len(entries) > 0: // they could be what a run learned, and nobody stored yet
		return account{}, fmt.Errorf("%s has files already: name a new folder", folder)
	}
	pulled, err := store.Pull(ctx, names)
	if err != nil {
		return account{}, err
	}
	done := account{title: "Facts from the database", columns: []string{"loaded", "left out"}}
	for _, one := range pulled {
		kept, err := memory.Put(folder, one.Name, one.Facts, time.Now())
		if err != nil {
			return account{}, err
		}
		done.rows = append(done.rows, row{one.Name, []int{kept, len(one.Facts) - kept}})
	}
	return done, nil
}

func push(ctx context.Context, store agent.Store, names []string, options memoryOptions) (account, error) {
	others, err := memory.Others(options.folder, names)
	if err != nil {
		return account{}, err
	}
	done := account{title: "Facts for the database", columns: []string{"new", "replaced", "known", "dropped", "left out", "removed"}}
	decisions := options.decisions
	if decisions != "" {
		same, err := sameFolder(options.folder, decisions)
		if same {
			return account{}, errors.New("--input and --decisions are the same folder: a run cannot say what people decided")
		}
		var more int
		if err == nil {
			more, err = memory.Others(decisions, names)
		}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			done.notes = append(done.notes, "There is no folder with what people decided. What is stored stays.")
			decisions = ""
		case err != nil:
			return account{}, err
		}
		others += more
	}

	repositories, left := []agent.Known{}, []int{}
	forged, unknown := 0, 0
	var problem error
	broken := func(name string, err error) {
		done.notes = append(done.notes, fmt.Sprintf("%s: %v", name, err))
		problem = errors.New("some files could not be used") // what they say about the others is still good
	}
	for _, name := range names {
		one := agent.Known{Name: name}
		facts, out, err := memory.Review(options.folder, name, time.Now())
		if err != nil {
			broken(name, err)
		}
		for _, fact := range facts {
			if fact.Kind == memory.Decision { // the run executed project code, so it can have any
				forged++
			} else {
				one.Facts = append(one.Facts, fact)
			}
		}
		if decisions != "" {
			decided, known, more, failed := memory.Decided(decisions, name, time.Now())
			switch {
			case failed != nil:
				broken(name, failed)
			case known:
				one.Facts, one.Decided = append(one.Facts, decided...), true
			default:
				unknown++
			}
			out += more
		}
		if err == nil || one.Decided {
			repositories, left = append(repositories, one), append(left, out)
		}
	}

	stored, err := store.Push(ctx, repositories)
	for i, one := range stored.Pushed {
		done.rows = append(done.rows, row{one.Name, []int{one.Added, one.Replaced, one.Known, one.Dropped, left[i], one.Removed}})
	}
	for _, one := range repositories[len(stored.Pushed):] {
		done.notes = append(done.notes, one.Name+": not finished")
	}
	if others > 0 {
		done.notes = append(done.notes, "Ignored "+report.Count(others, "file")+" about something else.")
	}
	if forged > 0 { // most of them come from the database, and the run got them from there
		done.notes = append(done.notes, "Ignored "+report.Count(forged, "decision")+" in the folder of the run. New ones only come from the job that publishes.")
	}
	if unknown > 0 {
		done.notes = append(done.notes, "What people decided about "+report.Count(unknown, "repository")+" could not be read. What is stored stays.")
	}
	if stored.Expired > 0 {
		done.notes = append(done.notes, fmt.Sprintf("Deleted %s older than %d days.", report.Count(stored.Expired, "fact"), memory.MaxDays))
	}
	done.stored = err == nil
	return done, errors.Join(problem, err)
}

func sameFolder(a, b string) (bool, error) {
	first, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	second, err := os.Stat(b)
	return err == nil && os.SameFile(first, second), err
}

// shared returns the facts that several repositories have in common, or a note that
// says why nobody looked for them. That is no reason for a red workflow.
func shared(ctx context.Context, store agent.Store, names []string, limit time.Duration) ([]agent.Shared, []string) {
	found, err := store.Share(ctx, names, limit)
	if err != nil {
		return nil, []string{"Nobody looked for facts that several repositories share: " + err.Error()}
	}
	return found, nil
}

// account says what a command did. It has numbers and no text of a fact, because
// a stranger could have written that, and a log outlives the facts. Only the facts
// that repositories share have their text, and only in the summary.
type account struct {
	title   string
	columns []string
	rows    []row
	notes   []string
	shared  []agent.Shared
	stored  bool // whether a push did all of its work in the database
	more    bool // whether it only adds to an account before it
}

// row has the numbers of one repository, one for each column.
type row struct {
	repository string
	counts     []int
}

func (a account) text() string {
	var out strings.Builder
	for _, row := range a.rows {
		parts := make([]string, len(row.counts))
		for i, count := range row.counts {
			parts[i] = fmt.Sprint(count, " ", a.columns[i])
		}
		fmt.Fprintf(&out, "%s: %s\n", row.repository, strings.Join(parts, ", "))
	}
	for _, note := range a.notes {
		fmt.Fprintln(&out, note)
	}
	if len(a.shared) > 0 {
		fmt.Fprintf(&out, "Several repositories share %s. The file of --summary has the text.\n", report.Count(len(a.shared), "fact"))
	}
	return out.String()
}

// write puts the account into a file, or at its end when it adds to another one.
func (a account) write(path string) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if a.more {
		flags = os.O_WRONLY | os.O_CREATE | os.O_APPEND
	}
	file, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return err
	}
	_, err = file.WriteString(shorten(a.markdown()))
	return errors.Join(err, file.Close())
}

func (a account) markdown() string {
	var out strings.Builder
	if !a.more {
		a.table(&out)
	}
	for _, note := range a.notes {
		fmt.Fprintf(&out, "\n%s\n", report.Escape(note))
	}
	if len(a.shared) > 0 {
		out.WriteString(sharedHeading)
	}
	for _, one := range a.shared {
		names := make([]string, len(one.Repositories))
		for i, name := range one.Repositories {
			names[i] = report.Code(name)
		}
		text := report.Shorten(redact.Text(one.Text), memory.MaxText)
		fmt.Fprintf(&out, "- %s, in %s: %s\n", report.Escape(string(one.Kind)), report.Some(names, maxNames), report.EscapeLinks(text))
	}
	return out.String()
}

func (a account) table(out *strings.Builder) {
	fmt.Fprintf(out, "# %s\n\n| Repository | %s |\n| --- |%s\n", a.title, strings.Join(a.columns, " | "), strings.Repeat(" ---: |", len(a.columns)))
	for _, row := range a.rows {
		fmt.Fprintf(out, "| %s |", report.Code(row.repository))
		for _, count := range row.counts {
			fmt.Fprintf(out, " %d |", count)
		}
		out.WriteString("\n")
	}
}

const maxNames = 10 // of repositories, for one fact

// sharedHeading comes above facts that nobody has read yet.
const sharedHeading = `
## Facts that several repositories share

A person has to decide what these are worth. If one holds everywhere, write it into the file of organization.notes in your own words, and every agent gets it. Agents wrote these texts. Mendwire only compared their words, so another repository in a line can even say the opposite.

`
