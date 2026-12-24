package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/report"
)

type memoryOptions struct {
	configPath string
	only       []string // empty means all
	folder     string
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
			return a.memory(command.Context(), options, memoryReadVariable, pull)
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
			"It reads the address of the database from " + memoryWriteVariable + ". " + memoryCAVariable + "\n" +
			"can name a file with the certificate of the server's own authority.",
		Example: "  mendwire memory push --input facts",
		Args:    cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			return a.memory(command.Context(), options, memoryWriteVariable, push)
		},
	}
	command.Flags().StringVarP(&options.folder, "input", "i", "", "the folder with the facts")
	_ = command.MarkFlagRequired("input")
	options.addFlags(command)
	return command
}

func (o *memoryOptions) addFlags(command *cobra.Command) {
	flags := command.Flags()
	flags.StringVarP(&o.configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	flags.StringVar(&o.summary, "summary", "", "also write a Markdown summary to this file")
	flags.StringArrayVar(&o.only, "repository", nil, "only handle this configured repository (repeatable)")
}

// memory does one of the two commands with the database that a variable names,
// and says what it did, also when it failed in the middle.
func (a *App) memory(
	ctx context.Context, options memoryOptions, variable string,
	do func(ctx context.Context, store agent.Store, names []string, folder string) (account, error),
) error {
	if a.Getenv(writeTokenVariable) != "" {
		return fmt.Errorf("%s is set: this command has the address of the database, so keep the write token in the publish job", writeTokenVariable)
	}
	cfg, err := centralConfig(options.configPath, options.only)
	if err != nil {
		return err
	}
	store, err := a.store(variable)
	if err != nil {
		return err
	}
	names := make([]string, len(cfg.Repositories))
	for i, repository := range cfg.Repositories {
		names[i] = repository.Name
	}
	done, err := do(ctx, store, names, options.folder)
	if len(done.rows)+len(done.notes) == 0 { // it did not get far
		return err
	}
	if options.summary != "" {
		err = errors.Join(err, os.WriteFile(options.summary, []byte(shorten(done.markdown())), 0o600))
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

func push(ctx context.Context, store agent.Store, names []string, folder string) (account, error) {
	others, err := memory.Others(folder, names)
	if err != nil {
		return account{}, err
	}
	done := account{title: "Facts for the database", columns: []string{"new", "replaced", "known", "dropped", "left out", "removed"}}
	repositories, left := []agent.Known{}, []int{}
	for _, name := range names {
		facts, out, err := memory.Review(folder, name, time.Now())
		if err != nil { // what the folder says about the others is still good
			done.notes = append(done.notes, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		repositories, left = append(repositories, agent.Known{Name: name, Facts: facts}), append(left, out)
	}
	var problem error
	if len(done.notes) > 0 {
		problem = errors.New("some files could not be used")
	}
	pushed, expired, err := store.Push(ctx, repositories)
	for i, one := range pushed {
		done.rows = append(done.rows, row{one.Name, []int{one.Added, one.Replaced, one.Known, one.Dropped, left[i], one.Removed}})
	}
	for _, one := range repositories[len(pushed):] {
		done.notes = append(done.notes, one.Name+": not finished")
	}
	if others > 0 {
		done.notes = append(done.notes, "Ignored "+report.Count(others, "file")+" about something else.")
	}
	if expired > 0 {
		done.notes = append(done.notes, fmt.Sprintf("Deleted %s older than %d days.", report.Count(expired, "fact"), memory.MaxDays))
	}
	return done, errors.Join(problem, err)
}

// account says what a command did. It has numbers and no text of a fact, because
// a stranger could have written that, and a log outlives the facts.
type account struct {
	title   string
	columns []string
	rows    []row
	notes   []string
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
	return out.String()
}

func (a account) markdown() string {
	var out strings.Builder
	fmt.Fprintf(&out, "# %s\n\n| Repository | %s |\n| --- |%s\n", a.title, strings.Join(a.columns, " | "), strings.Repeat(" ---: |", len(a.columns)))
	for _, row := range a.rows {
		fmt.Fprintf(&out, "| %s |", report.Code(row.repository))
		for _, count := range row.counts {
			fmt.Fprintf(&out, " %d |", count)
		}
		out.WriteString("\n")
	}
	for _, note := range a.notes {
		fmt.Fprintf(&out, "\n%s\n", report.Escape(note))
	}
	return out.String()
}
