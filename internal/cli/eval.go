package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/eval"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/internal/triage"
)

// evalFile is the name of the results file that the eval writes and the report reads.
const evalFile = "eval.json"

// notStarted is in that file when the eval has asked nothing.
const notStarted = "{\"not_started\": true}\n"

type evalOptions struct {
	configPath, output, kind, summary, allowance string
	// maxCost is nil when the user does not say what the run may cost.
	maxCost *float64
}

// evalCommand measures the agent. Its subcommands label the questions and report
// the results.
func (a *App) evalCommand() *cobra.Command {
	var options evalOptions
	var maxCost float64
	command := &cobra.Command{
		Use:   "eval",
		Short: "Measure how well the agent answers",
		Long: "Eval asks the agent the questions that people labelled without seeing what the agent said,\n" +
			"in several ways, grades the answers, and writes " + evalFile + " in the output folder. It exits\n" +
			"with 0 when it ran, even when the results would fail the gate: `mendwire eval report` checks\n" +
			"the file, posts it and fails on the gate.\n\n" +
			"It clones the repositories at the labelled commits with " + readTokenVariable + ", and it reads\n" +
			"the API key of the model. It never uses the team memory of this computer.",
		Example: "  mendwire eval --config mendwire.yml --output eval-results --max-cost 5",
		Args:    cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if command.Flags().Changed("max-cost") {
				options.maxCost = &maxCost
			}
			return a.eval(command.Context(), options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	flags.StringVarP(&options.output, "output", "o", "", "folder for "+evalFile)
	flags.StringVar(&options.kind, "run", string(eval.Weekly), "which run: weekly, monthly or change")
	flags.StringVar(&options.summary, "summary", "", "also write the Markdown report to this file")
	flags.Float64Var(&maxCost, "max-cost", 0, "most dollars to spend (default: eval.max_budget_usd, or 20; without --config, a file can only lower it)")
	flags.StringVar(&options.allowance, "allowance", "", "what this eval may spend of limits.monthly_usd, as printed by mendwire costs reserve; without it and with that limit, the eval does not start")
	_ = command.MarkFlagRequired("output")
	command.AddCommand(a.evalQuestionsCommand(), a.evalReportCommand())
	return command
}

// eval runs the eval, and writes what it found. When the context ends, it writes
// what finished and then fails, as run does.
func (a *App) eval(ctx context.Context, options evalOptions) error {
	// A reader must never take the file of an earlier run for this one, so it goes
	// before anything can fail.
	if err := os.Remove(filepath.Join(options.output, evalFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	kind := eval.Kind(options.kind)
	if !slices.Contains([]eval.Kind{eval.Weekly, eval.Monthly, eval.Change}, kind) {
		return fmt.Errorf("--run %q is not a kind of eval: use %s, %s or %s", options.kind, eval.Weekly, eval.Monthly, eval.Change)
	}
	cfg, path, err := ownConfig(options.configPath)
	if err != nil {
		return err
	}
	limit, err := a.evalLimit(options, &cfg, path, kind)
	if err != nil {
		return err
	}
	if a.Getenv(writeTokenVariable) != "" {
		return fmt.Errorf("%s is set: this command shows project code to a model, so keep the write token in the report job", writeTokenVariable)
	}
	if err := a.refuseDatabase(); err != nil {
		return err
	}
	allowance, err := a.allowed(cfg, options.allowance)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(options.output, 0o750); err != nil {
		return err
	}
	a.logger().Info(fmt.Sprintf("this eval may spend up to $%.2f", limit), "run", kind)
	results, err := a.measure(ctx, cfg, filepath.Dir(path), kind, allowance)
	if err != nil {
		if allowance.ID != "" && !allowance.Used { // then the next job gives the money back
			err = errors.Join(err, os.WriteFile(filepath.Join(options.output, evalFile), []byte(notStarted), 0o600))
		}
		return err
	}
	written := filepath.Join(options.output, evalFile)
	err = writeEvalResults(written, results)
	if options.summary != "" {
		err = errors.Join(err, os.WriteFile(options.summary, []byte(shorten(grade.Markdown(results))), 0o600))
	}
	if err == nil && ctx.Err() == nil {
		_, err = fmt.Fprintln(a.Stdout, written)
	}
	return errors.Join(err, ctx.Err())
}

// evalLimit decides what a run may spend, and puts it into the configuration. The user
// can say any amount. A file that nobody named, but that was in the folder, can only
// lower the usual one: whoever wrote it may not be the one who pays.
func (a *App) evalLimit(options evalOptions, cfg *config.Config, path string, kind eval.Kind) (float64, error) {
	of := func(budgets *config.EvalBudgets) *float64 {
		switch kind {
		case eval.Monthly:
			return &budgets.Monthly
		case eval.Change:
			return &budgets.Change
		default:
			return &budgets.Weekly
		}
	}
	limit, usual := of(&cfg.Eval.MaxBudgetUSD), config.Default().Eval.MaxBudgetUSD
	switch most := *of(&usual); {
	case options.maxCost != nil:
		*limit = *options.maxCost
		if !(*limit >= triage.LeastBudget) || math.IsInf(*limit, 0) { // also when it is not a number
			return 0, fmt.Errorf("--max-cost %v is no limit for an eval: a question needs at least $%.2f", *limit, triage.LeastBudget)
		}
	case options.configPath == "" && *limit > most:
		a.logger().Warn(fmt.Sprintf("%s allows $%.2f for this eval, but a file that you do not name cannot allow more than $%.2f; "+
			"to use its limit, add --config %s", path, *limit, most, path))
		*limit = most
	}
	return *limit, nil
}

// measure runs the eval of a configuration in dir. It fails only before it asks
// anything, so an error means that nothing was spent.
func (a *App) measure(ctx context.Context, cfg config.Config, dir string, kind eval.Kind, allowance spend.Allowance) (grade.Results, error) {
	if !allowance.Unlimited {
		most, err := eval.MaxCost(cfg, kind)
		if err != nil {
			return grade.Results{}, err
		}
		if why := allowance.Empty(); why != "" {
			return grade.Results{}, fmt.Errorf("the eval did not start: it can cost $%.2f, and %s", most, why)
		}
		if allowance.USD < most {
			return grade.Results{}, fmt.Errorf("the eval did not start: it can cost $%.2f, and only $%.2f were set aside for it", most, allowance.USD)
		}
	}
	runner := eval.Runner{
		Config: cfg, Dir: dir, Kind: kind, Host: a.evalHost(), Clone: a.evalClone, Git: a.Runner,
		Log: a.logger(), Mendwire: Version(),
	}
	if cfg.Scanners.Gitleaks {
		runner.Secrets = a.evalSecrets(cfg)
	}
	if err := runner.Ready(); err != nil {
		return grade.Results{}, err
	}
	return runner.Run(ctx)
}

// evalHost builds the hosts of the eval from what the runner passes: the memory
// folder, the planted facts and the trace. It never uses the team memory of this
// computer, so an arm without a memory has none.
func (a *App) evalHost() func(config.Config, string, []memory.Fact, *agent.Trace) agent.Host {
	return func(cfg config.Config, folder string, plant []memory.Fact, trace *agent.Trace) agent.Host {
		host := a.host(cfg)
		host.Memory, host.Decisions, host.Plant, host.Trace = folder, nil, plant, trace
		return host
	}
}

// evalClone checks out one commit of a configured repository.
func (a *App) evalClone(ctx context.Context, repository, commit, dir string) error {
	owner, _, _ := strings.Cut(repository, "/")
	token, err := a.readToken(ctx, owner)
	if err != nil {
		return err
	}
	_, err = gitx.CloneAt(ctx, a.Runner, a.cloneURL(repository), commit, token, dir)
	return err
}

// evalSecrets looks for the files that a run would keep closed: those in which
// Gitleaks finds a secret that nobody accepted. The other scanners change nothing
// that the agent sees, so they stay off.
func (a *App) evalSecrets(cfg config.Config) func(context.Context, config.Repository, string) ([]string, error) {
	gitleaks := &scanner.Scanner{Runner: a.Runner, Config: config.Scanners{Gitleaks: true}}
	return func(ctx context.Context, repository config.Repository, dir string) ([]string, error) {
		found := gitleaks.Weaknesses(ctx, dir, nil)
		if !slices.Contains(found.Checked, scanner.Gitleaks) {
			return nil, fmt.Errorf("nobody could look for secrets: %s", strings.Join(found.Problems, "; "))
		}
		found.Accept(cfg.IgnoredIn(repository.Name), time.Now())
		return found.Secrets(), nil
	}
}

// writeEvalResults writes the file in one step: it writes a file beside it and
// renames it, so that a reader sees all of the results or none.
func writeEvalResults(path string, results grade.Results) (err error) {
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".eval-*.json")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(temporary.Name()))
		}
	}()
	_, err = temporary.Write(append(data, '\n'))
	if err = errors.Join(err, temporary.Close()); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}

type evalQuestionsOptions struct {
	dir, output, configPath, repository string
}

func (a *App) evalQuestionsCommand() *cobra.Command {
	var options evalQuestionsOptions
	command := &cobra.Command{
		Use:   "questions DIR",
		Short: "Write the questions of a repository for people to label",
		Long: "Questions checks the project in DIR and writes a file with the vulnerabilities that triage\n" +
			"would ask about, each with its advisory as it is today. People label the questions without\n" +
			"seeing any answer of the agent. It never calls a model.\n" +
			"It refuses to overwrite a file.",
		Example: "  mendwire eval questions ./web --output web.json --repository acme/web --config mendwire.yml",
		Args:    cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			if err := a.refuseDatabase(); err != nil {
				return err
			}
			options.dir = args[0]
			return a.evalQuestions(command.Context(), options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.output, "output", "o", "", "the file to write; it must not exist")
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml in DIR)")
	flags.StringVar(&options.repository, "repository", "", "DIR is a checkout of this configured repository: use its ignore entries, and what people wrote about it, its regions and the organization")
	_ = command.MarkFlagRequired("output")
	return command
}

func (a *App) evalQuestions(ctx context.Context, options evalQuestionsOptions) error {
	if _, err := os.Lstat(options.output); err == nil {
		return fmt.Errorf("%s exists: choose a file that does not", options.output)
	}
	cfg, _, err := loadConfig(options.configPath, options.dir)
	if err != nil {
		return err
	}
	repository, known := cfg.Repository(options.repository)
	if options.repository != "" && !known {
		return fmt.Errorf("%s is not in the configuration", options.repository)
	}
	commit, err := gitx.Open(a.Runner, options.dir).Head(ctx)
	if err != nil {
		return err
	}
	engine := a.engine(cfg)
	engine.Ignore = cfg.IgnoredIn(repository.Name)
	result, err := checkProject(ctx, engine, options.dir, cfg.Reading(repository))
	if err != nil {
		return err
	}
	if len(result.Undecided) > 0 { // attackers may use one of them, which decides more than any answer
		return incomplete(result.Undecided)
	}
	asked := slices.DeleteFunc(slices.Clone(result.Findings), triage.OnlyInTools)
	questions, err := freezeQuestions(ctx, asked, source.Details(engine.Sources), time.Now().UTC().Format(time.DateOnly))
	if err != nil {
		return err
	}
	file := grade.File{Commit: commit, Notes: repository.Facts, RegionNotes: freezeRegions(cfg.RegionsOf(repository)), Questions: questions}
	if options.repository != "" { // any other folder may not belong to the organization
		file.Organization = cfg.Organization.Facts
	}
	if err := file.Validate(false); err != nil {
		return err
	}
	return writeQuestions(options.output, file)
}

// freezeRegions returns what people know about the regions of one repository today.
func freezeRegions(regions []config.Region) []grade.RegionNotes {
	var frozen []grade.RegionNotes
	for _, region := range regions {
		notes := grade.RegionNotes{Name: region.Name, Text: region.Facts, Deployments: slices.Clone(region.Deployed.Services)}
		for i := range notes.Deployments {
			notes.Deployments[i].Repository = "" // the file is about one repository
		}
		frozen = append(frozen, notes)
	}
	return frozen
}

// freezeQuestions turns findings into questions, the most urgent first, as
// triage asks them. All versions of one package that have one advisory make one
// question, however the files spell the package: the first spelling counts. The
// text of each advisory is loaded once.
func freezeQuestions(ctx context.Context, findings []model.Finding, details func(context.Context, model.Advisory) (string, error), fetched string) ([]grade.Question, error) {
	findings = slices.Clone(findings)
	slices.SortStableFunc(findings, func(a, b model.Finding) int {
		return triage.Compare(a, b, triage.Decide(a, nil).Priority, triage.Decide(b, nil).Priority)
	})
	var questions []grade.Question
	index := map[string]int{}
	counts := map[string]int{}
	for _, finding := range findings {
		component := finding.Component
		if first := slices.IndexFunc(questions, func(q grade.Question) bool {
			return q.Ecosystem == component.Ecosystem && model.SameName(q.Package, component.Name)
		}); first >= 0 {
			component.Name = questions[first].Package
		}
		key := strings.Join([]string{component.Ecosystem, component.Name, finding.Advisory.ID}, " ")
		i, seen := index[key]
		if !seen {
			group := component.Ecosystem + "-" + component.Name
			counts[group]++
			text := ""
			if details != nil {
				var err error
				if text, err = details(ctx, finding.Advisory); text == "" && err != nil {
					return nil, fmt.Errorf("the text of %s could not be loaded: %w", finding.Advisory.ID, err)
				}
			}
			i = len(questions)
			index[key] = i
			questions = append(questions, grade.Question{
				ID: fmt.Sprintf("%s-%d", group, counts[group]), Group: group,
				Ecosystem: component.Ecosystem, Package: component.Name,
				Advisory: finding.Advisory, Details: text, Fetched: fetched, Pool: grade.PoolRandom,
			})
		}
		question := &questions[i]
		if !slices.Contains(question.Versions, component.Version) {
			question.Versions = append(question.Versions, component.Version)
			slices.Sort(question.Versions)
		}
		question.FixedVersion = cmp.Or(question.FixedVersion, finding.FixedVersion)
	}
	return questions, nil
}

// writeQuestions writes the file for the owner alone, and never replaces a file.
func writeQuestions(path string, file grade.File) (err error) {
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err = errors.Join(err, out.Close()); err != nil {
			_ = os.Remove(path)
		}
	}()
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(file)
}
