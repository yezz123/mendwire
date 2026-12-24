package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/triage"
)

// evalCommand is the parent of the commands that measure the agent.
func (a *App) evalCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "eval",
		Short: "Measure how well the agent answers",
		Long:  "Eval measures the agent against answers that people wrote without seeing what the agent said.",
	}
	command.AddCommand(a.evalQuestionsCommand())
	return command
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
			options.dir = args[0]
			return a.evalQuestions(command.Context(), options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.output, "output", "o", "", "the file to write; it must not exist")
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml in DIR)")
	flags.StringVar(&options.repository, "repository", "", "DIR is a checkout of this configured repository: use its notes and ignore entries")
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
	file := grade.File{Commit: commit, Notes: repository.Facts, Questions: questions}
	if err := file.Validate(false); err != nil {
		return err
	}
	return writeQuestions(options.output, file)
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
