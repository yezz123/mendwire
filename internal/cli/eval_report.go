package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/eval"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/spend"
)

// maxEvalFile is the most bytes that the report reads of the results file.
const maxEvalFile = 16 << 20

type evalReportOptions struct {
	configPath, input, allowance string
	pullRequest                  int
}

// evalReportCommand posts the results of an eval. It runs in a job that can
// write to GitHub and has no key of a model.
func (a *App) evalReportCommand() *cobra.Command {
	var options evalReportOptions
	command := &cobra.Command{
		Use:   "report",
		Short: "Post the results of an eval, and fail when the gate fails",
		Long: "Report checks " + evalFile + " in the input folder as untrusted, because the job that wrote it\n" +
			"read other people's code. It posts the report, as a comment on the issue \"Mendwire eval\" in\n" +
			"tracker.repository or on a pull request of it, and then exits with an error that lists why when the\n" +
			"gate fails. A file that is refused posts nothing, and neither does a public tracker unless\n" +
			"tracker.allow_public is set, because the report names private repositories. It never runs a model.\n\n" +
			"In a workflow of tracker.repository, GITHUB_TOKEN is enough. Elsewhere it needs\n" +
			writeTokenVariable + ".",
		Example: "  mendwire eval report --input eval-results --pull-request 12",
		Args:    cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if command.Flags().Changed("pull-request") && options.pullRequest < 1 {
				return fmt.Errorf("--pull-request is %d, and a pull request is numbered from 1", options.pullRequest)
			}
			return a.evalReport(command, options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	flags.StringVarP(&options.input, "input", "i", "", "the folder with "+evalFile)
	flags.IntVar(&options.pullRequest, "pull-request", 0, "comment on this pull request of tracker.repository, and make no issue")
	flags.StringVar(&options.allowance, "allowance", "", "the text that the eval got from mendwire costs reserve, to give back what it did not spend")
	_ = command.MarkFlagRequired("input")
	return command
}

func (a *App) evalReport(command *cobra.Command, options evalReportOptions) error {
	setAside, err := idOf(options.allowance)
	if err != nil {
		return err
	}
	results, err := readEvalResults(filepath.Join(options.input, evalFile))
	idle := errors.Is(err, errNotStarted)
	if err != nil && !idle {
		return err
	}
	cfg, _, err := ownConfig(options.configPath)
	if err != nil {
		return err
	}
	issues, err := a.tracker(command.Context(), cfg)
	if err != nil {
		return err
	}
	if idle {
		if err := issues.Settle(command.Context(), setAside, spend.Report{At: time.Now()}); err != nil {
			return err
		}
		_, err := fmt.Fprintln(a.Stdout, "Nothing to post: the eval did not start, and its log says why.")
		return err
	}
	onPullRequest := command.Flags().Changed("pull-request")
	if here := a.Getenv(hereVariable); onPullRequest && here != "" && !strings.EqualFold(here, cfg.Tracker.Repository) {
		return fmt.Errorf("this workflow is in %s, so --pull-request %d would be another pull request in %s: run it in the repository of the tracker",
			here, options.pullRequest, cfg.Tracker.Repository)
	}
	ctx, text := command.Context(), grade.Markdown(results)
	if onPullRequest {
		err = issues.PostEvalOn(ctx, options.pullRequest, text)
	} else {
		var url string
		if url, err = issues.PostEval(ctx, text); err == nil {
			fmt.Fprintln(a.Stdout, url)
		}
	}
	err = errors.Join(err, issues.Settle(ctx, setAside, spentBy(cfg, results)))
	gate := results.Gate()
	if err != nil { // something is not written down, and the gate still matters
		if len(gate) > 0 {
			err = fmt.Errorf("%w\nthe eval also fails its gate:\n- %s", err, strings.Join(gate, "\n- "))
		}
		return err
	}
	if len(gate) > 0 { // the comment is up, so a failed gate still leaves it
		return fmt.Errorf("the eval fails its gate:\n- %s", strings.Join(gate, "\n- "))
	}
	return nil
}

// spentBy says what an eval cost. The names of its questions stay out: some of them
// are held out, and nobody may see those.
func spentBy(cfg config.Config, results grade.Results) spend.Report {
	purse := spend.NewPurse(spend.Allowance{Unlimited: true})
	for _, repository := range results.Repositories {
		name := repository.Name
		if _, known := cfg.Repository(name); !known {
			name = "" // the file is not to be trusted
		}
		for _, slot := range repository.Slots {
			if slot.Arm == eval.ArmAlwaysNotSure { // it asks nobody
				continue
			}
			asked := slot.Counts.Same + slot.Counts.Unsure + slot.Counts.Different + slot.Counts.Dangerous + slot.Counts.Unfinished
			if slot.CostUSD == 0 && asked == 0 {
				continue
			}
			model, err := cfg.FindModel(slot.Model)
			purse.Add(spend.Job{
				Repository: name, Kind: spend.Eval, Subject: slot.Arm, Model: slot.Model, USD: slot.CostUSD,
				Unknown: slot.CostUSD == 0 && (err != nil || model.Provider.Name != config.Anthropic && !llm.Free(model)),
			})
		}
	}
	jobs := purse.Jobs()
	return spend.Report{At: results.Started, USD: spend.Sum(jobs), Jobs: jobs}
}

// errNotStarted says that the eval has asked nothing.
var errNotStarted = errors.New("the eval did not start")

// readEvalResults reads the results file, which is not to be trusted. It has to
// be a plain file of a sensible size, and grade checks its shape.
func readEvalResults(path string) (grade.Results, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return grade.Results{}, fmt.Errorf("there is no %s in %s", evalFile, filepath.Dir(path))
	case err != nil:
		return grade.Results{}, err
	case !info.Mode().IsRegular():
		return grade.Results{}, fmt.Errorf("%s is not a plain file", path)
	case info.Size() > maxEvalFile:
		return grade.Results{}, fmt.Errorf("%s has %d bytes, and the limit is %d", path, info.Size(), maxEvalFile)
	}
	if info.Size() == int64(len(notStarted)) {
		if text, err := os.ReadFile(path); err != nil || string(text) == notStarted {
			return grade.Results{}, errors.Join(err, errNotStarted)
		}
	}
	return grade.ReadResults(path)
}
