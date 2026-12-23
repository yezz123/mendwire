package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/pipeline"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/tracker"
	"github.com/yezz123/mendwire/internal/triage"
)

type triageOptions struct {
	dir        string
	configPath string
	model      string
	packages   []string
	ids        []string
	format     string
	expect     string
	maxCost    float64
	repository string
	issue      int
	memory     string
	output     string
}

func (a *App) triageCommand() *cobra.Command {
	var options triageOptions
	command := &cobra.Command{
		Use:   "triage [DIR]",
		Short: "Ask an agent which vulnerabilities really affect a project",
		Long: "Triage checks a project and lets an AI model read its code, to find out whether each\n" +
			"vulnerability affects it. The model can only read. Mendwire looks up every proof the\n" +
			"model gives, and works out the priority with fixed rules.\n\n" +
			"`mendwire models` lists the models. Those from Anthropic run in Claude Code, with\n" +
			agent.KeyVariable + " or the login of the claude command. All others need the key of\n" +
			"their provider, for example LLM_GATEWAY_API_KEY.\n" +
			"What only development tools use is left out, unless attackers use the vulnerability.",
		Example: "  mendwire triage --package starlette\n" +
			"  mendwire triage --id CVE-2026-48710 --format json\n" +
			"  mendwire triage --model llmgateway/glm-5.4\n" +
			"  mendwire triage --expect answers.json      # compare with answers a person wrote\n" +
			"  mendwire triage --issue 12                 # then: mendwire publish --issue 12",
		Args: cobra.MaximumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			options.dir = "."
			if len(args) == 1 {
				options.dir = args[0]
			}
			if options.issue != 0 {
				return a.triageIssue(command.Context(), options)
			}
			return a.triage(command.Context(), options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml in DIR)")
	flags.StringVarP(&options.model, "model", "m", "", "the model to ask (default: triage.model)")
	flags.StringArrayVarP(&options.packages, "package", "p", nil, "only this package (repeatable)")
	flags.StringArrayVar(&options.ids, "id", nil, "only this vulnerability (repeatable)")
	flags.StringVarP(&options.format, "format", "f", "text", "text or json")
	flags.StringVar(&options.repository, "repository", "", "DIR is a checkout of this configured repository: use its notes and ignore entries")
	flags.StringVar(&options.expect, "expect", "", "file with the right answers, in the format of --format json; fails when the agent's answers differ")
	flags.IntVar(&options.issue, "issue", 0, "look at what this issue in tracker.repository asks, in the configured repositories instead of DIR, and save the results for publish")
	flags.StringVar(&options.memory, "memory", "", "file that remembers the answers, for --issue")
	flags.StringVarP(&options.output, "output", "o", defaultResults, "folder for the results, for --issue")
	command.MarkFlagsMutuallyExclusive("issue", "repository")
	command.MarkFlagsMutuallyExclusive("issue", "expect")
	command.MarkFlagsMutuallyExclusive("issue", "package")
	command.MarkFlagsMutuallyExclusive("issue", "id")
	flags.Float64Var(&options.maxCost, "max-cost", 0, "most dollars to spend (default: triage.max_budget_usd)")
	return command
}

type triageReport struct {
	Findings []triage.Decided `json:"findings"`
	CostUSD  float64          `json:"cost_usd"`
	Waiting  int              `json:"waiting"`
	Problems []string         `json:"problems,omitempty"`
}

func (a *App) triage(ctx context.Context, options triageOptions) error {
	if options.format != "text" && options.format != "json" {
		return fmt.Errorf("unknown format %q (use text or json)", options.format)
	}
	cfg, path, err := loadConfig(options.configPath, options.dir)
	if err != nil {
		return err
	}
	cfg.Triage.Model = cmp.Or(options.model, cfg.Triage.Model)
	if options.configPath == "" {
		if err := safeProvider(cfg, path, cfg.Triage.Model); err != nil {
			return err
		}
	}
	repository := config.Repository{}
	if options.repository != "" {
		known := slices.IndexFunc(cfg.Repositories, func(r config.Repository) bool { return r.Name == options.repository })
		if known < 0 {
			return fmt.Errorf("%s is not in the configuration", options.repository)
		}
		repository = cfg.Repositories[known]
	}
	var expected []triage.Answer
	if options.expect != "" {
		if expected, err = readExpected(options.expect); err != nil {
			return err
		}
		for _, answer := range expected {
			options.ids = append(options.ids, answer.Vulnerability)
			options.packages = append(options.packages, answer.Package)
		}
	}
	if options.maxCost > 0 {
		cfg.Triage.MaxBudgetUSD = options.maxCost
	}
	reader := &agent.Reader{Host: a.host(cfg)}
	if err := reader.ReadyHere(); err != nil {
		return err
	}
	found, err := inventory.Project(options.dir, cfg.Reading(repository))
	if err != nil {
		return err
	}
	engine := a.engine(cfg)
	engine.Ignore = cfg.IgnoredIn(options.repository)
	result := engine.Scan(ctx, found)
	if !result.Complete() {
		return fmt.Errorf("the check is incomplete: %s", strings.Join(result.Problems, "; "))
	}
	findings := slices.DeleteFunc(result.Findings, func(finding model.Finding) bool {
		wrongID := len(options.ids) > 0 && !slices.ContainsFunc(options.ids, func(id string) bool { return hasID(finding, id) })
		return wrongID || len(options.packages) > 0 && !slices.ContainsFunc(options.packages, func(name string) bool { return sameName(finding.Component.Name, name) })
	})
	answers, err := a.triager(cfg, engine, reader, nil).Run(ctx, triage.Request{
		Repository: options.repository, Dir: options.dir, Findings: findings, Notes: repository.Facts, Accepted: result.Ignored,
	})
	if err != nil {
		return err
	}
	answered := triageReport{triage.Decisions(findings, answers.Answers), answers.CostUSD, answers.Waiting, answers.Problems}
	if options.format == "json" {
		encoder := json.NewEncoder(a.Stdout)
		encoder.SetIndent("", "  ")
		encoder.SetEscapeHTML(false)
		err = encoder.Encode(answered)
	} else {
		err = writeDecisions(a.Stdout, answered)
	}
	if err != nil {
		return err
	}
	if len(answered.Problems) > 0 {
		return errors.New("some questions were not answered")
	}
	if options.expect != "" {
		return a.compare(expected, answered)
	}
	return nil
}

// triageIssue looks at what an issue asks, and saves the results for publish.
// It only reads from GitHub. A failure is saved too, so that publish can say so
// under the issue, because nobody watches the workflow.
func (a *App) triageIssue(ctx context.Context, options triageOptions) error {
	cfg, err := centralConfig(options.configPath, nil)
	if err != nil {
		return err
	}
	if cfg.Tracker.Repository == "" {
		return errors.New("--issue needs tracker.repository in the configuration")
	}
	cfg.Triage.Model = cmp.Or(options.model, cfg.Triage.Model)
	if options.maxCost > 0 {
		cfg.Triage.MaxBudgetUSD = options.maxCost
	}
	issues, err := a.tracker(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(options.output, 0o750); err != nil {
		return err
	}
	request, err := issues.Request(ctx, options.issue)
	if err != nil {
		return err
	}
	results := bundle.Bundle{StartedAt: time.Now().UTC()}
	results.Repositories, err = a.look(ctx, cfg, request, options.memory)
	if err != nil {
		results.Repositories = nil
		for _, name := range request.Repositories {
			results.Repositories = append(results.Repositories, bundle.Repository{Name: name, Error: err.Error()})
		}
	}
	results.FinishedAt = time.Now().UTC()
	if err := errors.Join(err, bundle.Write(options.output, results)); err != nil {
		return err
	}
	cost := 0.0
	for _, repository := range results.Repositories {
		cost += repository.Triage.CostUSD
	}
	_, err = fmt.Fprintf(a.Stdout, "Looked into issue %d. Cost: $%.2f. `mendwire publish --issue %d` writes the answer.\n", options.issue, cost, options.issue)
	return err
}

func (a *App) look(ctx context.Context, cfg config.Config, request tracker.Request, memory string) ([]bundle.Repository, error) {
	reader := &agent.Reader{Host: a.host(cfg)}
	if err := reader.Ready(); err != nil {
		return nil, fmt.Errorf("the agent cannot run: %w", err)
	}
	engine := a.engine(cfg)
	remembered := pipeline.LoadMemory(memory)
	runner := &pipeline.Pipeline{
		Config: cfg, Engine: engine, Tools: a.Runner, Triager: a.triager(cfg, engine, reader, remembered),
		Scanner:  &scanner.Scanner{Tools: a.Runner, Config: cfg.Scanners},
		CloneURL: a.cloneURL, ReadToken: a.Getenv(readTokenVariable), Log: a.logger(),
	}
	wanted := slices.DeleteFunc(slices.Clone(cfg.Repositories), func(r config.Repository) bool { return !slices.Contains(request.Repositories, r.Name) })
	results, err := runner.Look(ctx, wanted, cmp.Or(request.Text, "A person asks to look at this again."), request.Covers)
	if err == nil && memory != "" {
		err = remembered.Save(memory)
	}
	return results, err
}

// triager connects the agent to the advisories and to the answers of earlier
// runs.
func (a *App) triager(cfg config.Config, engine *scan.Engine, asker triage.Asker, memory triage.Memory) *triage.Triager {
	triager := &triage.Triager{Asker: asker, Model: cfg.Triage.Model, Budget: triage.NewBudget(cfg.Triage.MaxBudgetUSD), Memory: memory, Now: time.Now}
	for _, feed := range engine.Sources {
		if osv, ok := feed.(interface {
			Details(context.Context, model.Advisory) (string, error)
		}); ok {
			triager.Details = osv.Details
		}
	}
	return triager
}

func writeDecisions(w io.Writer, report triageReport) error {
	var out strings.Builder
	for _, item := range report.Findings {
		fmt.Fprintf(&out, "%s  %s in %s %s\n", strings.ToUpper(item.Priority.String()), item.Vulnerability, item.Package, strings.Join(item.Versions, ", "))
		fmt.Fprintf(&out, "  %s: %s\n  %s\n", item.Verdict, item.Why, item.Reason)
		for _, proof := range item.Proof {
			fmt.Fprintf(&out, "  proof: %s\n", proof)
		}
		out.WriteString("\n")
	}
	for _, problem := range report.Problems {
		fmt.Fprintf(&out, "problem: %s\n", problem)
	}
	fmt.Fprintf(&out, "%d answered, %d not answered. Cost: $%.2f.\n", len(report.Findings), report.Waiting, report.CostUSD)
	_, err := io.WriteString(w, out.String())
	return err
}

func readExpected(path string) ([]triage.Answer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file struct {
		Findings []triage.Answer `json:"findings"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(file.Findings) == 0 {
		return nil, fmt.Errorf("%s has no findings", path)
	}
	for i, answer := range file.Findings {
		if err := answer.Validate(); err != nil {
			return nil, fmt.Errorf("%s: findings[%d] (%s): %w", path, i, answer.Vulnerability, err)
		}
	}
	return file.Findings, nil
}

// hasID reports whether a finding goes by an ID, which may be another name for
// the same vulnerability.
func hasID(finding model.Finding, id string) bool {
	return slices.ContainsFunc(finding.Advisory.IDs(), func(known string) bool { return strings.EqualFold(known, id) })
}

// sameName compares package names the way people write them: "PyYAML" and
// "pyyaml", or "typing_extensions" and "typing-extensions".
func sameName(a, b string) bool {
	plain := strings.NewReplacer("_", "-", ".", "-")
	return strings.EqualFold(plain.Replace(a), plain.Replace(b))
}

// compare holds the agent's answers against a person's. "Not sure" is safe,
// because Mendwire then treats the project as affected. Calling an affected
// project "not affected" is the mistake that must never happen.
func (a *App) compare(expected []triage.Answer, report triageReport) error {
	same, unsure, wrong, dangerous := 0, 0, 0, 0
	for _, want := range expected {
		index := slices.IndexFunc(report.Findings, func(d triage.Decided) bool {
			return hasID(d.Finding, want.Vulnerability) && sameName(d.Package, want.Package)
		})
		got := triage.Verdict("no answer")
		if index >= 0 {
			got = report.Findings[index].Verdict
		}
		switch got {
		case want.Verdict:
			same++
			continue
		case triage.NotAffected:
			dangerous++
		case triage.NotSure:
			unsure++
		default:
			wrong++
		}
		fmt.Fprintf(a.Stderr, "%s in %s: expected %q, got %q\n", want.Vulnerability, want.Package, want.Verdict, got)
	}
	fmt.Fprintf(a.Stderr, "Compared with %d expected answers: %d the same, %d unsure, %d different, %d wrongly \"not affected\".\n", len(expected), same, unsure, wrong, dangerous)
	if wrong+dangerous > 0 {
		return errors.New("the agent's answers differ from the expected ones")
	}
	return nil
}
