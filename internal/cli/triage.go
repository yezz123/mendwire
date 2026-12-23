package cli

import (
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
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/triage"
)

type triageOptions struct {
	dir        string
	configPath string
	packages   []string
	ids        []string
	format     string
	expect     string
	maxCost    float64
}

func (a *App) triageCommand() *cobra.Command {
	var options triageOptions
	command := &cobra.Command{
		Use:   "triage [DIR]",
		Short: "Ask an agent which vulnerabilities really affect a project",
		Long: "Triage checks a project and lets Claude Code read its code, to find out whether each\n" +
			"vulnerability affects it. The agent can only read. Mendwire looks up every proof the\n" +
			"agent gives, and works out the priority with fixed rules.\n\n" +
			"It uses " + agent.KeyVariable + " when that is set, and the login of the claude command otherwise.\n" +
			"What only development tools use is left out, unless attackers use the vulnerability.",
		Example: "  mendwire triage --package starlette\n" +
			"  mendwire triage --id CVE-2026-48710 --format json\n" +
			"  mendwire triage --expect answers.json      # compare with answers a person wrote",
		Args: cobra.MaximumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			options.dir = "."
			if len(args) == 1 {
				options.dir = args[0]
			}
			return a.triage(command.Context(), options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml in DIR)")
	flags.StringArrayVarP(&options.packages, "package", "p", nil, "only this package (repeatable)")
	flags.StringArrayVar(&options.ids, "id", nil, "only this vulnerability (repeatable)")
	flags.StringVarP(&options.format, "format", "f", "text", "text or json")
	flags.StringVar(&options.expect, "expect", "", "file with the right answers, in the format of --format json; fails when the agent's answers differ")
	flags.Float64Var(&options.maxCost, "max-cost", 0, "most dollars to spend (default: triage.max_budget_usd)")
	return command
}

// decided is an answer together with what follows from it.
type decided struct {
	triage.Answer
	triage.Decision
}

type triageReport struct {
	Findings []decided `json:"findings"`
	CostUSD  float64   `json:"cost_usd"`
	Waiting  int       `json:"waiting"`
	Problems []string  `json:"problems,omitempty"`
}

func (a *App) triage(ctx context.Context, options triageOptions) error {
	if options.format != "text" && options.format != "json" {
		return fmt.Errorf("unknown format %q (use text or json)", options.format)
	}
	cfg, _, err := loadConfig(options.configPath, options.dir)
	if err != nil {
		return err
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
	reader := &agent.Reader{Runner: a.Runner, Config: cfg.Triage, Key: a.Getenv(agent.KeyVariable)}
	if err := reader.Installed(); err != nil {
		return err
	}
	found, err := inventory.Project(options.dir, cfg.ExcludePaths)
	if err != nil {
		return err
	}
	engine := a.engine(cfg)
	result := engine.Scan(ctx, found)
	if !result.Complete() {
		return fmt.Errorf("the check is incomplete: %s", strings.Join(result.Problems, "; "))
	}
	findings := slices.DeleteFunc(result.Findings, func(finding model.Finding) bool {
		wrongID := len(options.ids) > 0 && !slices.ContainsFunc(finding.Advisory.IDs(), func(id string) bool { return slices.Contains(options.ids, id) })
		return wrongID || len(options.packages) > 0 && !slices.Contains(options.packages, finding.Component.Name)
	})
	answers, err := a.triager(cfg, engine, reader, nil).Run(ctx, triage.Request{Dir: options.dir, Findings: findings})
	if err != nil {
		return err
	}
	report := decisions(findings, answers)
	if options.format == "json" {
		encoder := json.NewEncoder(a.Stdout)
		encoder.SetIndent("", "  ")
		encoder.SetEscapeHTML(false)
		err = encoder.Encode(report)
	} else {
		err = writeDecisions(a.Stdout, report)
	}
	if err != nil {
		return err
	}
	if len(report.Problems) > 0 {
		return errors.New("some questions were not answered")
	}
	if options.expect != "" {
		return a.compare(expected, report)
	}
	return nil
}

// triager connects the agent to the advisories and to the answers of earlier
// runs.
func (a *App) triager(cfg config.Config, engine *scan.Engine, asker triage.Asker, memory triage.Memory) *triage.Triager {
	triager := &triage.Triager{Asker: asker, Budget: triage.NewBudget(cfg.Triage.MaxBudgetUSD), Memory: memory, Now: time.Now}
	for _, feed := range engine.Sources {
		if osv, ok := feed.(interface {
			Details(context.Context, model.Advisory) (string, error)
		}); ok {
			triager.Details = osv.Details
		}
	}
	return triager
}

func decisions(findings []model.Finding, result triage.Result) triageReport {
	report := triageReport{Findings: []decided{}, CostUSD: result.CostUSD, Waiting: result.Waiting, Problems: result.Problems}
	triage.Sort(findings, result.Answers)
	seen := map[string]bool{}
	for _, finding := range findings {
		answer := triage.Find(result.Answers, finding)
		if key := finding.Component.Name + "\x00" + finding.Advisory.ID; answer != nil && !seen[key] {
			seen[key] = true
			report.Findings = append(report.Findings, decided{*answer, triage.Decide(finding, answer)})
		}
	}
	return report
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

// compare holds the agent's answers against a person's. "Not sure" is safe,
// because Mendwire then treats the project as affected. Calling an affected
// project "not affected" is the mistake that must never happen.
func (a *App) compare(expected []triage.Answer, report triageReport) error {
	same, unsure, wrong, dangerous := 0, 0, 0, 0
	for _, want := range expected {
		index := slices.IndexFunc(report.Findings, func(d decided) bool {
			return d.Vulnerability == want.Vulnerability && d.Package == want.Package
		})
		got := triage.Verdict("no answer")
		if index >= 0 {
			got = report.Findings[index].Verdict
		}
		switch {
		case got == want.Verdict:
			same++
			continue
		case got == triage.NotAffected:
			dangerous++
		case got == triage.NotSure:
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
