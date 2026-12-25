package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/pipeline"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/triage"
)

type triageOptions struct {
	dir        string
	configPath string
	model      string
	team       bool
	packages   []string
	ids        []string
	format     string
	expect     string
	maxCost    *float64 // nil when the configuration decides
	repository string
	issue      int
	memory     string
	output     string
	code       bool
	access     bool
	allowance  string
}

func (a *App) triageCommand() *cobra.Command {
	var options triageOptions
	var maxCost float64
	command := &cobra.Command{
		Use:   "triage [DIR]",
		Short: "Ask an agent which vulnerabilities really affect a project",
		Long: "Triage checks a project and lets an AI model read its code, to find out whether each\n" +
			"vulnerability affects it. The model can only read. Mendwire looks up every proof the\n" +
			"model gives, and works out the priority with fixed rules.\n\n" +
			"`mendwire models` lists the models. Those from Anthropic run in Claude Code, with\n" +
			agent.KeyVariable + " or the login of the claude command. All others need the key of\n" +
			"their provider, for example LLM_GATEWAY_API_KEY.\n" +
			"What only development tools use is left out, unless attackers use the vulnerability or\n" +
			"you name it with --id or --package.\n" +
			"With --code, the model also judges the mistakes in the project's own code that the\n" +
			"rules of `mendwire check --also code` find. This needs Docker.\n" +
			"With --access-checks, agents list the places where data from outside comes in, and\n" +
			"look for one that somebody can use who should not. No rule can find that. A second\n" +
			"agent tries to prove each mistake wrong. This asks many questions, so it can cost all\n" +
			"of --max-cost.",
		Example: "  mendwire triage --package starlette\n" +
			"  mendwire triage --id CVE-2026-48710 --format json\n" +
			"  mendwire triage --code\n" +
			"  mendwire triage --access-checks --id access/missing-check --max-cost 5\n" +
			"  mendwire triage --model llmgateway/glm-5.4\n" +
			"  mendwire triage --model llmgateway/glm-5.4 --team\n" +
			"  mendwire triage --expect answers.json      # compare with answers a person wrote\n" +
			"  mendwire triage --issue 12                 # then: mendwire publish --issue 12",
		Args: cobra.MaximumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			if err := a.refuseDatabase(); err != nil {
				return err
			}
			options.dir = "."
			if len(args) == 1 {
				options.dir = args[0]
			}
			if command.Flags().Changed("max-cost") {
				options.maxCost = &maxCost
			}
			if options.issue != 0 {
				if len(args) > 0 {
					return errors.New("--issue takes no folder: it looks at the configured repositories")
				}
				return a.triageIssue(command.Context(), options)
			}
			for _, name := range []string{"memory", "output", "allowance"} {
				if command.Flags().Changed(name) {
					return fmt.Errorf("--%s works only with --issue", name)
				}
			}
			return a.triage(command.Context(), options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml in DIR)")
	flags.StringVarP(&options.model, "model", "m", "", "the model to ask (default: triage.model)")
	flags.BoolVar(&options.team, "team", false, "let the agent create other agents when a question needs them (default: team.enabled; without --config, a project cannot turn it on)")
	flags.StringArrayVarP(&options.packages, "package", "p", nil, "only this package (repeatable)")
	flags.StringArrayVar(&options.ids, "id", nil, "only this vulnerability (repeatable)")
	flags.BoolVar(&options.code, "code", false, "also judge what the rules of `check --also code` find in the project's own code")
	flags.BoolVar(&options.access, "access-checks", false, "also look for missing access checks in the project's own code, which no rule can find")
	flags.StringVarP(&options.format, "format", "f", "text", "text or json")
	flags.StringVar(&options.repository, "repository", "", "DIR is a checkout of this configured repository: use its ignore entries, and what people wrote about it, its regions and the organization")
	flags.StringVar(&options.expect, "expect", "", "file with the right answers, in the format of --format json; fails when the agent's answers differ")
	flags.Var((*issueNumber)(&options.issue), "issue", "look at what this issue in tracker.repository asks, in the configured repositories instead of DIR, and save the results for publish")
	flags.StringVar(&options.memory, "memory", "", "file that remembers the answers, for --issue")
	flags.StringVarP(&options.output, "output", "o", defaultResults, "folder for the results, for --issue")
	flags.StringVar(&options.allowance, "allowance", "", allowanceHelp+"; for --issue")
	for _, name := range []string{"repository", "expect", "package", "id", "format", "code", "access-checks"} {
		command.MarkFlagsMutuallyExclusive("issue", name)
	}
	for _, name := range []string{"package", "id", "code", "access-checks"} { // the file with the answers says what to ask
		command.MarkFlagsMutuallyExclusive("expect", name)
	}
	flags.Float64Var(&maxCost, "max-cost", 0, "most dollars to spend (default: triage.max_budget_usd; without --config, a project can only lower it)")
	return command
}

type triageReport struct {
	Findings []triage.Decided `json:"findings"`
	CostUSD  float64          `json:"cost_usd"`
	Waiting  int              `json:"waiting"`
	// Code is about the project's own code.
	Code []triage.Judgement `json:"code,omitempty"`
	// Access is about missing access checks.
	Access *triage.Explored `json:"access,omitempty"`
	// Note says why the agent was not asked about something.
	Note     string   `json:"note,omitempty"`
	Problems []string `json:"problems,omitempty"`
	// Replaced says which models could not be used, although others took over.
	Replaced []string `json:"replaced_models,omitempty"`
}

// mixed reports whether several models gave the answers.
func (r triageReport) mixed() bool {
	models := map[string]bool{}
	for _, item := range r.Findings {
		models[item.Model] = true
	}
	for _, item := range r.Code {
		models[item.Model] = true
	}
	if r.Access != nil {
		for _, item := range r.Access.Judgements {
			models[item.Model] = true
		}
	}
	return len(models) > 1
}

func (a *App) triage(ctx context.Context, options triageOptions) error {
	if options.format != "text" && options.format != "json" {
		return fmt.Errorf("unknown format %q (use text or json)", options.format)
	}
	var expected []triage.Answer
	if options.expect != "" {
		var err error
		if expected, err = readExpected(options.expect); err != nil {
			return err
		}
		for _, answer := range expected {
			options.ids = append(options.ids, answer.Vulnerability)
			options.packages = append(options.packages, answer.Package)
		}
	}
	answered, err := a.askAgent(ctx, options)
	if err != nil {
		return err
	}
	write := writeDecisions
	if options.format == "json" {
		write = writeJSON
	}
	if err := write(a.Stdout, answered); err != nil {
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

// askAgent checks the project and asks about what the command line wants.
func (a *App) askAgent(ctx context.Context, options triageOptions) (triageReport, error) {
	cfg, repository, err := options.settings()
	if err != nil {
		return triageReport{}, err
	}
	engine := a.engine(cfg)
	engine.Ignore = cfg.IgnoredIn(repository.Name)
	triager, err := a.triager(cfg, engine, nil)
	if err != nil {
		return triageReport{}, err
	}
	result, err := checkProject(ctx, engine, options.dir, cfg.Reading(repository))
	if err != nil {
		return triageReport{}, err
	}
	if err := checkNames(options.packages, result.Found); err != nil {
		return triageReport{}, err
	}
	wanted := slices.DeleteFunc(slices.Clone(result.Findings), func(finding model.Finding) bool { return !options.wants(finding) })
	if len(wanted) > 0 && len(result.Undecided) > 0 { // attackers may use one of them, which decides more than any answer
		return triageReport{}, incomplete(result.Undecided)
	}
	request := triage.Request{
		Repository: repository.Name, Dir: options.dir, Findings: wanted, Asked: options.asks(),
		Notes: repository.Facts, Regions: triage.RegionsOf(cfg, repository), Accepted: result.Ignored,
	}
	if options.repository != "" { // any other folder may not belong to the organization
		request.Organization = cfg.Organization.Facts
	}
	answers, err := triager.Run(ctx, request)
	if err != nil {
		return triageReport{}, err
	}
	decided := triage.Decisions(wanted, answers.Answers)
	a.decided(repository.Name, decided)
	answered := triageReport{
		Findings: decided, CostUSD: answers.CostUSD, Waiting: answers.Waiting,
		Note: options.note(result, wanted), Problems: answers.Problems, Replaced: answers.Notes,
	}
	if options.code {
		err = a.askAboutCode(ctx, a.judge(cfg, triager, nil), options, cfg, request, &answered)
	}
	if options.access && err == nil {
		err = a.askAboutAccess(ctx, a.explorer(cfg, triager.Budget), cfg, repository, request, &answered)
	}
	return answered, err
}

// askAboutAccess looks for missing access checks with the money that is left.
func (a *App) askAboutAccess(ctx context.Context, explorer *triage.Explorer, cfg config.Config, repository config.Repository, request triage.Request, answered *triageReport) error {
	explored, err := explorer.Run(ctx, pipeline.Exploration(cfg, repository, triage.ExploreRequest{
		Repository: request.Repository, Dir: request.Dir, Notes: request.Notes, Organization: request.Organization,
	}))
	answered.Access = &explored
	answered.CostUSD += explored.CostUSD
	answered.Waiting += len(explored.Waiting())
	answered.Problems = slices.Concat(answered.Problems, explored.Problems)
	answered.Replaced = append(answered.Replaced, explored.Notes...)
	return err
}

// askAboutCode adds the answers about the project's own code.
func (a *App) askAboutCode(ctx context.Context, judge *triage.Judge, options triageOptions, cfg config.Config, request triage.Request, answered *triageReport) error {
	tools, done, err := a.tools(ctx, config.Scanners{Opengrep: true})
	if err != nil {
		return err
	}
	defer done()
	found := a.weaknesses(ctx, tools, options.dir, cfg)
	if err := ctx.Err(); err != nil {
		return err
	}
	found.Accept(cfg.IgnoredIn(request.Repository), time.Now())
	places := slices.DeleteFunc(found.InCode(), func(place model.Weakness) bool {
		return len(options.ids) > 0 && !slices.Contains(options.ids, place.ID())
	})
	judged, err := judge.Run(ctx, triage.CodeRequest{
		Repository: request.Repository, Dir: request.Dir, Found: places, Notes: request.Notes, Organization: request.Organization,
	})
	answered.Code = judged.Judgements
	answered.CostUSD += judged.CostUSD
	answered.Waiting += judged.Waiting
	answered.Problems = slices.Concat(answered.Problems, found.Problems, judged.Problems)
	answered.Replaced = append(answered.Replaced, judged.Notes...)
	answered.Note = strings.TrimSpace(answered.Note + " " + codeNote(found, len(places)))
	return err
}

// codeNote says why there is nothing to judge, and what the rules did not see.
func codeNote(found scanner.Weaknesses, places int) string {
	var notes []string
	switch {
	case places > 0 || len(found.Problems) > 0:
	case len(found.InCode()) > 0:
		notes = append(notes, "No place in the project's own code matches --id.")
	case len(found.Accepted) > 0:
		notes = append(notes, fmt.Sprintf("The rules found nothing in the project's own code, apart from %s accepted in the configuration.", report.Count(len(found.Accepted), "place")))
	default:
		notes = append(notes, "The rules found nothing in the project's own code.")
	}
	if unread := len(found.Found) - len(found.InCode()); unread > 0 {
		notes = append(notes, fmt.Sprintf("%s could not be checked completely: `mendwire check --also code` names them.", report.Count(unread, "file")))
	}
	for _, notice := range found.Notices {
		notes = append(notes, strings.TrimSuffix(notice.Title, ".")+". "+notice.Detail)
	}
	return strings.Join(notes, " ")
}

// settings returns the configuration, and the repository that DIR is a checkout
// of, if one was named.
func (o triageOptions) settings() (config.Config, config.Repository, error) {
	cfg, path, err := loadConfig(o.configPath, o.dir)
	if err != nil {
		return cfg, config.Repository{}, err
	}
	if o.configPath == "" { // whoever wrote the file does not pay, and starts no programs
		cfg.Triage.MaxBudgetUSD = min(cfg.Triage.MaxBudgetUSD, config.Default().Triage.MaxBudgetUSD)
		cfg.Triage.MaxQuestionUSD = min(cfg.Triage.MaxQuestionUSD, config.Default().Triage.MaxQuestionUSD)
		cfg.Team, cfg.Guides, cfg.Triage.SecondLook = config.Default().Team, config.Default().Guides, config.Default().Triage.SecondLook
		cfg = cfg.Only(cfg.Triage.Model) // each other model would get the code too
	}
	o.apply(&cfg)
	if o.configPath == "" {
		if err := safeProvider(cfg, path, cfg.Triage.Model); err != nil {
			return cfg, config.Repository{}, err
		}
	}
	repository, known := cfg.Repository(o.repository)
	if o.repository != "" && !known {
		return cfg, repository, fmt.Errorf("%s is not in the configuration", o.repository)
	}
	return cfg, repository, nil
}

// apply puts what the command line says over the configuration.
func (o triageOptions) apply(cfg *config.Config) {
	if o.model != "" {
		*cfg = cfg.Only(o.model)
	}
	cfg.Team.Enabled = cfg.Team.Enabled || o.team
	cfg.AccessChecks.Enabled = o.access // it is a question of the command here, and not of the file
	if o.maxCost != nil {
		cfg.Triage.MaxBudgetUSD = *o.maxCost
	}
}

// asks reports whether the command line names what to look at.
func (o triageOptions) asks() bool { return len(o.ids)+len(o.packages) > 0 }

// note says why the agent is not asked about something, or returns "".
func (o triageOptions) note(result scan.Result, wanted []model.Finding) string {
	tools := onlyInTools(wanted)
	switch {
	case tools > 0 && !o.asks():
		return fmt.Sprintf("Not asked about %s that only development tools have. Use --id or --package to ask anyway.", report.Count(tools, "vulnerability"))
	case len(wanted) > 0:
		return ""
	case len(result.Findings) > 0:
		return "No known vulnerability matches --id and --package."
	case len(result.Ignored) > 0:
		return fmt.Sprintf("No known vulnerabilities, apart from %s accepted in the configuration.", report.Count(len(result.Ignored), "finding"))
	default:
		return "No known vulnerabilities."
	}
}

// onlyInTools counts the vulnerabilities that the agent is only asked about when
// a person wants it. One that also runs with the project is not among them.
func onlyInTools(findings []model.Finding) int {
	tools, project := map[string]bool{}, map[string]bool{}
	for _, finding := range findings {
		found := project
		if triage.OnlyInTools(finding) {
			found = tools
		}
		found[strings.Join([]string{finding.Component.Ecosystem, finding.Component.Name, finding.Advisory.ID}, " ")] = true
	}
	maps.DeleteFunc(tools, func(key string, _ bool) bool { return project[key] })
	return len(tools)
}

// wants reports whether the command line asks for a finding. Without --id and
// --package, it asks for all of them.
func (o triageOptions) wants(finding model.Finding) bool {
	id := len(o.ids) == 0 || slices.ContainsFunc(o.ids, func(id string) bool { return hasID(finding, id) })
	name := len(o.packages) == 0 || slices.ContainsFunc(o.packages, func(name string) bool { return model.SameName(finding.Component.Name, name) })
	return id && name
}

func writeJSON(w io.Writer, answered triageReport) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(answered)
}

func writeDecisions(w io.Writer, answered triageReport) error {
	var out strings.Builder
	line := func(start, text string) { out.WriteString(start + report.Plain(text) + "\n") }
	mixed := answered.mixed()
	by := func(model string) {
		if mixed && model != "" {
			line("  answered by ", model)
		}
	}
	second := func(says string, look *triage.Second) {
		if look == nil {
			return
		}
		line("  ", says)
		for _, proof := range look.Proof {
			line("  its proof: ", proof.String())
		}
	}
	for _, item := range answered.Findings {
		line(strings.ToUpper(item.Priority.String())+"  ", fmt.Sprintf("%s in %s %s", item.Vulnerability, item.Package, strings.Join(item.Versions, ", ")))
		line("  ", fmt.Sprintf("%s: %s", item.Verdict, item.Why))
		line("  ", item.Reason)
		for _, proof := range item.Proof {
			line("  proof: ", proof.String())
		}
		for _, exposure := range item.Exposure {
			line("  ", exposure.String())
		}
		by(item.Model)
		second(item.SecondLook(), item.Second)
		out.WriteString("\n")
	}
	inCode := func(title string, item triage.Judgement) {
		line(title+"  ", fmt.Sprintf("%s in %s:%d", item.Rule, item.File, item.Line))
		line("  ", item.Reason)
		for _, proof := range item.Proof {
			line("  proof: ", proof.String())
		}
		by(item.Model)
		second(item.SecondLook(), item.Second)
		out.WriteString("\n")
	}
	for _, item := range answered.Code {
		inCode(strings.ToUpper(string(item.Verdict)), item)
	}
	answeredPlaces := 0
	if answered.Access != nil {
		answeredPlaces = len(answered.Access.Entries) - len(answered.Access.Waiting())
		writeExplored(line, inCode, *answered.Access)
	}
	for _, problem := range answered.Problems {
		line("problem: ", problem)
	}
	for _, note := range answered.Replaced {
		line("note: ", note)
	}
	if answered.Note != "" {
		line("", answered.Note)
	}
	fmt.Fprintf(&out, "%d answered, %d not answered. Cost: $%.2f.\n", len(answered.Findings)+len(answered.Code)+answeredPlaces, answered.Waiting, answered.CostUSD)
	_, err := io.WriteString(w, out.String())
	return err
}

// writeExplored shows each place where data from outside comes in, with what the agents
// say, and what nobody has looked at.
func writeExplored(line func(start, text string), answer func(title string, item triage.Judgement), explored triage.Explored) {
	titles := map[triage.CodeVerdict]string{triage.Real: "MISSING CHECK", triage.Unclear: "NOT SURE", triage.Harmless: "NO MISSING CHECK"}
	for _, entry := range explored.Entries {
		if judgement := explored.Of(entry); judgement != nil {
			line("", fmt.Sprintf("%s, for %s", entry.Name, entry.Who))
			answer(titles[judgement.Verdict], *judgement)
		}
	}
	for _, entry := range explored.Waiting() {
		line("nobody has finished looking at: ", fmt.Sprintf("%s in %s:%d", entry.Name, entry.File, entry.Line))
	}
	for _, name := range explored.Unread {
		if name == "." {
			name = "all of the code"
		}
		line("nobody has read to look for places: ", name)
	}
	if explored.Accepted > 0 {
		line("", fmt.Sprintf("The configuration accepts %s.", report.Count(explored.Accepted, "place")))
	}
	if len(explored.Entries)+len(explored.Unread)+explored.Accepted == 0 {
		line("", "The agents found no place where data from outside comes in.")
	}
}
