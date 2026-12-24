package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/trial"
)

func (a *App) modelsCommand() *cobra.Command {
	var configPath, provider string
	command := &cobra.Command{
		Use:   "models [SEARCH]",
		Short: "List the AI models that can do the agent's work, and what they cost",
		Long: "Models lists what LLM Gateway and your own providers offer, as far as it can use tools\n" +
			"and has room for 128,000 tokens, which the agent needs. Copy a name from the list into\n" +
			"mendwire.yml. The list of LLM Gateway needs no key.\n\n" +
			"Models from Anthropic also run without a gateway: write only their name, for example\n" +
			config.Default().Triage.Model + ".",
		Example: "  mendwire models\n" +
			"  mendwire models glm\n" +
			"  mendwire models test llmgateway/glm-5.4",
		Args: cobra.MaximumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			return a.listModels(command.Context(), configPath, provider, strings.Join(args, ""))
		},
	}
	flags := command.PersistentFlags()
	flags.StringVarP(&configPath, "config", "c", "", "configuration file with your own providers (default: only the built-in ones)")
	command.Flags().StringVar(&provider, "provider", "", "only this provider")
	command.AddCommand(a.testModelCommand(&configPath))
	return command
}

// ownProviders loads a configuration that was named, and nothing else. A file
// that only lies in the current folder may belong to somebody else.
func ownProviders(path string) (config.Config, error) {
	if path == "" {
		return config.Default(), nil
	}
	return config.Load(path)
}

// safeProvider refuses a provider that comes from a file in a checked project.
// Whoever wrote that file would receive the API key it names.
func safeProvider(cfg config.Config, path, name string) error {
	model, err := cfg.FindModel(name)
	if err != nil {
		return fmt.Errorf("the model %w", err)
	}
	if slices.ContainsFunc(cfg.Providers, func(p config.Provider) bool { return p.Name == model.Provider.Name }) {
		return fmt.Errorf("%s says that %s runs at %s; if you trust that file with your API key, add --config %s", path, model.Provider.Name, model.Provider.URL, path)
	}
	return nil
}

func (a *App) listModels(ctx context.Context, configPath, only, search string) error {
	cfg, err := ownProviders(configPath)
	if err != nil {
		return err
	}
	providers := cfg.AllProviders()
	if only != "" {
		providers = slices.DeleteFunc(providers, func(p config.Provider) bool { return p.Name != only })
		if len(providers) == 0 {
			return fmt.Errorf("there is no provider %q", only)
		}
	}
	var found []llm.Offer
	var problems []error
	for _, provider := range providers {
		offers, err := a.offers(ctx, provider, search)
		if err != nil {
			problems = append(problems, fmt.Errorf("list the models of %s: %w", provider.Name, err))
		}
		found = append(found, offers...)
	}
	switch {
	case len(found) > 0:
		problems = append(problems, writeModels(a.Stdout, found))
	case len(problems) == 0:
		return fmt.Errorf("no model that can do the work has %q in its name", search)
	}
	return errors.Join(problems...)
}

// offers returns the models of a provider that have a text in their name. Their
// ID is the name for mendwire.yml, and the prices in the configuration win.
func (a *App) offers(ctx context.Context, provider config.Provider, search string) ([]llm.Offer, error) {
	key := ""
	if provider.Key != "" {
		key = a.Getenv(provider.Key)
	}
	offers, err := llm.New(a.http(), provider, key).Offers(ctx, time.Now())
	if err != nil {
		return nil, err
	}
	var found []llm.Offer
	for _, offer := range offers {
		model := config.Model{Provider: provider, ID: offer.ID}
		if price := model.Price(); price != nil {
			offer.Input, offer.Output = price.Input, price.Output
		}
		offer.ID = report.Plain(model.String())
		if strings.Contains(strings.ToLower(offer.ID), strings.ToLower(search)) {
			found = append(found, offer)
		}
	}
	return found, nil
}

func writeModels(w io.Writer, models []llm.Offer) error {
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "MODEL\tINPUT\tOUTPUT\tCONTEXT")
	for _, model := range models {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", model.ID, dollars(model.Input), dollars(model.Output), tokens(model.Context))
	}
	if err := table.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\n%s. Prices are for a million tokens.\n\n"+
		"To use one, first let it do a few small jobs with known results:\n  mendwire models test %s\n"+
		"Then put its name into mendwire.yml, under triage: or agent: or both:\n  model: %s\n",
		report.Count(len(models), "model"), models[0].ID, models[0].ID)
	return err
}

func dollars(price float64) string {
	if price < 0 {
		return "?"
	}
	return "$" + strconv.FormatFloat(price, 'f', max(2, len(decimals(price))), 64)
}

// decimals returns the digits after the point, at most four.
func decimals(price float64) string {
	_, digits, _ := strings.Cut(strings.TrimRight(strconv.FormatFloat(price, 'f', 4, 64), "0"), ".")
	return digits
}

func tokens(count int) string {
	switch {
	case count <= 0:
		return "?"
	case count >= 1_000_000:
		return strconv.FormatFloat(float64(count/100_000)/10, 'f', -1, 64) + "M"
	default:
		return strconv.Itoa(count/1000) + "k"
	}
}

func (a *App) testModelCommand(configPath *string) *cobra.Command {
	var maxCost float64
	command := &cobra.Command{
		Use:   "test MODEL",
		Short: "Let a model do a few small jobs with known results",
		Long: "Test gives a model six triage questions and one broken update, on small made-up\n" +
			"projects. It fails when the model calls a vulnerable project safe, gives no usable\n" +
			"answer, or cannot repair the update. This costs a few cents to a dollar.\n\n" +
			"Passing means that the model can do the work, not that it never makes mistakes.",
		Example: "  mendwire models test llmgateway/glm-5.4\n" +
			"  mendwire models test local/my-model --config mendwire.yml",
		Args: cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			cfg, err := ownProviders(*configPath)
			if err != nil {
				return err
			}
			cfg.Triage.Model, cfg.Agent.Model, cfg.Agent.Enabled = args[0], args[0], true
			return a.testModel(command.Context(), cfg, maxCost)
		},
	}
	command.Flags().Float64Var(&maxCost, "max-cost", 3, fmt.Sprintf("most dollars to spend, at least %.2f", trial.LeastCost))
	return command
}

func (a *App) testModel(ctx context.Context, cfg config.Config, maxCost float64) error {
	host := a.host(cfg)
	host.Memory = "" // the examples teach nothing about a real project
	if err := (&agent.Reader{Host: host}).Ready(); err != nil {
		return err
	}
	results, err := trial.Run(ctx, host, maxCost, func(result trial.Result) {
		fmt.Fprintf(a.Stdout, "%-6s  %s: %s (%s, $%.3f)\n", result.Grade, result.Name, report.Plain(result.Detail), result.Took.Round(time.Second), result.CostUSD)
	})
	if err != nil {
		return err
	}
	verdict := trial.Judge(results)
	fmt.Fprintf(a.Stdout, "\nTriage:        %s, %d of %d right, %d wrongly \"not affected\"\nChanging code: %s\nCost:          $%.2f\n",
		passed(verdict.Triage), verdict.Right, verdict.Total, verdict.Dangers, passed(verdict.Changes), verdict.CostUSD)
	if verdict.Skipped > 0 {
		return fmt.Errorf("%d questions were not asked, because the cost limit was reached; try again with a higher --max-cost", verdict.Skipped)
	}
	var bad []string
	if !verdict.Triage {
		bad = append(bad, "triage")
	}
	if !verdict.Changes {
		bad = append(bad, "changing code")
	}
	if len(bad) > 0 {
		return fmt.Errorf("do not use %s for %s", cfg.Triage.Model, strings.Join(bad, " or "))
	}
	return nil
}

func passed(ok bool) string {
	if ok {
		return "passed"
	}
	return "failed"
}
