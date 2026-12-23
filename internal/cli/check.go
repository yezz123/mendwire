package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/source"
)

type checkOptions struct {
	dir           string
	rootFS        string
	config        string
	format        string
	outputs       []string
	failOn        string
	ignoreUnfixed bool
	allowPartial  bool
	trivyReport   string
	trivy         bool
	gitleaks      bool
	zizmor        bool
}

func (a *App) checkCommand() *cobra.Command {
	var options checkOptions
	command := &cobra.Command{
		Use:   "check [DIR]",
		Short: "Check a project or a container filesystem for known vulnerabilities",
		Long: "Check reads lockfiles, Dockerfiles and runtime version files in DIR, or with --rootfs\n" +
			"what is installed in a container filesystem.\n\n" +
			"With --gitleaks it also looks for passwords and keys in the files, and with --zizmor\n" +
			"for unsafe GitHub workflows. It shows where a secret is, and never the secret.\n\n" +
			"Exit codes: 0 when nothing at or above --fail-on was found, 1 when something was,\n" +
			"and 2 when the check could not finish. Every secret counts as found, whatever --fail-on is.",
		Example: "  mendwire check\n" +
			"  mendwire check --fail-on critical --output sarif=mendwire.sarif\n" +
			"  mendwire check --trivy           # also run Trivy in a container\n" +
			"  mendwire check --trivy-report trivy.json\n" +
			"  mendwire check --gitleaks --zizmor  # also look for secrets and unsafe workflows\n" +
			"  mendwire check --rootfs /        # inside a docker build",
		Args: cobra.MaximumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			options.dir = "."
			if len(args) == 1 {
				if options.rootFS != "" {
					return errors.New("use either DIR or --rootfs, not both")
				}
				options.dir = args[0]
			}
			switch {
			case options.trivy && options.rootFS != "":
				return errors.New("--trivy checks a project, so it cannot be used with --rootfs")
			case (options.gitleaks || options.zizmor) && options.rootFS != "":
				return errors.New("--gitleaks and --zizmor check a project, so they cannot be used with --rootfs")
			case options.trivy && options.trivyReport != "":
				return errors.New("use either --trivy or --trivy-report, not both")
			}
			return a.check(command.Context(), options, command.Flags().Changed("ignore-unfixed"))
		},
	}
	flags := command.Flags()
	flags.StringVar(&options.rootFS, "rootfs", "", "check the software installed in this filesystem instead of a project")
	flags.StringVarP(&options.config, "config", "c", "", "configuration file (default: mendwire.yml in DIR)")
	flags.StringVarP(&options.format, "format", "f", "table", "output format: "+strings.Join(report.Formats(), ", "))
	flags.StringArrayVarP(&options.outputs, "output", "o", nil, "also write a report to a file, as FORMAT=PATH (repeatable)")
	flags.StringVar(&options.failOn, "fail-on", "", "lowest severity that fails the check: low, medium, high or critical")
	flags.BoolVar(&options.ignoreUnfixed, "ignore-unfixed", false, "do not fail on vulnerabilities that have no fix yet")
	flags.BoolVar(&options.allowPartial, "allow-partial", false, "do not fail when a file or a source could not be read")
	flags.BoolVar(&options.trivy, "trivy", false, "also run Trivy in a container and add its findings (needs Docker)")
	flags.BoolVar(&options.gitleaks, "gitleaks", false, "also run Gitleaks in a container to find passwords and keys in the files (needs Docker)")
	flags.BoolVar(&options.zizmor, "zizmor", false, "also run zizmor in a container to find unsafe GitHub workflows (needs Docker)")
	flags.StringVar(&options.trivyReport, "trivy-report", "", "also read the findings in this report, written by trivy --format json")
	return command
}

func (a *App) check(ctx context.Context, options checkOptions, unfixedSet bool) error {
	write, err := report.For(options.format)
	if err != nil {
		return err
	}
	outputs, err := parseOutputs(options.outputs)
	if err != nil {
		return err
	}

	target := "container filesystem"
	if options.rootFS == "" {
		absolute, err := filepath.Abs(options.dir)
		if err != nil {
			return err
		}
		target = filepath.Base(absolute)
	}
	var cfg config.Config
	var path string
	if options.rootFS != "" && options.config == "" {
		cfg = config.Default() // a file inside the image must not decide
	} else if cfg, path, err = loadConfig(options.config, options.dir); err != nil {
		return err
	}
	if options.config == "" {
		for _, tool := range []struct {
			on                    bool
			name, image, standard string
		}{
			{options.trivy, "Trivy", cfg.Trivy.Image, config.DefaultTrivyImage},
			{options.gitleaks, "Gitleaks", cfg.Gitleaks.Image, config.DefaultGitleaksImage},
			{options.zizmor, "zizmor", cfg.Zizmor.Image, config.DefaultZizmorImage},
		} {
			if tool.on {
				if err := safeImage(tool.name, tool.image, tool.standard, path); err != nil {
					return err
				}
			}
		}
	}
	if options.failOn != "" {
		severity, err := model.ParseSeverity(options.failOn)
		if err != nil || severity == model.SeverityUnknown {
			return fmt.Errorf("--fail-on %q: use low, medium, high or critical", options.failOn)
		}
		cfg.FailOn = severity.String()
	}
	if unfixedSet {
		cfg.IgnoreUnfixed = options.ignoreUnfixed
	}

	var found inventory.Result
	if options.rootFS != "" {
		found, err = inventory.RootFS(options.rootFS)
	} else {
		found, err = inventory.Project(options.dir, cfg.ExcludePaths)
	}
	if err != nil {
		return err
	}
	engine := a.engine(cfg)
	if options.trivy {
		engine.Reporters = append(engine.Reporters, a.trivy(cfg.Trivy.Image))
	}
	if options.gitleaks {
		engine.Inspectors = append(engine.Inspectors, a.gitleaks(cfg.Gitleaks.Image))
	}
	if options.zizmor {
		engine.Inspectors = append(engine.Inspectors, a.zizmor(cfg.Zizmor.Image))
	}
	if options.trivyReport != "" {
		trivy, err := readTrivyReport(options.trivyReport)
		if err != nil {
			return err
		}
		engine.Reports = append(engine.Reports, trivy)
	}
	result := engine.Scan(ctx, found)
	if err := ctx.Err(); err != nil {
		return err
	}

	failing := result.Failing(cfg.Threshold(), cfg.IgnoreUnfixed)
	workflows := result.FailingWorkflows(cfg.Threshold())
	full := report.Report{
		Result: result, Target: target, Threshold: cfg.Threshold(), Failing: len(failing), FailingWorkflows: len(workflows), Tool: Version(),
	}
	for _, output := range outputs {
		if err := writeFile(output.path, func(w io.Writer) error { return output.write(w, full) }); err != nil {
			return err
		}
	}
	if err := write(a.Stdout, full); err != nil {
		return err
	}
	switch {
	case !result.Complete() && !options.allowPartial:
		return fmt.Errorf("the check is incomplete: %s", strings.Join(result.Problems, "; "))
	case len(failing)+len(result.Secrets)+len(workflows) > 0:
		return errFindings
	default:
		return nil
	}
}

type output struct {
	path  string
	write report.Writer
}

func parseOutputs(values []string) ([]output, error) {
	var outputs []output
	for _, value := range values {
		format, path, found := strings.Cut(value, "=")
		if !found || path == "" {
			return nil, fmt.Errorf("--output %q: use FORMAT=PATH, such as sarif=mendwire.sarif", value)
		}
		write, err := report.For(format)
		if err != nil {
			return nil, err
		}
		outputs = append(outputs, output{path, write})
	}
	return outputs, nil
}

func writeFile(path string, write func(io.Writer) error) (err error) {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	return write(file)
}

// readTrivyReport reads a report that Trivy wrote, as untrusted input.
func readTrivyReport(path string) (*source.Trivy, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	trivy, err := source.ReadTrivy(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return trivy, nil
}
