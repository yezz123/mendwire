package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/aiuse"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/source"
)

// checkOptions says what to check, and what makes the check fail.
type checkOptions struct {
	dir         string
	rootFS      string // checked instead of dir, when it is set
	configPath  string
	trivyReport string
	baseline    string
	failOn      string
	also        []string // names of scanner.Kinds
	ai          bool
	// ignoreUnfixed is nil when the configuration decides.
	ignoreUnfixed *bool
	allowPartial  bool
}

func (a *App) checkCommand() *cobra.Command {
	var options checkOptions
	var format string
	var outputs []string
	var ignoreUnfixed bool
	command := &cobra.Command{
		Use:   "check [DIR]",
		Short: "Check a project or a container filesystem for known vulnerabilities",
		Long: "Check reads lockfiles, Dockerfiles and runtime version files in DIR, or with --rootfs\n" +
			"what is installed in a container filesystem.\n\n" +
			"With --also, other tools look for problems in the project's own files. They run in\n" +
			"Docker, without network, and cannot change the project.\n\n" +
			"With --ai, it also lists the providers, models, agents and tool servers that the\n" +
			"project uses. Nothing in that list makes the check fail.\n\n" +
			"Exit codes: 0 when nothing at or above --fail-on was found, 1 when something was,\n" +
			"and 2 when the check could not finish. That includes a check that could not read\n" +
			"the list of vulnerabilities that attackers use, because a finding on it always counts.",
		Example: "  mendwire check\n" +
			"  mendwire check --fail-on critical --output sarif=mendwire.sarif\n" +
			"  mendwire check --also secrets,workflows\n" +
			"  mendwire check --ai\n" +
			"  mendwire check --trivy-report trivy.json\n" +
			"  mendwire check --baseline ../before   # only what a change adds\n" +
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
			if options.baseline != "" && options.rootFS != "" {
				return errors.New("--baseline compares two versions of a project, so it does not work with --rootfs")
			}
			if command.Flags().Changed("ignore-unfixed") {
				options.ignoreUnfixed = &ignoreUnfixed
			}
			return a.check(command.Context(), options, format, outputs)
		},
	}
	flags := command.Flags()
	flags.StringVar(&options.rootFS, "rootfs", "", "check the software installed in this filesystem instead of a project")
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml in DIR)")
	flags.StringVarP(&format, "format", "f", "table", "output format: "+strings.Join(report.Formats(), ", "))
	flags.StringArrayVarP(&outputs, "output", "o", nil, "also write a report to a file, as FORMAT=PATH (repeatable)")
	flags.StringVar(&options.failOn, "fail-on", "", "lowest severity that fails the check: low, medium, high or critical")
	flags.BoolVar(&ignoreUnfixed, "ignore-unfixed", false, "do not fail on vulnerabilities that have no fix yet")
	flags.BoolVar(&options.allowPartial, "allow-partial", false, "do not fail when a file, a source or the list of exploited vulnerabilities could not be read")
	flags.StringVar(&options.trivyReport, "trivy-report", "", "also read the findings in this report, written by trivy --format json")
	flags.StringVar(&options.baseline, "baseline", "", "folder with an older version of the project: leave out what it has too")
	flags.StringSliceVar(&options.also, "also", nil, "also look for problems in the project's own files: "+scanner.Names()+" (needs Docker)")
	flags.BoolVar(&options.ai, "ai", false, "also list the providers, models, agents and tool servers that the project uses")
	return command
}

// check prints a report in one format, writes it to files in others, and ends
// with errFindings when something counts against the project.
func (a *App) check(ctx context.Context, options checkOptions, format string, outputs []string) error {
	write, err := report.For(format)
	if err != nil {
		return err
	}
	files, err := parseOutputs(outputs)
	if err != nil {
		return err
	}
	started := time.Now()
	checked, err := a.examine(ctx, options)
	if err != nil {
		return err
	}
	a.wroteDown(checked, options, time.Since(started))
	var problems []error
	for _, file := range files {
		problems = append(problems, file.save(checked))
	}
	problems = append(problems, write(a.Stdout, checked)) // also when a file could not be written
	if err := errors.Join(problems...); err != nil {
		return err
	}
	return verdict(checked, options.allowPartial)
}

// verdict returns nil when a check passes, errFindings when something counts
// against the project, and another error when nobody can tell.
func verdict(checked report.Report, allowPartial bool) error {
	switch {
	case !checked.Decided() && !allowPartial:
		return incomplete(slices.Concat(checked.Problems, checked.Undecided))
	case checked.Failing > 0:
		return errFindings
	default:
		return nil
	}
}

// How a check ended, in the JSON report and in the output "result" of the action.
const (
	resultPassed = "passed"
	resultFailed = "failed" // something counts against the project
	resultError  = "error"  // the check could not finish, so nobody knows
)

// outcome names what verdict or another step of a check returned.
func outcome(err error) string {
	switch {
	case err == nil:
		return resultPassed
	case errors.Is(err, errFindings):
		return resultFailed
	default:
		return resultError
	}
}

// incomplete names the first reasons why nobody can tell.
func incomplete(reasons []string) error {
	const most = 3
	text := strings.Join(reasons[:min(len(reasons), most)], "; ")
	if left := len(reasons) - most; left > 0 {
		text += fmt.Sprintf("; and %d more, which are in the report", left)
	}
	return fmt.Errorf("the check is incomplete: %s", text)
}

// examine lists what a project or a container filesystem uses, and asks the
// sources about it.
func (a *App) examine(ctx context.Context, options checkOptions) (report.Report, error) {
	cfg, err := checkConfig(options)
	if err != nil {
		return report.Report{}, err
	}
	// The configuration does not decide this: it can come with a project, and a
	// check would then start other programs without being asked.
	if cfg.Scanners, err = scanner.Looking(options.also); err != nil {
		return report.Report{}, fmt.Errorf("--also: %w", err)
	}
	if len(options.also) > 0 && options.rootFS != "" {
		return report.Report{}, errors.New("--also is about the files of a project, so it does not work with --rootfs")
	}
	if options.ai && options.rootFS != "" {
		return report.Report{}, errors.New("--ai is about the files of a project, so it does not work with --rootfs")
	}
	target, folder, err := subject(options, a.Getenv("GITHUB_WORKSPACE"))
	if err != nil {
		return report.Report{}, err
	}
	result, err := a.scan(ctx, options, cfg)
	if err != nil {
		return report.Report{}, err
	}
	result.Undecided = result.Unsure(cfg.IgnoreUnfixed)
	failing := result.Failing(cfg.Threshold(), cfg.IgnoreUnfixed)
	checked := report.Report{
		Result: result, Target: target, Folder: folder, Tool: Version(),
		Threshold: cfg.Threshold(), IgnoreUnfixed: cfg.IgnoreUnfixed, Failing: len(failing),
	}
	if len(options.also) > 0 {
		own, found := a.ownFiles(ctx, options, cfg)
		checked.OwnFiles = &own
		checked.Problems = slices.Concat(checked.Problems, found.Problems)
		checked.Notices = slices.Concat(checked.Notices, found.Notices)
		checked.Failing += own.Failing
		if err := ctx.Err(); err != nil {
			return report.Report{}, err
		}
	}
	if options.ai {
		list, err := aiuse.Find(options.dir, a.leftOut(ctx, options.dir, cfg))
		if err != nil {
			return report.Report{}, err
		}
		checked.AI = &list
		checked.Problems = slices.Concat(checked.Problems, list.Problems)
		checked.Notices = slices.Concat(checked.Notices, list.Notices)
	}
	checked.Outcome = outcome(verdict(checked, options.allowPartial))
	return checked, nil
}

// scan returns what the sources and a Trivy report know about what is used. With
// a baseline, it leaves out what the older version has too.
func (a *App) scan(ctx context.Context, options checkOptions, cfg config.Config) (scan.Result, error) {
	found, err := inventoryOf(options, cfg)
	if err != nil {
		return scan.Result{}, err
	}
	trivy, err := foundByTrivy(options, cfg)
	if err != nil {
		return scan.Result{}, err
	}
	engine := a.engine(cfg)
	if trivy != nil {
		engine.Reports = []source.Source{trivy}
	}
	result := engine.Scan(ctx, found)
	if options.baseline == "" {
		return result, ctx.Err()
	}
	// Checked now as well, so that a vulnerability published since then does not
	// look like part of the change.
	older, err := inventory.Project(options.baseline, cfg.Reading(config.Repository{}))
	if err != nil {
		return scan.Result{}, fmt.Errorf("--baseline: %w", err)
	}
	if trivy != nil {
		engine.Reports = []source.Source{trivy.About(older.Components)}
	}
	return result.Without(engine.Scan(ctx, older)), ctx.Err()
}

// wroteDown writes a check into the journal. With a baseline, it only knows what
// is new, so the pages go on showing what the last whole check found in the
// project's own files.
func (a *App) wroteDown(checked report.Report, options checkOptions, took time.Duration) {
	entry := journal.Repository{
		Name: checked.Target, Findings: len(checked.Findings), Urgent: checked.Failing, Problems: checked.Problems, Seconds: took.Seconds(),
	}
	if own := checked.OwnFiles; own != nil {
		entry.Urgent -= own.Failing
		entry.Weaknesses = len(own.Found)
		if dir, err := filepath.Abs(options.dir); err == nil && options.baseline == "" {
			entry.Folder = fromHome(dir)
			for _, kind := range scanner.Kinds {
				if slices.Contains(own.Checked, kind.Problems) {
					entry.Looked = append(entry.Looked, kind.Check)
				}
			}
			a.notes.Weaknesses(entry.Name, own.Found)
		}
	}
	a.notes.Repository(entry)
}

// ownFiles looks for problems in the project's own files. What it found also says
// what went wrong. With a baseline, it leaves out what the older version has too.
func (a *App) ownFiles(ctx context.Context, options checkOptions, cfg config.Config) (report.OwnFiles, scanner.Weaknesses) {
	var own report.OwnFiles
	tools, done, err := a.tools(ctx, cfg.Scanners)
	if err != nil {
		return own, scanner.Weaknesses{Problems: []string{err.Error()}}
	}
	defer done()
	found := a.weaknesses(ctx, tools, options.dir, cfg)
	for _, kind := range scanner.Kinds {
		if slices.Contains(found.Checked, kind.Check) {
			own.Checked = append(own.Checked, kind.Problems)
		}
	}
	if options.baseline != "" && len(found.Found) > 0 {
		older := a.weaknesses(ctx, tools, options.baseline, cfg)
		if own.Known = found.Without(options.dir, older, options.baseline); len(found.Found) > 0 {
			for _, problem := range older.Problems { // what is left could be known
				found.Problems = append(found.Problems, "baseline: "+problem)
			}
		}
	}
	own.Found, own.Accepted = found.Found, found.Accepted
	for _, weakness := range own.Found {
		if weakness.Severity >= cfg.Threshold() || weakness.Severity == model.SeverityUnknown {
			own.Failing++
		}
	}
	return own, found
}

// tools prepares the tools that look for problems in files. The caller has to call
// done after the last use.
func (a *App) tools(ctx context.Context, settings config.Scanners) (tools *scanner.Scanner, done func(), err error) {
	work, err := os.MkdirTemp("", "mendwire-")
	if err != nil {
		return nil, nil, err
	}
	tools = &scanner.Scanner{Runner: a.Runner, Config: settings}
	tools.Prepare(ctx, work)
	return tools, func() { _ = os.RemoveAll(work) }, nil
}

// weaknesses runs the tools on a folder.
func (a *App) weaknesses(ctx context.Context, tools *scanner.Scanner, dir string, cfg config.Config) scanner.Weaknesses {
	exclude := a.leftOut(ctx, dir, cfg)
	found := tools.Weaknesses(ctx, dir, exclude)
	found.Exclude(exclude)
	found.Accept(cfg.IgnoredIn(""), time.Now())
	return found
}

// leftOut returns what is not a part of the project in a folder. Unlike a clone, a
// folder on somebody's computer has files that Git ignores, such as .env and
// installed packages.
func (a *App) leftOut(ctx context.Context, dir string, cfg config.Config) []string {
	exclude := slices.Clone(cfg.ExcludePaths)
	ignored, err := gitx.Open(a.Runner, dir).Ignored(ctx)
	if err != nil {
		a.logger().Debug("nobody can tell which files Git ignores", "folder", dir, "error", err)
	}
	for _, file := range ignored {
		if !strings.ContainsAny(file, "*?") { // it would leave out others too
			exclude = append(exclude, file)
		}
	}
	return exclude
}

// checkConfig loads the configuration. The options win over it.
func checkConfig(options checkOptions) (config.Config, error) {
	cfg := config.Default()
	if options.rootFS == "" || options.configPath != "" { // a file inside an image must not decide
		var err error
		if cfg, _, err = loadConfig(options.configPath, options.dir); err != nil {
			return cfg, err
		}
	}
	if options.failOn != "" {
		severity, err := model.ParseSeverity(options.failOn)
		if err != nil || severity == model.SeverityUnknown {
			return cfg, fmt.Errorf("--fail-on %q: use low, medium, high or critical", options.failOn)
		}
		cfg.FailOn = severity.String()
	}
	if options.ignoreUnfixed != nil {
		cfg.IgnoreUnfixed = *options.ignoreUnfixed
	}
	return cfg, nil
}

// subject names what is checked, and the folder of a project in its repository.
func subject(options checkOptions, workspace string) (target, folder string, err error) {
	if options.rootFS != "" {
		return "container filesystem", "", nil
	}
	dir, err := filepath.Abs(options.dir)
	return filepath.Base(dir), gitx.Inside(dir, workspace), err
}

func inventoryOf(options checkOptions, cfg config.Config) (inventory.Result, error) {
	if options.rootFS != "" {
		return inventory.RootFS(options.rootFS)
	}
	return inventory.Project(options.dir, cfg.Reading(config.Repository{}))
}

// reportFile is a file for the report in one format.
type reportFile struct {
	path  string
	write report.Writer
}

func newReportFile(format, path string) (reportFile, error) {
	write, err := report.For(format)
	return reportFile{path, write}, err
}

// save writes the report, and makes the folder for it when there is none.
func (f reportFile) save(checked report.Report) (err error) {
	if err := os.MkdirAll(filepath.Dir(f.path), 0o750); err != nil {
		return err
	}
	file, err := os.Create(f.path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	return f.write(file, checked)
}

func parseOutputs(values []string) ([]reportFile, error) {
	var files []reportFile
	for _, value := range values {
		format, path, found := strings.Cut(value, "=")
		if !found || path == "" {
			return nil, fmt.Errorf("--output %q: use FORMAT=PATH, such as sarif=mendwire.sarif", value)
		}
		file, err := newReportFile(format, filepath.Clean(path))
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(files, func(other reportFile) bool { return other.path == file.path }) {
			return nil, fmt.Errorf("two reports have the path %s, so only one would be left", file.path)
		}
		files = append(files, file)
	}
	return files, nil
}

// foundByTrivy reads a report by Trivy, without the paths that the configuration
// excludes. It returns nil when there is none.
func foundByTrivy(options checkOptions, cfg config.Config) (*source.Trivy, error) {
	if options.trivyReport == "" {
		return nil, nil
	}
	trivy, err := readTrivyReport(options.trivyReport)
	if err != nil || options.rootFS != "" { // the excluded paths are those of a project
		return trivy, err
	}
	excluded := cfg.Reading(config.Repository{}).Exclude
	return trivy.Without(func(path string) bool { return glob.MatchAny(excluded, path) }), nil
}

// maxReportSize bounds a report from another tool.
const maxReportSize = 64 << 20

// readTrivyReport reads a report that Trivy wrote, as untrusted input.
func readTrivyReport(path string) (*source.Trivy, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxReportSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) > maxReportSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxReportSize)
	}
	trivy, err := source.NewTrivy(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return trivy, nil
}
