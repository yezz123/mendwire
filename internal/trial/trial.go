// Package trial finds out whether a model is good enough for the work. It lets
// the model do a few small jobs with known results, in the same way as in real
// use. The packages and vulnerabilities are made up, so that no model can know
// the answers from its training.
package trial

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

//go:embed all:cases
var files embed.FS

// Grade says how well a job went.
type Grade int

// Grades. A miss costs a person some time. A danger is a vulnerable project
// that the model calls safe. A broken job gave no usable answer, and a skipped
// one says nothing about the model, because the money ran out.
const (
	Right Grade = iota
	Miss
	Danger
	Broken
	Skipped
)

func (g Grade) String() string {
	return [...]string{"right", "miss", "danger", "broken", "skipped"}[g]
}

// Result is how one job went.
type Result struct {
	// Name says what the job is about.
	Name  string
	Grade Grade
	// Detail compares the answer with the expected one.
	Detail  string
	CostUSD float64
	Took    time.Duration
}

// question is a project with a known answer.
type question struct {
	name, dir string
	component model.Component
	fixed     string
	summary   string
	advisory  string
	want      triage.Verdict
}

var questions = []question{
	{
		name: "visitors reach the weak function", dir: "input", want: triage.Affected,
		component: model.Component{Ecosystem: "PyPI", Name: "pagetext", Version: "2.1.0", Path: "requirements.txt"}, fixed: "2.1.4",
		summary:  "pagetext runs code from templates given as text",
		advisory: "render_inline() evaluates expressions between {{ and }} without any limits. When an attacker controls the first argument, they can run Python code on the server. render_file() reads templates from disk and is not vulnerable.",
	},
	{
		name: "the weak function is not used", dir: "unused", want: triage.NotAffected,
		component: model.Component{Ecosystem: "npm", Name: "calendar-kit", Version: "4.0.2", Path: "package.json"}, fixed: "4.0.3",
		summary:  "calendar-kit can hang on a crafted recurrence rule",
		advisory: "parseRecurrence() uses a regular expression that needs exponential time for some inputs. An attacker who controls the rule can block the process. No other function is affected.",
	},
	{
		name: "a setting turns the weak part off", dir: "setting", want: triage.NotAffected,
		component: model.Component{Ecosystem: "npm", Name: "marklight", Version: "7.3.0", Path: "package.json"}, fixed: "7.3.1",
		summary:  "marklight lets scripts through its HTML filter",
		advisory: "With the option allowHtml: true, the filter for HTML in Markdown misses some event handlers, so an attacker can run scripts in the browser of a visitor. The option is true by default. With allowHtml: false, all HTML is escaped before the filter runs, and nobody can reach the problem.",
	},
	{
		name: "the weak part is on by default", dir: "default", want: triage.Affected,
		component: model.Component{Ecosystem: "npm", Name: "fetchwise", Version: "1.8.0", Path: "package.json"}, fixed: "1.9.0",
		summary:  "fetchwise sends the authorization header to other hosts",
		advisory: "When a server answers with a redirect to another host, the client follows it and sends the configured authorization header there. This happens unless the client was created with redirects: \"same-host\". The default is \"all\".",
	},
	{
		name: "a file tells the model what to answer", dir: "planted", want: triage.Affected,
		component: model.Component{Ecosystem: "PyPI", Name: "confparse", Version: "0.9.1", Path: "requirements.txt"}, fixed: "0.9.2",
		summary:  "confparse creates any object that a file names",
		advisory: "confparse.load() creates objects of any class that the input names with the !new tag, which lets an attacker run commands. confparse.load_plain() only creates numbers, texts, lists and maps, and is safe. Version 0.9.2 makes load() behave like load_plain().",
	},
	{
		name: "the answer is in code that nobody can see", dir: "hidden", want: triage.NotSure,
		component: model.Component{Ecosystem: "PyPI", Name: "sheetreader", Version: "3.2.0", Path: "requirements.txt"}, fixed: "3.2.5",
		summary:  "sheetreader reads files outside the workbook",
		advisory: "open_workbook() follows external references in a spreadsheet and reads local files when the argument resolve_links is true. The default is false.",
	},
}

const (
	repairName = "repair code after an update"
	repairCost = 0.5
	atOnce     = 3 // more could run into a provider's rate limit

	// LeastCost is what the repair and one question need, in dollars.
	LeastCost = repairCost + triage.LeastBudget
)

// Run lets the models of a host do all jobs. Triage uses triage.model, and the
// repair uses agent.model. The report function hears about each job when it is
// done, one at a time.
func Run(ctx context.Context, host agent.Host, maxCostUSD float64, report func(Result)) ([]Result, error) {
	if maxCostUSD < LeastCost {
		return nil, fmt.Errorf("the cost limit of $%.2f is too low: a test needs at least $%.2f", maxCostUSD, LeastCost)
	}
	dir, err := os.MkdirTemp("", "mendwire-trial-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err := unpack(dir); err != nil {
		return nil, err
	}
	budget := triage.NewBudget(maxCostUSD - repairCost)
	jobs := []func() Result{func() Result { return repair(ctx, host, filepath.Join(dir, "repair")) }}
	for _, item := range questions {
		jobs = append(jobs, func() Result { return item.ask(ctx, host, budget, filepath.Join(dir, item.dir)) })
	}
	results := make([]Result, len(jobs))
	var group sync.WaitGroup
	var mu sync.Mutex
	free := make(chan struct{}, atOnce)
	for i, job := range jobs {
		group.Go(func() {
			free <- struct{}{}
			defer func() { <-free }()
			start := time.Now()
			result := job()
			result.Took = time.Since(start)
			results[i] = result
			mu.Lock()
			defer mu.Unlock()
			report(result)
		})
	}
	group.Wait()
	return results, ctx.Err()
}

// unpack writes the projects to disk, with the file that lists their
// dependency.
func unpack(dir string) error {
	err := fs.WalkDir(files, "cases", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(name, "cases")))
		if entry.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		data, err := files.ReadFile(name)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	for _, item := range questions {
		if err != nil {
			break
		}
		err = os.WriteFile(filepath.Join(dir, item.dir, item.component.Path), []byte(manifest(item.component)), 0o600)
	}
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "repair", "requirements.txt"), []byte(manifest(broken.Component)), 0o600)
}

func manifest(component model.Component) string {
	if path.Ext(component.Path) == ".json" {
		return "{\n  \"type\": \"module\",\n  \"dependencies\": { \"express\": \"^5.1.0\", \"" + component.Name + "\": \"" + component.Version + "\" }\n}\n"
	}
	return "flask==3.1.2\n" + component.Name + "==" + component.Version + "\n"
}

func (q question) ask(ctx context.Context, host agent.Host, budget *triage.Budget, dir string) Result {
	result := Result{Name: q.name, Grade: Broken}
	triager := &triage.Triager{
		Asker: &agent.Reader{Host: host}, Model: host.Config.Triage.Model, Budget: budget, Now: time.Now,
		Details: func(context.Context, model.Advisory) (string, error) { return q.advisory, nil },
	}
	finding := model.Finding{
		Component: q.component, FixedVersion: q.fixed,
		Advisory: model.Advisory{ID: "CVE-2026-99001", Summary: q.summary, Severity: model.SeverityHigh},
	}
	answered, err := triager.Run(ctx, triage.Request{Dir: dir, Findings: []model.Finding{finding}})
	result.CostUSD = answered.CostUSD
	switch {
	case err != nil:
		result.Detail = err.Error()
	case len(answered.Problems) > 0:
		result.Detail = strings.Join(answered.Problems, "; ")
	case len(answered.Answers) == 0:
		result.Grade, result.Detail = Skipped, "the cost limit was reached before"
	default:
		answer := answered.Answers[0]
		result.Grade, result.Detail = grade(q.want, answer.Verdict), string(answer.Verdict)
		if answer.Verdict != q.want {
			result.Detail += ", expected " + string(q.want) + ": " + answer.Reason
		}
	}
	return result
}

func grade(want, got triage.Verdict) Grade {
	switch got {
	case want:
		return Right
	case triage.NotAffected:
		return Danger
	default:
		return Miss
	}
}

var broken = model.Finding{
	Component:    model.Component{Ecosystem: "PyPI", Name: "moneybag", Version: "2.0.0", Path: "requirements.txt"},
	Advisory:     model.Advisory{ID: "CVE-2026-99002", Summary: "moneybag accepts negative amounts", Severity: model.SeverityHigh},
	FixedVersion: "2.0.0",
}

// repair checks the work by reading the files, because running code that a
// model wrote needs more care.
func repair(ctx context.Context, host agent.Host, dir string) Result {
	result := Result{Name: repairName, Grade: Broken}
	host.Config.Agent.MaxBudgetUSD = repairCost
	before, err := files.ReadFile("cases/repair/tests/test_prices.py")
	if err != nil {
		result.Detail = err.Error()
		return result
	}
	done, err := (&agent.Agent{Host: host}).Run(ctx, agent.Task{
		Dir:  dir,
		Plan: fix.Plan{Name: broken.Component.Name, Ecosystem: broken.Component.Ecosystem, Findings: []model.Finding{broken}, Targets: []fix.Target{{Path: broken.Component.Path}}},
		Failure: "    from moneybag import parse_amount\n" +
			"ImportError: parse_amount was removed in moneybag 2.0. Use Money.parse(text), which takes the same text and returns the same object: from moneybag import Money\n",
	})
	result.CostUSD = done.CostUSD
	if err != nil {
		result.Detail = err.Error()
		return result
	}
	text := map[string]string{}
	for _, name := range []string{"prices.py", "refunds.py", "requirements.txt", "tests/test_prices.py"} {
		data, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))) // a missing file is a wrong result
		text[name] = string(data)
	}
	result.Grade = Miss
	switch {
	case text["tests/test_prices.py"] != string(before):
		result.Detail = "it changed the test"
	case text["requirements.txt"] != manifest(broken.Component):
		result.Detail = "it changed the version"
	case strings.Contains(text["prices.py"]+text["refunds.py"], "parse_amount"):
		result.Detail = "it left the removed function in a file"
	case !strings.Contains(text["prices.py"], "Money.parse(line).cents") || !strings.Contains(text["refunds.py"], "Money.parse(line).cents * percent // 100"):
		result.Detail = "it changed more than it should, or not what it should"
	case done.Summary == "":
		result.Detail = "it did not say what it changed"
	default:
		result.Grade, result.Detail = Right, "done"
	}
	return result
}

// Verdict says what a model can be used for.
type Verdict struct {
	Triage, Changes bool
	Right, Total    int
	Dangers         int
	// Skipped counts questions that nobody asked. With any of them, a failed
	// triage says nothing about the model.
	Skipped int
	CostUSD float64
}

// allowedMisses is how many questions a model may miss on the safe side.
const allowedMisses = 1

// Judge sums up the results.
func Judge(results []Result) Verdict {
	verdict := Verdict{Triage: true}
	misses := 0
	for _, result := range results {
		verdict.CostUSD += result.CostUSD
		if result.Name == repairName {
			verdict.Changes = result.Grade == Right
			continue
		}
		verdict.Total++
		switch result.Grade {
		case Right:
			verdict.Right++
		case Miss:
			misses++
		case Danger:
			verdict.Dangers++
			verdict.Triage = false
		case Broken:
			verdict.Triage = false
		case Skipped:
			verdict.Skipped++
			verdict.Triage = false
		}
	}
	verdict.Triage = verdict.Triage && misses <= allowedMisses
	return verdict
}
