package pipeline

import (
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/version"
)

// fakeSource reports every npm package below version 2.
type fakeSource struct{}

func (fakeSource) Name() string { return "fake" }

func (fakeSource) Find(_ context.Context, components []model.Component) (source.Result, error) {
	var result source.Result
	for _, component := range components {
		if version.Compare(component.Version, "2.0.0") < 0 {
			result.Matches = append(result.Matches, source.Match{
				Component: component, Fixed: "2.0.0", Advisory: model.Advisory{ID: "CVE-" + component.Name, Severity: model.SeverityHigh},
			})
		}
	}
	return result, nil
}

// tools runs git and sh for real, and replaces npm and claude.
type tools struct {
	npm, claude func(dir string) (string, error)
	fails       func(git execx.Command) bool // which commands of git end with an error
	mu          sync.Mutex
	prompts     []string
}

func (*tools) Available(string) bool { return true }

func (f *tools) Run(ctx context.Context, command execx.Command) (string, error) {
	switch command.Name {
	case "npm":
		return f.npm(command.Dir)
	case "claude":
		f.mu.Lock()
		f.prompts = append(f.prompts, command.Stdin)
		f.mu.Unlock()
		reply, err := f.claude(command.Dir)
		_, _ = io.WriteString(command.Stdout, reply)
		return "", err
	default:
		if command.Name == "git" && f.fails != nil && f.fails(command) {
			return "out of luck", errors.New("exit status 128")
		}
		return execx.System{}.Run(ctx, command)
	}
}

func lock(version string) string {
	return `{"packages":{"node_modules/ui":{"version":"` + version + `"}}}` + "\n"
}

// lockBoth is a lock file with a second package, zip.
func lockBoth(version string) string {
	return `{"packages":{"node_modules/ui":{"version":"` + version + `"},"node_modules/zip":{"version":"` + version + `"}}}` + "\n"
}

// project creates a repository whose test passes while code.txt names the
// installed major version of ui.
func project(t *testing.T) string {
	t.Helper()
	return gittest.Repository(t, map[string]string{"package-lock.json": lock("1.0.0"), "code.txt": "uses ui 1\n", ".gitattributes": "* text=auto\n"})
}

const (
	alwaysPasses = `echo junk > leftover.txt`
	needsNewCode = `echo junk > leftover.txt; ! grep -q '"2' package-lock.json || grep -q 'ui 2' code.txt || { echo "ui 2 has no foo()"; exit 1; }`
)

func run(t *testing.T, fake *tools, change func(*config.Config)) (bundle.Repository, string) {
	t.Helper()
	return runWith(t, fake, change, func(*Pipeline) {})
}

func runWith(t *testing.T, fake *tools, change func(*config.Config), adjust func(*Pipeline)) (bundle.Repository, string) {
	t.Helper()
	cfg := config.Default()
	cfg.Mode = config.ModePullRequest
	cfg.Agent.Enabled = true
	cfg.Repositories = []config.Repository{{Name: "acme/web", Test: []string{alwaysPasses}}}
	if change != nil {
		change(&cfg)
	}
	if fake.npm == nil {
		fake.npm = func(dir string) (string, error) {
			gittest.Write(t, dir, "package-lock.json", lock("2.0.0"))
			return "", nil
		}
	}
	origin := project(t)
	pipeline := &Pipeline{
		Config: cfg, Engine: &scan.Engine{Sources: []source.Source{fakeSource{}}}, Runner: fake,
		Agent:    &agent.Agent{Config: cfg, Runner: fake, Getenv: func(string) string { return "test" }},
		CloneURL: func(name string) string { return map[string]string{"acme/web": origin}[name] },
		Log:      slog.New(slog.NewTextHandler(t.Output(), nil)), // go test shows it when the test fails
	}
	adjust(pipeline)
	out := t.TempDir()
	if _, err := pipeline.Run(context.Background(), out); err != nil {
		t.Fatal(err)
	}
	saved, err := bundle.Read(out)
	if err != nil {
		t.Fatal(err)
	}
	return saved.Repositories[len(saved.Repositories)-1], out
}

func patch(t *testing.T, dir string, fixed bundle.Fix) string {
	t.Helper()
	path, err := bundle.PatchPath(dir, fixed.Patch)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestReportModeOnlyScans(t *testing.T) {
	t.Parallel()
	got, _ := run(t, &tools{}, func(cfg *config.Config) { cfg.Mode = config.ModeReport })
	if len(got.Scan.Findings) != 1 || len(got.Fixes) != 0 || len(got.Commit) != 40 {
		t.Errorf("result = %+v", got)
	}
}

func TestTheConfigurationNamesTheBranch(t *testing.T) {
	t.Parallel()
	var release string
	got, _ := runWith(t, &tools{}, func(cfg *config.Config) { cfg.Repositories[0].Branch = "release" }, func(p *Pipeline) {
		origin := p.CloneURL("acme/web")
		gittest.Git(t, origin, "switch", "--quiet", "--create", "release")
		release = gittest.Commit(t, origin)
		gittest.Git(t, origin, "switch", "--quiet", "main")
	})
	if got.Commit != release {
		t.Errorf("checked %s, but the branch is at %s", got.Commit, release)
	}
}

// down is a source that does not answer.
type down struct{}

func (down) Name() string { return "down" }

func (down) Find(context.Context, []model.Component) (source.Result, error) {
	return source.Result{}, errors.New("503")
}

func TestAnIncompleteScanGetsNoUpdates(t *testing.T) {
	t.Parallel()
	got, _ := runWith(t, &tools{}, nil, func(p *Pipeline) { p.Engine.Sources = append(p.Engine.Sources, down{}) })
	if len(got.Scan.Findings) != 1 || len(got.Fixes) != 0 || !strings.HasPrefix(got.Error, "the scan is incomplete, so no updates were made: down: 503") {
		t.Errorf("result = %+v", got)
	}
}

// GitHub stops a run that takes too long. What is done by then is still good.
func TestAStoppedRunSavesWhatItHas(t *testing.T) {
	t.Parallel()
	ctx, stop := context.WithCancel(t.Context())
	memory := filepath.Join(t.TempDir(), "memory.json")
	fake := &tools{claude: func(checkout string) (string, error) {
		if _, err := os.Stat(filepath.Join(filepath.Dir(checkout), "0")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the checkout of the first repository is still there: %v", err)
		}
		stop()
		return "", errors.New("killed")
	}}
	runWith(t, fake, func(cfg *config.Config) {
		cfg.Limits.Parallel = 1
		cfg.Repositories = []config.Repository{{Name: "acme/api", Test: []string{alwaysPasses}}, {Name: "acme/web", Test: []string{needsNewCode}}}
	}, func(p *Pipeline) {
		origin := p.CloneURL("acme/web")
		p.CloneURL = func(string) string { return origin }
		p.Memory = LoadMemory(memory)
		out := t.TempDir()
		if _, err := p.Run(ctx, out); !errors.Is(err, context.Canceled) {
			t.Errorf("the stopped run ends with %v", err)
		}
		saved, err := bundle.Read(out)
		if err != nil || len(saved.Repositories) != 2 || saved.FinishedAt.IsZero() {
			t.Fatalf("results = %+v, %v", saved, err)
		}
		done, cut := saved.Repositories[0], saved.Repositories[1]
		if done.Error != "" || len(done.Fixes) != 1 || !strings.Contains(patch(t, out, done.Fixes[0]), `"2.0.0"`) {
			t.Errorf("the finished repository = %+v", done)
		}
		if cut.Name != "acme/web" || cut.Error != "the run was stopped before this repository was finished" || len(cut.Fixes) != 0 {
			t.Errorf("the other repository = %+v", cut)
		}
		if _, err := os.Stat(memory); err != nil {
			t.Error(err)
		}
	})
}

// mistaken is a source that crashes when a project uses one package.
type mistaken struct{ fakeSource }

func (m mistaken) Find(ctx context.Context, components []model.Component) (source.Result, error) {
	if slices.ContainsFunc(components, func(component model.Component) bool { return component.Name == "odd" }) {
		panic("nobody thought of this")
	}
	return m.fakeSource.Find(ctx, components)
}

func TestFailuresStayWithTheirRepository(t *testing.T) {
	t.Parallel()
	odd := gittest.Repository(t, map[string]string{"package-lock.json": `{"packages": {"node_modules/odd": {"version": "1.0.0"}}}`})
	got, dir := runWith(t, &tools{}, func(cfg *config.Config) {
		cfg.Repositories = append([]config.Repository{{Name: "acme/gone"}, {Name: "acme/odd"}}, cfg.Repositories...)
	}, func(p *Pipeline) {
		clone := p.CloneURL
		p.CloneURL = func(name string) string {
			if name == "acme/odd" {
				return odd
			}
			return clone(name)
		}
		p.Engine = &scan.Engine{Sources: []source.Source{mistaken{}}}
	})
	if got.Name != "acme/web" || got.Error != "" || len(got.Fixes) != 1 {
		t.Errorf("result = %+v", got)
	}
	saved, _ := bundle.Read(dir)
	if saved.Repositories[0].Error == "" {
		t.Error("the missing repository has no error")
	}
	if crashed := saved.Repositories[1]; crashed.Name != "acme/odd" || crashed.Error != "a crash of Mendwire: nobody thought of this" {
		t.Errorf("the crash is in the results as %+v", crashed)
	}
}

// crashingTeam crashes when it starts the team of agents.
type crashingTeam struct{ tools }

func (c *crashingTeam) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name == "mendwire-team" {
		panic("nobody thought of this")
	}
	return c.tools.Run(ctx, command)
}

// The team works in goroutines of its own, where nobody else catches a crash.
func TestACrashInATeamStaysWithItsRepository(t *testing.T) {
	t.Parallel()
	origin := project(t)
	got, dir := runWith(t, &tools{}, func(cfg *config.Config) {
		cfg.Team.Enabled, cfg.Agent.Model = true, "llmgateway/m"
		cfg.Repositories = append([]config.Repository{{Name: "acme/odd", Test: []string{needsNewCode}}}, cfg.Repositories...)
	}, func(p *Pipeline) {
		clone := p.CloneURL
		p.CloneURL = func(name string) string { return cmp.Or(clone(name), origin) }
		p.Agent.Runner, p.Agent.HTTP = &crashingTeam{}, httpx.New("test")
	})
	if got.Name != "acme/web" || got.Error != "" || len(got.Fixes) != 1 {
		t.Errorf("the other repository lost its results: %+v", got)
	}
	saved, _ := bundle.Read(dir)
	if crashed := saved.Repositories[0]; crashed.Error != "a crash of Mendwire: nobody thought of this" {
		t.Errorf("the crash is in the results as %+v", crashed)
	}
}

// counting is a source that knows how many repositories are scanned at once.
type counting struct {
	mu            sync.Mutex
	running, most int
}

func (*counting) Name() string { return "counting" }

func (c *counting) Find(context.Context, []model.Component) (source.Result, error) {
	c.add(1)
	time.Sleep(50 * time.Millisecond) // long enough for another one to start
	c.add(-1)
	return source.Result{}, nil
}

func (c *counting) add(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running += n
	c.most = max(c.most, c.running)
}

func TestTheLimitOfRepositoriesAtOnce(t *testing.T) {
	t.Parallel()
	feed := &counting{}
	runWith(t, &tools{}, func(cfg *config.Config) {
		cfg.Limits.Parallel = 1
		cfg.Repositories = append(cfg.Repositories, config.Repository{Name: "acme/api"}, config.Repository{Name: "acme/app"})
	}, func(p *Pipeline) {
		origin := p.CloneURL("acme/web")
		p.CloneURL = func(string) string { return origin }
		p.Engine = &scan.Engine{Sources: []source.Source{feed}}
	})
	if feed.most != 1 {
		t.Errorf("%d repositories at once", feed.most)
	}
}
