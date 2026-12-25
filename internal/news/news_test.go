package news

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
)

// world is what the sources know on one day.
type world struct {
	flaws    []model.Advisory // about the package with the same name as the summary
	attacked []string
	briefed  []string
	down     error // the source of the vulnerabilities
	kevDown  error
}

func (*world) Name() string { return "feed" }

func (w *world) Find(_ context.Context, components []model.Component) (source.Result, error) {
	if w.down != nil {
		return source.Result{}, w.down
	}
	found := source.Result{Briefings: map[string]string{}}
	for _, component := range components {
		for _, flaw := range w.flaws {
			if flaw.Summary == component.Name {
				found.Matches = append(found.Matches, source.Match{Component: component, Advisory: flaw})
			}
		}
	}
	for _, id := range w.briefed {
		found.Briefings[id] = "https://zw.test/" + id
	}
	return found, nil
}

// catalog is CISA's list.
type catalog struct{ *world }

func (catalog) Name() string  { return "catalog" }
func (catalog) Decides() bool { return true }

func (c catalog) Enrich(_ context.Context, findings []model.Finding) error {
	if c.kevDown != nil {
		return c.kevDown
	}
	for i := range findings {
		if slices.ContainsFunc(findings[i].Advisory.IDs(), func(id string) bool { return slices.Contains(c.attacked, id) }) {
			findings[i].Advisory.Exploited = &model.Exploited{Added: "2026-12-25"}
		}
	}
	return nil
}

func flaw(id, name string, severity model.Severity) model.Advisory {
	return model.Advisory{ID: id, Summary: name, Severity: severity}
}

func uses(name string) model.Component {
	return model.Component{Kind: model.KindPackage, Ecosystem: "npm", Name: name, Version: "1.0.0", Path: "package-lock.json"}
}

var noon = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

// after returns the list of packages after a run on that day. The shop uses pad,
// and the blog uses ink.
func (w *world) after(t *testing.T) List {
	t.Helper()
	list := List{Repositories: map[string]Entry{}}
	list.Update([]bundle.Repository{w.ran("acme/shop", "pad"), w.ran("acme/blog", "ink")}, projects)
	return list
}

func (w *world) ran(repository, name string) bundle.Repository {
	engine := w.looker().Engine
	found := engine.Scan(context.Background(), inventory.Result{Components: []model.Component{uses(name)}})
	found.ScannedAt = noon
	return bundle.Repository{Name: repository, Commit: "c1", Scan: found}
}

var projects = []config.Repository{{Name: "Acme/Shop"}, {Name: "acme/blog"}}

func (w *world) looker() *Looker {
	cfg := config.Default()
	cfg.Repositories = projects
	return &Looker{
		Config: cfg, Engine: &scan.Engine{Sources: []source.Source{w}, Enrichers: []source.Enricher{catalog{w}}},
		Severity: model.SeverityHigh, Now: func() time.Time { return noon.Add(time.Hour) },
	}
}

func none() List { return List{Repositories: map[string]Entry{}} }

// look looks once, and returns the repositories with news and the reasons.
func look(t *testing.T, looker *Looker, list, told List) (repositories, reasons string, found News) {
	t.Helper()
	found, err := looker.Look(t.Context(), list, told)
	if err != nil {
		t.Fatal(err)
	}
	var whys []string
	for _, item := range found.Items {
		for _, finding := range item.Findings {
			whys = append(whys, finding.Advisory.ID+": "+finding.Why)
		}
	}
	return strings.Join(found.Repositories(), " "), strings.Join(whys, "; "), found
}

// This is the reason for all of this: a run for the project that is concerned, and
// only one.
func TestAttacksConcernOnlyWhoUsesThePackage(t *testing.T) {
	t.Parallel()
	feeds := &world{flaws: []model.Advisory{flaw("CVE-1", "pad", model.SeverityMedium), flaw("CVE-2", "ink", model.SeverityMedium)}}
	list, told := feeds.after(t), none()
	if got, _, found := look(t, feeds.looker(), list, told); got != "" || found.Looked != 2 || !found.Oldest.Equal(noon) || found.Command() != "" {
		t.Fatalf("there is no news yet: %+v", found)
	}

	feeds.attacked = []string{"CVE-1"}
	got, why, found := look(t, feeds.looker(), list, told)
	if got != "Acme/Shop" || why != "CVE-1: attackers use it" || found.Command() != "mendwire run --repository Acme/Shop" {
		t.Fatalf("%q because of %q, and %q", got, why, found.Command())
	}
	// Neither the next look nor one after the run hears of it again.
	for name, list := range map[string]List{"before the run has ended": list, "after the run": feeds.after(t)} {
		if got, why, _ := look(t, feeds.looker(), list, told); got != "" {
			t.Errorf("%s: %q because of %q", name, got, why)
		}
	}
	if got, why, _ := look(t, feeds.looker(), feeds.after(t), none()); got != "" {
		t.Errorf("the run has seen it: %q because of %q", got, why)
	}
}

func TestWhatIsNews(t *testing.T) {
	t.Parallel()
	low, high := flaw("CVE-1", "pad", model.SeverityLow), flaw("CVE-1", "pad", model.SeverityHigh)
	unrated, critical := flaw("CVE-1", "pad", model.SeverityUnknown), flaw("CVE-1", "pad", model.SeverityCritical)
	renamed := flaw("GHSA-1", "pad", model.SeverityHigh)
	renamed.Aliases = []string{"CVE-1"}
	for name, tt := range map[string]struct {
		before, now world
		want        string
	}{
		"new and serious":            {now: world{flaws: []model.Advisory{high}}, want: "CVE-1: it is new, and rated high"},
		"new and harmless":           {now: world{flaws: []model.Advisory{low}}},
		"new without a rating":       {now: world{flaws: []model.Advisory{unrated}}, want: "CVE-1: it is new, and nobody has rated it"},
		"new, harmless and attacked": {now: world{flaws: []model.Advisory{low}, attacked: []string{"CVE-1"}}, want: "CVE-1: attackers use it"},
		"a warning":                  {before: world{flaws: []model.Advisory{low}}, now: world{flaws: []model.Advisory{low}, briefed: []string{"CVE-1"}}, want: "CVE-1: Zero Wire warns about it"},
		"a worse rating":             {before: world{flaws: []model.Advisory{low}}, now: world{flaws: []model.Advisory{high}}, want: "CVE-1: it is now rated high"},
		"even worse":                 {before: world{flaws: []model.Advisory{high}}, now: world{flaws: []model.Advisory{critical}}},
		"a better rating":            {before: world{flaws: []model.Advisory{high}}, now: world{flaws: []model.Advisory{low}}},
		"no rating any more":         {before: world{flaws: []model.Advisory{high}}, now: world{flaws: []model.Advisory{unrated}}},
		"another name":               {before: world{flaws: []model.Advisory{high}}, now: world{flaws: []model.Advisory{renamed}}},
		"solved":                     {before: world{flaws: []model.Advisory{high}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			told := none()
			if _, got, _ := look(t, tt.now.looker(), tt.before.after(t), told); got != tt.want {
				t.Errorf("%q, want %q", got, tt.want)
			}
			if _, got, _ := look(t, tt.now.looker(), tt.before.after(t), told); got != "" {
				t.Errorf("the same again: %q", got)
			}
		})
	}
}

// Without an answer there is no news, but nobody may take that for good news.
func TestASourceThatIsDownIsNoGoodNews(t *testing.T) {
	t.Parallel()
	before := &world{flaws: []model.Advisory{flaw("CVE-1", "pad", model.SeverityMedium)}}
	now := &world{flaws: before.flaws, attacked: []string{"CVE-1"}}
	list, told := before.after(t), none()
	for name, broken := range map[string]*world{
		"the vulnerabilities": {down: errors.New("no answer")}, "the attacks": {flaws: now.flaws, kevDown: errors.New("no answer")},
	} {
		got, _, found := look(t, broken.looker(), list, told)
		if got != "" || len(found.Problems) != 1 || !strings.Contains(found.Problems[0], "no answer") || found.Looked == 2 {
			t.Errorf("%s: %+v", name, found)
		}
		if text := found.Markdown(); !strings.Contains(text, "**not everything could be read**") || strings.Contains(text, "Nothing is new") {
			t.Errorf("%s:\n%s", name, text)
		}
	}
	if got, why, _ := look(t, now.looker(), list, told); got != "Acme/Shop" {
		t.Errorf("the news is lost: %q because of %q", got, why)
	}
	// What was told stays, although the source does not know it today.
	broken := &world{down: errors.New("no answer")}
	look(t, broken.looker(), list, told)
	if got, why, _ := look(t, now.looker(), list, told); got != "" {
		t.Errorf("the same news again: %q because of %q", got, why)
	}
}

func TestIgnoredVulnerabilitiesAreNoNews(t *testing.T) {
	t.Parallel()
	feeds := &world{flaws: []model.Advisory{flaw("CVE-1", "pad", model.SeverityHigh), flaw("CVE-1", "ink", model.SeverityHigh)}}
	looker := feeds.looker()
	looker.Config.Ignore = []config.Ignore{{ID: "CVE-1", Repository: "acme/shop", Reason: "It is never called."}}
	if got, _, _ := look(t, looker, (&world{}).after(t), none()); got != "acme/blog" {
		t.Errorf("%q has news", got)
	}
}

func TestLookStopsWithTheCommand(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	told := none()
	if _, err := (&world{}).looker().Look(ctx, (&world{}).after(t), told); !errors.Is(err, context.Canceled) || len(told.Repositories) != 0 {
		t.Errorf("%v, and it told %+v", err, told)
	}
}

// pushes is a host with one push to the shop.
type pushes struct {
	head     string
	files    []string
	complete bool
	fails    error

	mu    sync.Mutex
	asked []string // which commits were compared
}

func (p *pushes) LastCommit(_ context.Context, repository, _ string) (string, error) {
	if repository != "Acme/Shop" {
		return "c1", nil
	}
	return p.head, p.fails
}

func (p *pushes) FilesBetween(_ context.Context, _, from, to string) ([]string, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, from+"..."+to)
	return p.files, p.complete, nil
}

func TestAPushCanChangeWhatAProjectUses(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		host *pushes
		want string // in the text about it
	}{
		"nothing":              {host: &pushes{head: "c1"}},
		"only code":            {host: &pushes{head: "c2", files: []string{"main.go", "docs/go.mod.md"}, complete: true}},
		"a lockfile":           {host: &pushes{head: "c2", files: []string{"main.go", "web/package-lock.json"}, complete: true}, want: "A push changed `web/package-lock.json`"},
		"an excluded one":      {host: &pushes{head: "c2", files: []string{"examples/package-lock.json"}, complete: true}},
		"nobody knows":         {host: &pushes{head: "c2", files: []string{"main.go"}}, want: "The branch has changed, and GitHub does not say which files"},
		"more than we can see": {host: &pushes{head: "c2", files: []string{"go.mod"}}, want: "A push changed `go.mod`"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			feeds := &world{}
			looker, list, told := feeds.looker(), feeds.after(t), none()
			looker.Config.ExcludePaths = []string{"examples"}
			looker.Host = tt.host
			got, _, found := look(t, looker, list, told)
			if (got == "Acme/Shop") != (tt.want != "") || !strings.Contains(found.Markdown(), tt.want) || len(found.Problems) > 0 {
				t.Errorf("%q\n%s", got, found.Markdown())
			}
			if again, _, _ := look(t, looker, list, told); again != "" {
				t.Errorf("the same push again: %q", again)
			}
		})
	}
}

// A run takes a while. Until it has ended, only a push after the one that started it
// counts, and then only one after what the run has seen.
func TestEachPushCountsOnce(t *testing.T) {
	t.Parallel()
	feeds, told := &world{}, none()
	host := &pushes{head: "c2", files: []string{"go.mod"}, complete: true}
	looker, list := feeds.looker(), feeds.after(t)
	looker.Host = host
	look(t, looker, list, told)
	host.head = "c3"
	if got, _, _ := look(t, looker, list, told); got != "Acme/Shop" {
		t.Error("the second push is lost")
	}
	shop := list.Repositories["acme/shop"]
	shop.Commit, shop.At = "c3", noon.Add(2*time.Hour)
	list.Repositories["acme/shop"] = shop
	if got, _, _ := look(t, looker, list, told); got != "" {
		t.Errorf("the run has seen this push: %q", got)
	}
	host.head = "c4"
	look(t, looker, list, told)
	if got := strings.Join(host.asked, " "); got != "c1...c2 c2...c3 c3...c4" {
		t.Errorf("compared %s", got)
	}
}

func TestAHostThatDoesNotAnswer(t *testing.T) {
	t.Parallel()
	feeds := &world{}
	looker := feeds.looker()
	looker.Host = &pushes{fails: errors.New("no access")}
	if got, _, found := look(t, looker, feeds.after(t), none()); got != "" || len(found.Problems) != 1 || !strings.Contains(found.Problems[0], "Acme/Shop: could not see what was pushed: no access") {
		t.Errorf("%q, %q", got, found.Problems)
	}
}
