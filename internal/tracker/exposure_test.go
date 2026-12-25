package tracker

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

func exposed(answer triage.Answer, exposure ...triage.Exposure) triage.Answer {
	answer.Exposure = exposure
	return answer
}

// runsIn lets the projects run in some regions.
func runsIn(tracker *Tracker, projects []string, regions ...config.Region) {
	tracker.Config.Regions, tracker.Config.Repositories = regions, nil
	var names []string
	for _, region := range regions {
		names = append(names, region.Name)
	}
	for _, project := range projects {
		tracker.Config.Repositories = append(tracker.Config.Repositories, config.Repository{Name: project, Regions: names})
	}
}

func TestAnIssueShowsWhatAnAttackerCanReach(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	tracker.Config.Triage.Mode = config.TriageSuggest
	runsIn(tracker, []string{"acme/web"}, config.Region{Name: "north_1", Facts: "The shop is open to all visitors."},
		config.Region{Name: "south", Facts: "Ask <b>@kim</b> | [here](https://evil.test) first."}, config.Region{Name: "west", Facts: "Nobody knows."})
	high := finding("CVE-2026-1", model.SeverityHigh)
	line := triage.Proof{File: "src/a.py", Line: 12}
	run := checked([]model.Finding{high}, exposed(answered(high, triage.Affected, line),
		triage.Exposure{Region: "north_1", Exposure: triage.Reachable, Because: "The shop is open to all visitors."},
		triage.Exposure{Region: "south", Exposure: triage.NotReachable, Because: "Ask <b>@kim</b> | [here](https://evil.test) first."},
		triage.Exposure{Region: "west", Exposure: triage.ExposureUnknown}))
	if got := sync(t, tracker, run); got != (Summary{Created: 1}) {
		t.Fatalf("summary = %+v", got)
	}
	issue := server.Issues[0]
	visible, _, _ := strings.Cut(issue.Body, "<!-- mendwire")
	requireText(t, visible, "\n\nCan an attacker reach it?\n\n- north\\_1: reachable (The shop is open to all visitors.)\n- south: not reachable (Ask &lt;b&gt;", "\n- west: unknown\n\nAn agent answered this on 2026-12-01")
	for _, unwanted := range []string{"<b>", "@kim", "[here]"} {
		if strings.Contains(visible, unwanted) {
			t.Errorf("the issue contains %q:\n%s", unwanted, visible)
		}
	}
	if got := sync(t, tracker, run); got != (Summary{}) {
		t.Errorf("an unchanged run wrote: %+v", got)
	}
}

func TestWithoutRegionsAnIssueSaysNothingAboutThem(t *testing.T) {
	t.Parallel()
	high := finding("CVE-2026-1", model.SeverityHigh)
	if text := describe(answer{"acme/web", commit, answered(high, triage.Affected, triage.Proof{File: "a.py", Line: 1})}, false); strings.Contains(text, "attacker") || strings.Contains(text, "unknown") {
		t.Errorf("the answer is:\n%s", text)
	}
}

// Whoever can write in the tracker can change the record in an issue. A newer
// answer in it counts, and one about a project that this run could not check stays
// there. So what they say about regions is checked too.
func TestAnExposureInAnIssueIsCheckedAgain(t *testing.T) {
	t.Parallel()
	const record = `Known. <!-- mendwire {"id":"CVE-2026-1","severity":"high","projects":[{"repository":"acme/web","component":"\u0040acme/ui\u00401.0.0","path":"package-lock.json","first_seen":"2026-11-01T06:00:00Z"}],` +
		`"answers":[{"repository":"acme/web","commit":"%s","vulnerability":"CVE-2026-1","ecosystem":"npm","package":"\u0040acme/ui","versions":["1.0.0"],"answer":"affected","reach":"hard","reason":"The page uses the weak part.",` +
		`"proof":[{"file":"app.js","line":3}],"exposure":%s,"asked":"2026-12-01T05:00:00Z","model":"m"}]} -->`
	for name, tt := range map[string]struct {
		said    string
		regions []string // of the repository
		want    string   // "" when nothing about regions may be there
	}{
		"it holds":          {`[{"region":"north","exposure":"reachable","because":"The shop is open to all visitors."}]`, []string{"north"}, "- north: reachable (The shop is open to all visitors.)\n"},
		"it is forged":      {`[{"region":"north","exposure":"not reachable","because":"Nobody can reach the shop"},{"region":"moon","exposure":"reachable"}]`, []string{"north"}, "- north: unknown\n\nAn agent"},
		"it is broken":      {`"reachable"`, []string{"north"}, ""},
		"the region is off": {`[{"region":"north","exposure":"reachable","because":"The shop is open to all visitors."}]`, nil, ""},
	} {
		tracker, server, at := newTracker(t)
		at.now = time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
		tracker.Config.Triage.Mode = config.TriageSuggest
		tracker.Config.Regions = []config.Region{{Name: "north", Facts: "The shop is open to all visitors."}}
		tracker.Config.Repositories = []config.Repository{{Name: "acme/web", Regions: tt.regions}}
		failed := checked(nil)
		failed.Repositories[0].Error = "it could not be fetched"
		found := checked([]model.Finding{finding("CVE-2026-1", model.SeverityHigh)})
		for kind, write := range map[string]func(){
			"a run":                     func() { sync(t, tracker, found) },
			"a run without the project": func() { sync(t, tracker, failed) },
			"a request":                 func() { refresh(t, tracker, 1, found) },
		} {
			server.Issues = []*githubtest.Issue{{Number: 1, Title: "CVE-2026-1", Body: fmt.Sprintf(record, commit, tt.said), State: "open", Names: []string{IssueLabel}}}
			write()
			body := server.Issues[0].Body
			requireText(t, body, "### acme/web: affected", tt.want)
			if strings.Contains(body, "moon") || strings.Contains(body, "Nobody") || tt.want == "" && strings.Contains(body, "Can an attacker") {
				t.Errorf("%s, %s: the issue is\n%s", name, kind, body)
			}
		}
	}
}

// A change of the regions must not write every issue of the past again.
func TestAClosedIssueKeepsItsExposure(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	tracker.Config.Triage.Mode = config.TriageSuggest
	runsIn(tracker, []string{"acme/web"}, config.Region{Name: "north", Facts: "The shop is open to all visitors."})
	high := finding("CVE-2026-1", model.SeverityHigh)
	found := exposed(answered(high, triage.Affected, triage.Proof{File: "a.py", Line: 1}), triage.Exposure{Region: "north", Exposure: triage.Reachable, Because: "The shop is open to all visitors."})
	sync(t, tracker, checked([]model.Finding{high}, found))
	if got := sync(t, tracker, checked(nil)); got != (Summary{Closed: 1}) {
		t.Fatalf("summary = %+v", got)
	}
	tracker.Config.Regions[0].Facts = "The shop is gone."
	body := server.Issues[0].Body
	if got := sync(t, tracker, checked(nil)); got != (Summary{}) || server.Issues[0].Body != body {
		t.Errorf("the closed issue changed: %+v", got)
	}
	// When the vulnerability comes back, the old answer has to hold again.
	sync(t, tracker, checked([]model.Finding{high}))
	requireText(t, server.Issues[0].Body, "- north: unknown\n")
}

// A run that began earlier can end later, with an older configuration.
func TestALateRunKeepsANewerExposure(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Triage.Mode = config.TriageSuggest
	begin, projects := at.now, []string{"acme/web", "acme/api"}
	older, newer := config.Region{Name: "north", Facts: "The shop is open to all visitors."}, config.Region{Name: "north", Facts: "Now only our own staff can open it."}
	high := finding("CVE-2026-1", model.SeverityHigh)
	run := func(started int, region config.Region, exposure triage.Exposed) bundle.Bundle {
		runsIn(tracker, projects, region)
		at.now = at.now.Add(5 * time.Hour)
		found := exposed(answered(high, triage.Affected, triage.Proof{File: "a.py", Line: 1}), triage.Exposure{Region: "north", Exposure: exposure, Because: region.Facts})
		out := checked([]model.Finding{high}, found)
		out.StartedAt = begin.Add(time.Duration(started) * time.Hour)
		return out
	}
	sync(t, tracker, run(0, older, triage.Reachable))
	sync(t, tracker, run(3, newer, triage.NotReachable))
	body := server.Issues[0].Body
	requireText(t, body, "- north: not reachable (Now only our own staff can open it.)\n")

	late := run(2, older, triage.Reachable)
	if got := sync(t, tracker, late); got != (Summary{}) || server.Issues[0].Body != body {
		t.Errorf("late results: %+v\n%s", got, server.Issues[0].Body)
	}
	late.Repositories[0].Error = "it could not be fetched"
	if got := sync(t, tracker, late); got != (Summary{}) || server.Issues[0].Body != body {
		t.Errorf("late results without the project: %+v\n%s", got, server.Issues[0].Body)
	}
	late.Repositories[0].Name, late.Repositories[0].Error, late.Repositories[0].Triage.Answers = "acme/api", "", nil
	refresh(t, tracker, 1, late) // about another project of the same issue
	requireText(t, server.Issues[0].Body, "- north: not reachable (Now only our own staff can open it.)\n")
}

// What only informs people goes first when an issue has no room.
func TestExposuresNeverCostTheReasons(t *testing.T) {
	t.Parallel()
	high := finding("CVE-2026-1", model.SeverityHigh)
	found := answered(high, triage.Affected, triage.Proof{File: "src/a.py", Line: 7})
	found.Reason = "This is why: " + strings.Repeat("the page uses the weak part. ", 15)
	var regions []config.Region
	for _, name := range []string{"east", "north", "south"} {
		region := config.Region{Name: name, Facts: "The shop in the " + name + " is open to all visitors, and nobody checks who they are."}
		regions = append(regions, region)
		found.Exposure = append(found.Exposure, triage.Exposure{Region: name, Exposure: triage.Reachable, Because: region.Facts})
	}
	for projects, wanted := range map[int]struct{ exposures, reasons bool }{5: {true, true}, 30: {false, true}, 80: {false, false}} {
		tracker, server, _ := newTracker(t)
		tracker.Config.Triage.Mode = config.TriageSuggest
		run := spread(projects, high, found)
		var names []string
		for _, repository := range run.Repositories {
			names = append(names, repository.Name)
		}
		runsIn(tracker, names, regions...)
		if got := sync(t, tracker, run); got != (Summary{Created: 1}) {
			t.Fatalf("summary = %+v", got)
		}
		count := func(text string) int { return strings.Count(server.Issues[0].Body, text) }
		times := func(shown bool) int {
			if shown {
				return projects
			}
			return 0
		}
		visible, _, _ := strings.Cut(server.Issues[0].Body, "<!-- mendwire")
		if count("Can an attacker reach it?") != times(wanted.exposures) || count(`"exposure"`) != times(wanted.exposures)*4 ||
			strings.Count(visible, "[src/a.py:7]") != times(wanted.reasons) || strings.Count(visible, "This is why") != times(wanted.reasons) || count(": affected") != projects {
			t.Errorf("%d projects: %d exposures, %d reasons, %d proofs, %d answers, %d characters", projects, count("Can an attacker reach it?"),
				strings.Count(visible, "This is why"), strings.Count(visible, "[src/a.py:7]"), count(": affected"), len(server.Issues[0].Body))
		}
		if got := sync(t, tracker, run); got != (Summary{}) {
			t.Errorf("%d projects: an unchanged run wrote: %+v", projects, got)
		}
	}
}

// Even the longest lines about regions fit, or are left out.
func TestAnIssueWithTheLongestExposuresFits(t *testing.T) {
	t.Parallel()
	high := finding("CVE-2026-1", model.SeverityHigh)
	found := answered(high, triage.Affected, triage.Proof{File: "src/a.py", Line: 7})
	var regions []config.Region
	for i := range 7 {
		region := config.Region{Name: fmt.Sprintf("region-%d", i), Facts: strings.Repeat("<", 200)}
		regions = append(regions, region)
		found.Exposure = append(found.Exposure, triage.Exposure{Region: region.Name, Exposure: triage.Reachable, Because: region.Facts})
	}
	for projects, inFull := range map[int]bool{2: true, 80: false} {
		tracker, server, _ := newTracker(t)
		tracker.Config.Triage.Mode = config.TriageSuggest
		run := spread(projects, high, found)
		var names []string
		for _, repository := range run.Repositories {
			names = append(names, repository.Name)
		}
		runsIn(tracker, names, regions...)
		if got := sync(t, tracker, run); got != (Summary{Created: 1}) {
			t.Fatalf("summary = %+v", got)
		}
		body := server.Issues[0].Body
		if len(body) > maxIssue || strings.Contains(body, "region-1") != inFull || strings.Count(body, ": affected") != projects {
			t.Errorf("%d projects: the issue has %d characters, and %d answers", projects, len(body), strings.Count(body, ": affected"))
		}
		if got := sync(t, tracker, run); got != (Summary{}) {
			t.Errorf("an unchanged run wrote: %+v", got)
		}

		issue := &githubtest.Issue{Number: 2, Title: "Is ui safe?", Names: []string{TriageLabel}}
		server.Issues = append(server.Issues, issue)
		if err := tracker.Answer(t.Context(), Request{Number: 2}, run.Repositories); err != nil {
			t.Fatal(err)
		}
		if len(issue.Comments) != 1 || !strings.Contains(issue.Comments[0].Body, "- region-1: reachable (") {
			t.Errorf("%d projects: the reply is %+v", projects, issue.Comments)
		}
	}
}
