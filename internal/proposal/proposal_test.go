package proposal

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
)

func plan(version, advisory string) fix.Plan {
	return fix.Plan{
		Ecosystem: "npm", Name: "@acme/ui", Targets: []fix.Target{{Path: "package-lock.json", To: version}},
		Findings: []model.Finding{{Advisory: model.Advisory{ID: advisory}, FixedVersion: version}},
	}
}

func TestFind(t *testing.T) {
	t.Parallel()
	wanted := plan("2.0.0", "CVE-1")
	ours := Record{Head: "abc", To: "2.0.0", Plan: ID(wanted)}
	merged := time.Now()
	yes, no := true, false
	tests := []struct {
		name      string
		state     string
		head      string
		merged    *time.Time
		mergeable *bool
		plan      fix.Plan
		status    Status
		upToDate  bool
	}{
		{"open", "open", "abc", nil, &yes, wanted, Open, true},
		{"open, not known to merge yet", "open", "abc", nil, nil, wanted, Open, true},
		{"open with a conflict", "open", "abc", nil, &no, wanted, Open, false},
		{"open for an older version", "open", "abc", nil, &yes, plan("2.0.1", "CVE-1"), Open, false},
		{"open without a newer vulnerability", "open", "abc", nil, &yes, plan("2.0.0", "CVE-2"), Open, false},
		{"someone pushed", "open", "def", nil, &yes, wanted, Edited, false},
		{"closed", "closed", "abc", nil, nil, wanted, Declined, false},
		{"closed, but there is a newer fix", "closed", "abc", nil, nil, plan("2.0.1", "CVE-1"), None, false},
		{"merged before", "closed", "abc", &merged, nil, wanted, None, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server := githubtest.New(t)
			body, err := marker.Append("Text", ours)
			if err != nil {
				t.Fatal(err)
			}
			pull := &github.PullRequest{Number: 1, Body: body, State: tt.state, MergedAt: tt.merged, Mergeable: tt.mergeable}
			pull.Head.Ref, pull.Head.SHA = Branch(tt.plan), tt.head
			server.Pulls = append(server.Pulls, pull)

			found, err := Find(context.Background(), server.Client(), "acme/web", tt.plan)
			if err != nil || found.Status != tt.status {
				t.Fatalf("status = %v, %v, want %v", found.Status, err, tt.status)
			}
			if got, err := found.UpToDate(context.Background(), server.Client(), "acme/web", tt.plan); err != nil || got != tt.upToDate {
				t.Errorf("up to date = %v, %v", got, err)
			}
		})
	}
	if found, err := Find(context.Background(), githubtest.New(t).Client(), "acme/web", wanted); err != nil || found.Status != None {
		t.Errorf("without a pull request: %+v, %v", found, err)
	}
}

// The vulnerability is still reported after the merge, until there is an update.
func TestFindAMergedWorkaround(t *testing.T) {
	t.Parallel()
	wanted := fix.Plan{Ecosystem: "npm", Name: "ui", Findings: plan("", "CVE-1").Findings, Workaround: true}
	other := wanted
	other.Ecosystem = "PyPI" // a package with the same name, and so the same branch
	update := wanted
	update.Workaround = false
	if ID(wanted) == ID(update) {
		t.Error("an update cannot be told from a workaround")
	}
	body, err := marker.Append("Text", Record{Head: "abc", Plan: ID(wanted)})
	if err != nil {
		t.Fatal(err)
	}
	merged := time.Now()
	server := githubtest.New(t)
	pull := &github.PullRequest{Number: 1, Body: body, State: "closed", MergedAt: &merged}
	pull.Head.Ref, pull.Head.SHA = Branch(wanted), "abc"
	server.Pulls = append(server.Pulls, pull)
	for _, tt := range []struct {
		plan fix.Plan
		want Status
	}{{wanted, Merged}, {other, None}} {
		if found, err := Find(t.Context(), server.Client(), "acme/web", tt.plan); err != nil || found.Status != tt.want {
			t.Errorf("%s: status = %v, %v, want %v", tt.plan.Ecosystem, found.Status, err, tt.want)
		}
	}
}

// A vulnerability can get its CVE number when its workaround is there already.
func TestAWorkaroundKeepsItsPullRequest(t *testing.T) {
	t.Parallel()
	workaround := func(id string, aliases ...string) fix.Plan {
		advisory := model.Advisory{ID: id, Aliases: aliases}
		return fix.Plan{Ecosystem: "npm", Name: "@acme/ui", Findings: []model.Finding{{Advisory: advisory}}, Workaround: true}
	}
	first := workaround("GHSA-aaaa-bbbb-cccc")
	now := workaround("CVE-2026-1", "CVE-2026-2", "GHSA-aaaa-bbbb-cccc")
	merged := time.Now()
	for name, tt := range map[string]struct {
		opened, made fix.Plan // of the pull request: the first change, and the one it has now
		state        string
		merged       *time.Time
		want         Status
	}{
		"open":                  {first, first, "open", nil, Open},
		"made again since":      {first, now, "open", nil, Open},
		"closed":                {first, first, "closed", nil, Declined},
		"merged":                {first, first, "closed", &merged, Merged},
		"another vulnerability": {workaround("CVE-2026-2"), workaround("CVE-2026-2"), "open", nil, None},
	} {
		server := githubtest.New(t)
		body, err := marker.Append("Text", Record{Head: "abc", Plan: ID(tt.made)})
		if err != nil {
			t.Fatal(err)
		}
		pull := &github.PullRequest{Number: 1, Body: body, State: tt.state, MergedAt: tt.merged}
		pull.Head.Ref, pull.Head.SHA = Branch(tt.opened), "abc"
		server.Pulls = append(server.Pulls, pull)
		found, err := Find(t.Context(), server.Client(), "acme/web", now)
		if err != nil || found.Status != tt.want {
			t.Errorf("%s: found %+v, %v", name, found, err)
		}
		if got, err := found.UpToDate(t.Context(), server.Client(), "acme/web", now); err != nil || got != (tt.want == Open) {
			t.Errorf("%s: up to date = %t, %v", name, got, err)
		}
	}
	if got := Names(now); len(got) != 2 || Branch(got[1]) != Branch(first) {
		t.Errorf("a workaround has the names %+v", got)
	}
	now.Workaround = false
	if got := Names(now); len(got) != 1 {
		t.Errorf("an update has the names %+v", got)
	}
}

// An update writes the text before it moves the branch, and can stop in between.
func TestFindAfterAnInterruption(t *testing.T) {
	t.Parallel()
	wanted := plan("2.0.1", "CVE-1")
	last := Record{Head: "abc", To: "2.0.0", Told: "abc", Drafted: true, Repairs: 1}
	next := Record{Head: "def", To: "2.0.1", Plan: ID(wanted), Patch: "new", Repairs: 2}
	written := next
	written.Last = &last
	body, err := marker.Append("Text", written)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		state, head string
		status      Status
		record      Record
	}{
		{"open", "abc", Open, last},
		{"open", "def", Open, next},
		{"open", "fed", Edited, written},
		{"closed", "abc", Declined, written}, // the person has read the new text
	} {
		server := githubtest.New(t)
		pull := &github.PullRequest{Number: 1, Body: body, State: tt.state}
		pull.Head.Ref, pull.Head.SHA = Branch(wanted), tt.head
		server.Pulls = append(server.Pulls, pull)
		found, err := Find(t.Context(), server.Client(), "acme/web", wanted)
		if err != nil || found.Status != tt.status || !reflect.DeepEqual(found.Record, tt.record) {
			t.Errorf("%s at %s: found %+v, %v", tt.state, tt.head, found, err)
		}
		if got, err := found.UpToDate(t.Context(), server.Client(), "acme/web", wanted); err != nil || got != (tt.head == "def") {
			t.Errorf("%s at %s: up to date = %t, %v", tt.state, tt.head, got, err)
		}
	}
}

// A copy of what the first versions wrote into pull requests. Some are still
// open, so do not change it together with the code.
const oldRecord = `<!-- mendwire {"head":"1111111111111111111111111111111111111111","base":"2222222222222222222222222222222222222222","to":"2.0.0",` +
	`"plan":"7f27a0770ee10aa7","patch":"abc","repairs":2,"told":"1111111111111111111111111111111111111111","drafted":true} -->`

func TestOldRecordsStayReadable(t *testing.T) {
	t.Parallel()
	server, wanted := githubtest.New(t), plan("2.0.0", "CVE-1")
	pull := &github.PullRequest{Number: 1, Body: "Old text.\n\n" + oldRecord + "\n", State: "open"}
	pull.Head.Ref, pull.Head.SHA = "mendwire/npm/acme-ui", strings.Repeat("1", 40)
	server.Pulls = append(server.Pulls, pull)
	found, err := Find(t.Context(), server.Client(), "acme/web", wanted)
	want := Record{
		Head: strings.Repeat("1", 40), Base: strings.Repeat("2", 40), To: "2.0.0", Plan: ID(wanted), Patch: "abc",
		Repairs: 2, Told: strings.Repeat("1", 40), Drafted: true,
	}
	if err != nil || found.Status != Open || !reflect.DeepEqual(found.Record, want) {
		t.Errorf("found %+v, %v, want the record %+v", found, err, want)
	}
}

// A later attempt can get further than an update that is not all it should be.
func TestBehind(t *testing.T) {
	t.Parallel()
	complete, part, broken := Record{}, Record{Left: 2}, Record{Broken: true}
	for _, tt := range []struct {
		name     string
		status   Status
		last     Record
		further  []Record
		finished bool
	}{
		{"complete", Open, complete, nil, true},
		{"a part", Open, part, []Record{complete, broken, {Left: 1}}, false},
		{"breaks the tests", Open, broken, []Record{complete}, false},
		{"a part that breaks the tests", Open, Record{Left: 2, Broken: true}, []Record{complete, part, broken}, false},
		{"a part, closed", DeclinedPart, part, []Record{complete, broken}, false},
		{"breaks the tests, closed", Declined, broken, nil, true},
		{"a part, on a branch of somebody else", Edited, part, nil, true},
	} {
		last := Proposal{Status: tt.status, Record: tt.last}
		for _, next := range tt.further {
			if !last.Behind(next) {
				t.Errorf("%s: not behind %+v", tt.name, next)
			}
		}
		if last.Behind(tt.last) || last.Finished() != tt.finished {
			t.Errorf("%s: behind itself = %t, finished = %t", tt.name, last.Behind(tt.last), last.Finished())
		}
	}
}

// An issue leads people to the pull request, so it has to fix the vulnerability.
func TestWhatAPullRequestFixes(t *testing.T) {
	t.Parallel()
	in := func(file, fixed string) model.Finding {
		return model.Finding{Component: model.Component{Version: "1.0.0", Path: file}, FixedVersion: fixed, Advisory: model.Advisory{ID: "CVE-1"}}
	}
	update := fix.Effect{Installed: []string{"2.0.5"}, Gone: []string{"1.0.0"}}
	part := update
	part.Left = []string{"CVE-1"}
	files := map[string]fix.Effect{"web/yarn.lock": update, "api/yarn.lock": part}
	made := bundle.Fix{Plan: plan("2.0.0", "CVE-1"), Outcome: fix.Outcome{Status: fix.StatusFixed, Files: files}}
	record := Next(made)
	earlier := record
	earlier.Files = nil
	unknown := earlier
	unknown.Left = 1
	for name, tt := range map[string]struct {
		record  Record
		finding model.Finding
		want    bool
	}{
		"in its file":                          {record, in("web/yarn.lock", "2.0.5"), true},
		"in its file, but it needs more":       {record, in("web/yarn.lock", "2.0.6"), false},
		"not in its file":                      {record, in("api/yarn.lock", "1.2.0"), false},
		"another file":                         {record, in("docs/yarn.lock", "1.2.0"), false},
		"an old record":                        {earlier, in("docs/yarn.lock", "2.0.0"), true},
		"an old record, and it needs one more": {earlier, in("docs/yarn.lock", "2.0.1"), false},
		"nobody knows what is left":            {unknown, in("docs/yarn.lock", "2.0.0"), false},
	} {
		if got := tt.record.Fixes(tt.finding); got != tt.want {
			t.Errorf("%s: %t, want %t", name, got, tt.want)
		}
	}
}

func TestBranch(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"@acme/UI": "mendwire/npm/acme-ui", "a..b": "mendwire/npm/a-b", "github.com/x/y": "mendwire/npm/github.com-x-y", "-x.": "mendwire/npm/x",
	} {
		if got := Branch(fix.Plan{Ecosystem: "npm", Name: name}); got != want {
			t.Errorf("Branch(%q) = %q, want %q", name, got, want)
		}
	}
}
