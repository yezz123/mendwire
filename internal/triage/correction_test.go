package triage

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/model"
)

var day = time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)

func corrected(repository, pkg, id string, verdict Verdict, reason string) Correction {
	return Correction{
		Repository: repository, Packages: []string{pkg}, Vulnerability: id, Verdict: verdict, Reason: reason,
		Said: NotAffected, Because: "Nobody calls it.", By: "kim", Link: "https://github.test/c", Written: day,
	}
}

// Each run has the same memory, so it only asks when something is new.
func TestACorrectionIsKnownInTheNextRun(t *testing.T) {
	t.Parallel()
	dir, now := checkout(t), day
	asker, memory := &fakeAsker{answer: good}, &fakeMemory{saved: map[string]Answer{}}
	run := func(corrections ...Correction) Result {
		t.Helper()
		result, err := triager(asker, memory, &now).Run(context.Background(), Request{
			Repository: "acme/web", Dir: dir, Findings: []model.Finding{finding("starlette", "CVE-1")}, Corrections: Corrections{Known: corrections},
		})
		if err != nil || len(result.Answers) != 1 {
			t.Fatalf("result = %+v, %v", result, err)
		}
		return result
	}
	here := corrected("Acme/Web", "starlette", "CVE-2", Affected, "The theme page calls it. The key is ghp_abcdefghijklmnopqrstuvwxyz.")
	elsewhere := corrected("acme/api", "starlette", "cve-1", NotAffected, "We only use it in tests.")
	edited := here
	edited.Reason = "The upload page calls it."
	broken := corrected("acme/web", "starlette", "CVE-3", "maybe", "Who knows.")
	for _, step := range []struct {
		name        string
		corrections []Correction
		asked       int
	}{
		{"nothing", nil, 1},
		{"about another package", []Correction{corrected("acme/web", "django", "CVE-9", Affected, "We call it.")}, 1},
		{"about another project", []Correction{elsewhere}, 1},
		{"a broken one", []Correction{broken}, 1},
		{"about this package", []Correction{elsewhere, here}, 2},
		{"the same again", []Correction{elsewhere, here}, 2},
		{"an edited one", []Correction{edited}, 3},
		{"deleted", nil, 4},
	} {
		if run(step.corrections...); len(asker.asked) != step.asked {
			t.Fatalf("%s: asked %d times, want %d", step.name, len(asker.asked), step.asked)
		}
	}
	got := asker.asked[1].Corrections
	if len(got) != 2 || strings.Contains(got[0].Reason, "ghp_a") {
		t.Fatalf("corrections = %+v", got)
	}
	want := []Corrected{
		{Vulnerability: "CVE-2", ThisProject: true, Answer: "affected", Reason: got[0].Reason, AgentSaid: "not affected", AgentReason: "Nobody calls it."},
		{Vulnerability: "cve-1", Answer: "not affected", Reason: "We only use it in tests.", AgentSaid: "not affected", AgentReason: "Nobody calls it."},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("corrections = %+v, want %+v", got, want)
	}
}

// Whatever the agent finds, a person who knows the project has said that it is affected.
func TestNoAgentOverrulesAPersonWhoSaysAffected(t *testing.T) {
	t.Parallel()
	dir, now := checkout(t), day
	yes := corrected("acme/web", "starlette", "CVE-1", Affected, "A plugin calls it.")
	no := corrected("acme/web", "starlette", "CVE-1", NotAffected, "Only tests call it.")
	no.Written = day.Add(time.Hour)
	for name, tt := range map[string]struct {
		corrections []Correction
		want        Verdict
	}{
		"nobody said anything":       {nil, NotAffected},
		"a person said affected":     {[]Correction{yes}, NotSure},
		"and later the opposite":     {[]Correction{yes, no}, NotAffected},
		"about another project":      {[]Correction{corrected("acme/api", "starlette", "CVE-1", Affected, "A plugin calls it.")}, NotAffected},
		"about another one":          {[]Correction{corrected("acme/web", "starlette", "CVE-2", Affected, "A plugin calls it.")}, NotAffected},
		"about the name of an alias": {[]Correction{corrected("acme/web", "Starlette", "GHSA-1", Affected, "A plugin calls it.")}, NotSure},
	} {
		asker := &fakeAsker{answer: good}
		about := finding("starlette", "CVE-1")
		about.Advisory.Aliases = []string{"GHSA-1"}
		request := Request{Repository: "acme/web", Dir: dir, Findings: []model.Finding{about}, Corrections: Corrections{Known: tt.corrections}}
		result, err := triager(asker, nil, &now).Run(t.Context(), request)
		if err != nil || len(result.Answers) != 1 || result.Answers[0].Verdict != tt.want {
			t.Errorf("%s: %+v, %v, want %s", name, result.Answers, err, tt.want)
			continue
		}
		if tt.want == NotSure {
			if last := asker.asked[len(asker.asked)-1].Refused; len(last) != 1 || !strings.Contains(last[0], "A plugin calls it.") {
				t.Errorf("%s: the agent does not hear why: %q", name, last)
			}
		}
	}

	// A person can only make Mendwire more careful. "Not affected" stays a hint.
	asker := &fakeAsker{answer: func(Question, string) Answer {
		return Answer{Verdict: Affected, Reach: ReachEasy, Reason: "The app opens what visitors send.", Proof: []Proof{{File: "app/policy.py", Line: 4, Text: "return request.url.path"}}}
	}}
	result, err := triager(asker, nil, &now).Run(t.Context(), Request{
		Repository: "acme/web", Dir: dir, Findings: []model.Finding{finding("starlette", "CVE-1")}, Corrections: Corrections{Known: []Correction{no}},
	})
	if err != nil || len(result.Answers) != 1 || result.Answers[0].Verdict != Affected {
		t.Errorf("answer = %+v, %v", result.Answers, err)
	}
}

func TestAQuestionHoldsAFewCorrections(t *testing.T) {
	t.Parallel()
	var known []Correction
	for i := range 20 {
		c := corrected("acme/web", "starlette", fmt.Sprintf("CVE-%d", 100+i), Affected, fmt.Sprintf("Reason %d.", i))
		c.Written = day.Add(time.Duration(i) * time.Hour)
		known = append(known, c)
	}
	known = append(known, corrected("acme/web", "starlette", "CVE-1", Affected, "The closest."))
	request := Request{Repository: "acme/web", Corrections: Corrections{Known: known}}
	got := request.corrected([]*topic{{finding: finding("starlette", "CVE-1")}})
	if len(got) != maxCorrections || got[0].Reason != "The closest." || got[1].Reason != "Reason 19." {
		t.Errorf("corrections = %+v", got)
	}
}

func TestAMissingFileOfCorrectionsIsNoSilence(t *testing.T) {
	t.Parallel()
	dir, now := t.TempDir(), day
	saved := filepath.Join(dir, "corrections.json")
	want := Corrections{Known: []Correction{corrected("acme/web", "starlette", "CVE-1", Affected, "A plugin calls it.")}, Problem: "Some are missing."}
	if err := want.Save(saved); err != nil {
		t.Fatal(err)
	}
	if got := LoadCorrections(saved); !reflect.DeepEqual(got, want) {
		t.Errorf("read %+v, want %+v", got, want)
	}
	broken, huge := filepath.Join(dir, "broken.json"), filepath.Join(dir, "huge.json")
	if err := os.WriteFile(broken, []byte(`{"corrections":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(huge, make([]byte, maxCorrectionBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "none.json"), broken, huge} {
		loaded := LoadCorrections(path)
		result, err := triager(&fakeAsker{answer: good}, nil, &now).Run(t.Context(), Request{
			Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}, Corrections: loaded,
		})
		if err != nil || len(loaded.Known) != 0 || len(result.Answers) != 1 || len(result.Problems) != 1 || !strings.Contains(result.Problems[0], "what people corrected is not known") {
			t.Errorf("%s: %+v, %v", path, result, err)
		}
	}
}
