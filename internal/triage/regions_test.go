package triage

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

// An update of Mendwire must not ask everything again, so these are the values
// from before the regions existed.
func TestWithoutRegionsTheBasisStaysTheSame(t *testing.T) {
	t.Parallel()
	accepted := []scan.Ignored{{Finding: finding("starlette", "CVE-2"), Reason: "Only staff can reach it."}}
	for name, tt := range map[string]struct {
		request Request
		want    string
	}{
		"no notes":           {Request{}, "0052223b8ce7071c"},
		"notes":              {Request{Notes: "Our staff only."}, "d04ddd45b41a2a43"},
		"notes and accepted": {Request{Notes: "Our staff only.", Accepted: accepted}, "6b3fd4bee691aa2f"},
	} {
		now := time.Now()
		asker := &fakeAsker{answer: good}
		tt.request.Repository, tt.request.Dir = "acme/web", checkout(t)
		tt.request.Findings = []model.Finding{finding("starlette", "CVE-1")}
		result, err := triager(asker, nil, &now).Run(t.Context(), tt.request)
		if err != nil || len(result.Answers) != 1 || result.Answers[0].Basis != tt.want {
			t.Errorf("%s: %+v, %v, want the basis %s", name, result.Answers, err, tt.want)
		}
	}
}

func settings() config.Config {
	yes, no := true, false
	return config.Config{
		Organization: config.Organization{Facts: "Every service is behind a login."},
		Regions: []config.Region{
			{Name: "south", Facts: "Only our own staff can open the shop here."},
			{Name: "north", Facts: "The shop is open to all visitors.", Deployed: config.Deployments{Made: "2026-12-24", Services: []config.Service{
				{ID: "web-public", Repository: "acme/web", Path: "site/", Environment: "production", Public: &yes, Proof: "ingress.yaml:12"},
				{ID: "api", Repository: "acme/api", Environment: "production", Public: &no},
				{ID: "web-old", Repository: "Acme/Web", Environment: "production"},
			}}},
			{Name: "west", Facts: "Nothing of the web project runs here."},
		},
		Repositories: []config.Repository{{Name: "acme/web", Regions: []string{"south", "north"}}, {Name: "acme/api"}},
	}
}

func TestARepositoryGetsItsOwnRegions(t *testing.T) {
	t.Parallel()
	cfg, yes := settings(), true
	want := []Region{
		{Name: "north", Text: "The shop is open to all visitors.", Deployments: []Deployment{
			{ID: "web-old", Environment: "production"},
			{ID: "web-public", Path: "site/", Environment: "production", Public: &yes, Proof: "ingress.yaml:12"},
		}},
		{Name: "south", Text: "Only our own staff can open the shop here."},
	}
	if got := RegionsOf(cfg, cfg.Repositories[0]); !reflect.DeepEqual(got, want) {
		t.Errorf("the regions of acme/web are %+v, want %+v", got, want)
	}
	if got := RegionsOf(cfg, cfg.Repositories[1]); got != nil {
		t.Errorf("the regions of acme/api are %+v", got)
	}
	slices.Reverse(cfg.Regions)
	slices.Reverse(cfg.Regions[1].Deployed.Services)
	if got := RegionsOf(cfg, cfg.Repositories[0]); !reflect.DeepEqual(got, want) {
		t.Errorf("in another order, they are %+v, want the same", got)
	}
}

func TestTheAgentReadsWhatPeopleKnow(t *testing.T) {
	t.Parallel()
	const key = "ghp_abcdefghijklmnopqrstuvwxyz"
	cfg, now := settings(), time.Now()
	asker := &fakeAsker{answer: func(question Question, id string) Answer {
		if len(question.Refused) == 0 {
			return Answer{Verdict: Affected, Reason: reason} // without a proof, so it is asked again
		}
		return good(question, id)
	}}
	request := Request{
		Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")},
		Organization: "The key is " + key, Regions: RegionsOf(cfg, cfg.Repositories[0]),
	}
	request.Regions[0].Text += " " + key
	request.Regions[0].Deployments[1].Proof = "token: " + key
	if _, err := triager(asker, nil, &now).Run(t.Context(), request); err != nil || len(asker.asked) != 2 {
		t.Fatalf("%d questions, %v", len(asker.asked), err)
	}
	for i, question := range asker.asked { // the second one says what was wrong, and needs the same facts
		data, err := json.Marshal(question)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			`"Organization":"The key is [removed]"`, `"Regions":[{"Name":"north","Text":"The shop is open to all visitors. [removed]","Deployments":[{"ID":"web-old","Environment":"production"},`,
			`{"ID":"web-public","Path":"site/","Environment":"production","Public":true,"Proof":"token: [removed]"}]},{"Name":"south",`,
		} {
			if !strings.Contains(string(data), want) {
				t.Errorf("question %d has no %s:\n%s", i+1, want, data)
			}
		}
	}
	if request.Regions[0].Deployments[1].Proof != "token: "+key {
		t.Error("the regions of the caller changed")
	}
}

func TestWhatTheAgentReadsAboutRegionsChangesTheBasis(t *testing.T) {
	t.Parallel()
	basis := func(change func(cfg *config.Config)) string {
		cfg := settings()
		if change != nil {
			change(&cfg)
		}
		now := time.Now()
		result, err := triager(&fakeAsker{answer: good}, nil, &now).Run(t.Context(), Request{
			Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")},
			Organization: cfg.Organization.Facts, Regions: RegionsOf(cfg, cfg.Repositories[0]),
		})
		if err != nil || len(result.Answers) != 1 {
			t.Fatalf("%+v, %v", result, err)
		}
		return result.Answers[0].Basis
	}
	yes, no, before := true, false, basis(nil)
	for name, tt := range map[string]struct {
		change func(cfg *config.Config)
		same   bool
	}{
		"the text of a region":              {func(c *config.Config) { c.Regions[0].Facts += " And partners." }, false},
		"an entry about the repository":     {func(c *config.Config) { c.Regions[1].Deployed.Services[0].Public = &no }, false},
		"somebody finds out what is public": {func(c *config.Config) { c.Regions[1].Deployed.Services[2].Public = &yes }, false},
		"or what is not":                    {func(c *config.Config) { c.Regions[1].Deployed.Services[2].Public = &no }, false},
		"a new entry": {func(c *config.Config) {
			c.Regions[0].Deployed.Services = []config.Service{{ID: "new", Repository: "acme/web", Environment: "staging"}}
		}, false},
		"one region more":                  {func(c *config.Config) { c.Repositories[0].Regions = []string{"south", "north", "west"} }, false},
		"one region less":                  {func(c *config.Config) { c.Repositories[0].Regions = []string{"south"} }, false},
		"no region":                        {func(c *config.Config) { c.Repositories[0].Regions = nil }, false},
		"the text of the organization":     {func(c *config.Config) { c.Organization.Facts = "Now everything is public." }, true},
		"an entry about another project":   {func(c *config.Config) { c.Regions[1].Deployed.Services[1].Public = &yes }, true},
		"the text of another region":       {func(c *config.Config) { c.Regions[2].Facts = "It runs here now." }, true},
		"the day the list was made":        {func(c *config.Config) { c.Regions[1].Deployed.Made = "2026-12-25" }, true},
		"a moved line in a proof":          {func(c *config.Config) { c.Regions[1].Deployed.Services[0].Proof = "ingress.yaml:13" }, true},
		"the order of regions and entries": {func(c *config.Config) { slices.Reverse(c.Regions); slices.Reverse(c.Regions[1].Deployed.Services) }, true},
	} {
		if after := basis(tt.change); (after == before) != tt.same {
			t.Errorf("%s: the basis was %s and is %s, want the same: %t", name, before, after, tt.same)
		}
	}
	if got := basis(func(c *config.Config) { c.Repositories[0].Regions = nil }); got != "0052223b8ce7071c" {
		t.Errorf("without regions, the basis is %s", got)
	}
}
