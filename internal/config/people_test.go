package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// deployments is a valid file. Nobody has said whether shop-old is public.
const deployments = `{"made": "2026-12-24", "services": [
	{"id": "web-public", "repository": "acme/web", "path": "site/", "environment": "production", "public": true, "proof": "apps/web/ingress.yaml:12 host: app.example.com"},
	{"id": "web-staging", "repository": "Acme/Web", "environment": "staging", "public": false},
	{"id": "shop-old", "repository": "acme/not-configured", "environment": "production"}
]}`

// centralDir makes a folder for a configuration, and returns what writes and
// loads one there.
func centralDir(t *testing.T, files map[string]string) (dir string, load func(settings string) (Config, error)) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "central")
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range files {
		write(name, text)
	}
	return dir, func(settings string) (Config, error) {
		t.Helper()
		write("mendwire.yml", "version: 1\n"+settings)
		return Load(filepath.Join(dir, "mendwire.yml"))
	}
}

func TestWhatPeopleKnowIsReadFromFilesBesideTheConfiguration(t *testing.T) {
	t.Parallel()
	_, load := centralDir(t, map[string]string{
		"notes/organization.md": "\nEvery service is behind a login.\n",
		"notes/north.md":        "The shop is public here.\n",
		"notes/south.md":        strings.Repeat("s", maxText),
		"notes/north.json":      deployments,
	})
	cfg, err := load(`
organization: {notes: notes/organization.md}
regions:
  - {name: north, notes: notes/north.md, deployments: notes/north.json}
  - {name: south, notes: notes/south.md}
  - {name: Nobody_1, deployments: notes/north.json}
repositories:
  - {name: acme/web, regions: [south, north]}
  - {name: acme/api}
`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Organization.Facts != "Every service is behind a login." || cfg.Regions[0].Facts != "The shop is public here." || len(cfg.Regions[1].Facts) != maxText {
		t.Errorf("organization = %+v, regions = %+v", cfg.Organization, cfg.Regions)
	}
	yes, no := true, false
	want := Deployments{Made: "2026-12-24", Services: []Service{
		{ID: "web-public", Repository: "acme/web", Path: "site/", Environment: "production", Public: &yes, Proof: "apps/web/ingress.yaml:12 host: app.example.com"},
		{ID: "web-staging", Repository: "Acme/Web", Environment: "staging", Public: &no},
		{ID: "shop-old", Repository: "acme/not-configured", Environment: "production"},
	}}
	if got := cfg.Regions[0].Deployed; !reflect.DeepEqual(got, want) {
		t.Errorf("deployed = %+v, want %+v", got, want)
	}

	// A repository gets its own regions, with the entries about itself.
	regions := cfg.RegionsOf(cfg.Repositories[0])
	if len(regions) != 2 || regions[0].Name != "north" || regions[1].Name != "south" || !reflect.DeepEqual(regions[0].Deployed.Services, want.Services[:2]) {
		t.Errorf("the regions of acme/web are %+v", regions)
	}
	if got := cfg.RegionsOf(cfg.Repositories[1]); len(got) != 0 {
		t.Errorf("the regions of acme/api are %+v", got)
	}
}

func TestMistakesInWhatPeopleKnowAreNamed(t *testing.T) {
	t.Parallel()
	service := func(id, more string) string {
		return fmt.Sprintf(`{"made": "2026-12-24", "services": [{"id": %q%s}]}`, id, more)
	}
	const about = `, "repository": "acme/web", "environment": "production"`
	dir, load := centralDir(t, map[string]string{
		"notes/a.md":        "A text.",
		"notes/long.md":     strings.Repeat("x", maxText+1),
		"notes/good.json":   deployments,
		"notes/long.json":   strings.Repeat(" ", maxDeployments+1),
		"../outside.md":     "secret",
		"../outside.json":   deployments,
		"notes/text.json":   "north",
		"notes/two.json":    deployments + deployments,
		"notes/key.json":    service("a", about+`, "owner": "kim"`),
		"notes/type.json":   service("a", about+`, "public": "yes"`),
		"notes/noday.json":  `{"services": []}`,
		"notes/badday.json": `{"made": "yesterday", "services": []}`,
		"notes/null.json":   `null`,
		"notes/noid.json":   service(" ", about),
		"notes/longid.json": service(strings.Repeat("i", maxServiceID+1), about),
		"notes/lines.json":  service("a\nb", about),
		"notes/twice.json":  strings.Replace(deployments, "web-staging", "web-public", 1),
		"notes/same.json":   strings.Replace(deployments, "web-staging", "WEB-public", 1),
		"notes/norepo.json": service("a", `, "environment": "production"`),
		"notes/repo.json":   service("a", `, "repository": "web", "environment": "production"`),
		"notes/noenv.json":  service("a", `, "repository": "acme/web"`),
	})
	for link, target := range map[string]string{"notes/link.md": "outside.md", "notes/link.json": "outside.json"} {
		if err := os.Symlink(filepath.Join(filepath.Dir(dir), target), filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	const north = "regions: [{name: north, notes: notes/a.md}]\n"
	deployed := func(file string) string {
		return "regions: [{name: north, notes: notes/a.md}, {name: south, deployments: " + file + "}]\n"
	}
	for name, tt := range map[string]struct{ settings, want string }{
		"no text of the organization":      {"organization: {notes: notes/gone.md}", "organization: notes: "},
		"a long text of the organization":  {"organization: {notes: notes/long.md}", fmt.Sprintf("organization: notes: notes/long.md has %d bytes, and the limit is %d", maxText+1, maxText)},
		"an organization outside":          {"organization: {notes: ../outside.md}", "organization: notes: "},
		"an organization behind a link":    {"organization: {notes: notes/link.md}", "organization: notes: "},
		"an unknown key of the settings":   {"organization: {text: notes/a.md}", `unknown field "text"`},
		"a region without a name":          {"regions: [{notes: notes/a.md}]", `regions[0]: name must have only letters, digits, - and _, not ""`},
		"a name with a space":              {"regions: [{name: the north, notes: notes/a.md}]", `regions[0]: name must have only letters, digits, - and _, not "the north"`},
		"a name with a line break":         {`regions: [{name: "north\n", notes: notes/a.md}]`, `regions[0]: name must have only letters, digits, - and _, not "north\n"`},
		"the same name in other letters":   {"regions: [{name: north, notes: notes/a.md}, {name: North, notes: notes/a.md}]", "regions[1]: North is listed twice"},
		"a region that says nothing":       {"regions: [{name: north}]", "regions[0]: notes or deployments is required"},
		"no text of a region":              {"regions: [{name: north, notes: notes/gone.md}]", "regions[0]: notes: "},
		"a long text of a region":          {"regions: [{name: north, notes: notes/long.md}]", "regions[0]: notes: notes/long.md has "},
		"a region outside":                 {"regions: [{name: north, notes: ../outside.md}]", "regions[0]: notes: "},
		"a region behind a link":           {"regions: [{name: north, notes: notes/link.md}]", "regions[0]: notes: "},
		"no deployments":                   {deployed("notes/gone.json"), "regions[1]: deployments: "},
		"many deployments":                 {deployed("notes/long.json"), fmt.Sprintf("regions[1]: deployments: notes/long.json has %d bytes, and the limit is %d", maxDeployments+1, maxDeployments)},
		"deployments outside":              {deployed("../outside.json"), "regions[1]: deployments: "},
		"deployments behind a link":        {deployed("notes/link.json"), "regions[1]: deployments: "},
		"deployments that are a text":      {deployed("notes/text.json"), "regions[1]: deployments: notes/text.json: "},
		"more after the deployments":       {deployed("notes/two.json"), "regions[1]: deployments: notes/two.json: there is more after the end"},
		"an unknown key of a service":      {deployed("notes/key.json"), `regions[1]: deployments: notes/key.json: json: unknown field "owner"`},
		"public is a text":                 {deployed("notes/type.json"), "regions[1]: deployments: notes/type.json: "},
		"no day":                           {deployed("notes/noday.json"), `regions[1]: deployments: notes/noday.json: made must be a day such as 2026-12-24, not ""`},
		"a wrong day":                      {deployed("notes/badday.json"), `made must be a day such as 2026-12-24, not "yesterday"`},
		"nothing at all":                   {deployed("notes/null.json"), "made must be a day"},
		"a service without an id":          {deployed("notes/noid.json"), "regions[1]: deployments: notes/noid.json: services[0]: id is required"},
		"a service with a long id":         {deployed("notes/longid.json"), "services[0]: id must be one line of at most"},
		"a service with two lines as id":   {deployed("notes/lines.json"), "services[0]: id must be one line of at most"},
		"the same id twice":                {deployed("notes/twice.json"), "regions[1]: deployments: notes/twice.json: services[1]: web-public is listed twice"},
		"the same id in other letters":     {deployed("notes/same.json"), "regions[1]: deployments: notes/same.json: services[1]: WEB-public is listed twice"},
		"a service without a repository":   {deployed("notes/norepo.json"), `services[0]: repository must look like owner/name, not ""`},
		"a service with half a repository": {deployed("notes/repo.json"), `services[0]: repository must look like owner/name, not "web"`},
		"a service without an environment": {deployed("notes/noenv.json"), "services[0]: environment is required"},
		"a region that does not exist":     {north + "repositories: [{name: acme/web, regions: [north, west]}]", `repositories[0].regions[1]: "west" is not in regions`},
		"a region in other letters":        {north + "repositories: [{name: acme/web, regions: [North]}]", `repositories[0].regions[0]: "North" is not in regions`},
		"a region that is named twice":     {north + "repositories: [{name: acme/web, regions: [north, north]}]", "repositories[0].regions[1]: north is listed twice"},
	} {
		if _, err := load(tt.settings + "\n"); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want one mentioning %q", name, err, tt.want)
		}
	}
}

// The agent reads all of it with every question, and a model has only so much
// room.
func TestTheRegionsOfARepositoryHaveALimitTogether(t *testing.T) {
	t.Parallel()
	list := func(repository string, count int) string {
		var services []string
		for i := range count {
			services = append(services, fmt.Sprintf(`{"id": "s-%d", "repository": %q, "environment": "production", "proof": %q}`, i, repository, strings.Repeat("p", 1000)))
		}
		return `{"made": "2026-12-24", "services": [` + strings.Join(services, ",") + `]}`
	}
	_, load := centralDir(t, map[string]string{"most.json": list("acme/web", 50), "many.json": list("acme/web", 70), "others.json": list("acme/other", 700)})
	for file, fits := range map[string]bool{"most.json": true, "many.json": false, "others.json": true} {
		_, err := load("regions: [{name: north, deployments: " + file + "}]\nrepositories: [{name: acme/api}, {name: acme/web, regions: [north]}]\n")
		if fits && err != nil || !fits && !strings.Contains(fmt.Sprint(err), "repositories[1]: regions: the agent would read ") {
			t.Errorf("%s: %v", file, err)
		}
	}
}

func TestWithoutTheSettingsNobodyKnowsAnything(t *testing.T) {
	t.Parallel()
	cfg, err := Parse("mendwire.yml", []byte("version: 1\nrepositories: [{name: acme/web}]\n"))
	if err != nil || cfg.Organization != (Organization{}) || cfg.Regions != nil || cfg.RegionsOf(cfg.Repositories[0]) != nil {
		t.Errorf("%+v, %v", cfg, err)
	}
}

// The examples on the page work as they are.
func TestTheDocumentedRegionsAreValid(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(page), "\n## The organization and the regions\n")
	section, _, _ = strings.Cut(section, "\n## ")
	block := func(language string) string {
		_, text, _ := strings.Cut(section, "```"+language+"\n")
		text, _, _ = strings.Cut(text, "```")
		return text
	}
	_, load := centralDir(t, map[string]string{
		"notes/organization.md": "A text.", "notes/north.md": "A text.", "notes/south.md": "A text.", "notes/web.md": "A text.", "notes/north.json": block("json"),
	})
	cfg, err := load(block("yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Repositories) != 1 || cfg.Organization.Facts == "" {
		t.Fatalf("the example says %+v", cfg)
	}
	if regions := cfg.RegionsOf(cfg.Repositories[0]); len(regions) != 2 || len(regions[0].Deployed.Services) != 1 {
		t.Errorf("the regions of the example are %+v", regions)
	}
}
