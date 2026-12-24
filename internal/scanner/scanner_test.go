package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
)

const secret = "sk-live-4eC39HqLyjWDarjtT1zdp7dc"

// docker answers with a report for each tool.
type docker struct {
	missing  bool
	reports  map[string]string
	messages map[string]string
	errors   map[string]error
	ran      []string
}

func (d *docker) Available(string) bool { return !d.missing }

func (d *docker) Run(_ context.Context, command execx.Command) (string, error) {
	line := command.String()
	d.ran = append(d.ran, line)
	for _, tool := range []string{Trivy, Gitleaks, Zizmor} {
		if strings.Contains(line, images[tool]) {
			_, _ = io.WriteString(command.Stdout, d.reports[tool])
			return d.messages[tool], d.errors[tool]
		}
	}
	return "", nil
}

var all = config.Scanners{Trivy: true, Gitleaks: true, Zizmor: true}

const (
	leaks = `[
		{"RuleID":"generic-api-key","Description":"` + secret + `","File":"/src/app/settings.py","StartLine":12,"Match":"key = ` + secret + `","Secret":"` + secret + `","Fingerprint":"/src/app/settings.py:generic-api-key:12"},
		{"RuleID":"private-key","File":"/src/tests/fixtures/key.pem","StartLine":1,"Secret":"` + secret + `"}]`
	audits = `[
		{"ident":"unpinned-uses","desc":"unpinned action reference","url":"https://docs.zizmor.sh/audits/#unpinned-uses","determinations":{"confidence":"High","severity":"High"},"ignored":false,
		 "locations":[
			{"symbolic":{"key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}},"kind":"Related"},"concrete":{"location":{"start_point":{"row":2}},"feature":"` + secret + `"}},
			{"symbolic":{"key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}},"annotation":"` + secret + `","kind":"Primary"},"concrete":{"location":{"start_point":{"row":11}},"feature":"` + secret + `"}}]},
		{"ident":"artipacked","desc":"x","determinations":{"severity":"Informational"},"locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"/src/a.yml"}}}}]},
		{"ident":"template-injection","desc":"x","determinations":{"severity":"High"},"ignored":true,"locations":[]}]`
)

func TestWeaknesses(t *testing.T) {
	t.Parallel()
	tools := &docker{reports: map[string]string{Gitleaks: leaks, Zizmor: audits}}
	got := (&Scanner{Runner: tools, Config: all}).Weaknesses(context.Background(), t.TempDir())
	if files := got.Secrets(); !slices.Equal(files, []string{"app/settings.py", "tests/fixtures/key.pem"}) {
		t.Errorf("files with secrets: %q", files)
	}
	got.Exclude([]string{"tests/fixtures"})
	want := []model.Weakness{
		{Tool: Gitleaks, Rule: "generic-api-key", Title: "looks like a secret: generic api key", File: "app/settings.py", Line: 12, Severity: model.SeverityCritical},
		{Tool: Zizmor, Rule: "unpinned-uses", Title: "unpinned action reference", File: ".github/workflows/ci.yml", Line: 12, Severity: model.SeverityHigh, URL: "https://docs.zizmor.sh/audits/#unpinned-uses"},
		{Tool: Zizmor, Rule: "artipacked", Title: "x", File: "a.yml", Line: 1, Severity: model.SeverityLow},
	}
	if !slices.Equal(got.Found, want) || !slices.Equal(got.Checked, []string{Gitleaks, Zizmor}) || len(got.Problems) != 0 {
		t.Errorf("got %+v", got)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), secret) {
		t.Error("a secret left the scanner")
	}
	for _, line := range tools.ran {
		for _, wanted := range []string{" --network none ", ":/src:ro ", " --read-only ", " --cap-drop ALL "} {
			if !strings.Contains(line, wanted) {
				t.Errorf("no %q in: %s", wanted, line)
			}
		}
		if strings.Contains(line, images[Gitleaks]) && !strings.Contains(line, " --redact=100 ") {
			t.Errorf("the report would show the secrets: %s", line)
		}
	}

	day := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	got.Accept([]config.Ignore{
		{ID: "gitleaks/generic-api-key", Path: "docs/**", Reason: "wrong path"},
		{ID: "zizmor/unpinned-uses", Path: ".github/**", Reason: "ours"},
		{ID: "zizmor/artipacked", Reason: "late", Until: config.Date{Time: day.AddDate(0, 0, -2)}},
	}, day)
	if len(got.Found) != 2 || len(got.Accepted) != 1 || got.Accepted[0].Reason != "ours" {
		t.Errorf("after accepting: %+v", got)
	}
}

func TestToolsThatFailAreNeverClean(t *testing.T) {
	t.Parallel()
	broken := errors.New("exit status 1")
	long := strings.Repeat("x", 290) + " ghp_abcdefghijklmnopqrstuvwxyz" // a message ends after 300 characters
	tests := []struct {
		name  string
		tools *docker
		want  string
	}{
		{"no docker", &docker{missing: true}, "docker is not installed"},
		{"crash", &docker{errors: map[string]error{Gitleaks: broken, Zizmor: broken, Trivy: broken}, messages: map[string]string{Gitleaks: "one\nbad key: ghp_abcdefghijklmnopqrstuvwxyz\n"}}, "could not run: exit status 1"},
		{"crash with a long message", &docker{errors: map[string]error{Gitleaks: broken, Zizmor: broken, Trivy: broken}, messages: map[string]string{Zizmor: long, Trivy: long}}, "could not run: exit status 1"},
		{"no report", &docker{}, "report"},
		{"broken report", &docker{reports: map[string]string{Gitleaks: `{"Secret":"` + secret, Zizmor: secret, Trivy: `{"SchemaVersion":9}`}}, "report"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			scanner := &Scanner{Runner: tt.tools, Config: all}
			got := scanner.Weaknesses(context.Background(), t.TempDir())
			if len(got.Problems) != 2 || len(got.Checked) != 0 || !strings.Contains(got.Problems[0], tt.want) {
				t.Errorf("got %+v", got)
			}
			scanner.Prepare(context.Background(), t.TempDir())
			report, err := scanner.Vulnerabilities(context.Background(), t.TempDir(), nil)
			if err == nil || report != nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("trivy: %v, %v", report, err)
			}
			if text := strings.Join(append(got.Problems, err.Error()), " "); strings.Contains(text, secret) || strings.Contains(text, "ghp_") {
				t.Errorf("a secret is in: %s", text)
			}
		})
	}
}

// endless is a real program that prints more than a report may hold.
type endless struct{}

func (endless) Available(string) bool { return true }

func (endless) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Stdout == nil { // to stop the container
		return "", nil
	}
	command.Name, command.Args = "head", []string{"-c", strconv.Itoa(maxReport + 1), "/dev/zero"}
	return execx.System{}.Run(ctx, command)
}

func TestAReportHasALimit(t *testing.T) {
	t.Parallel()
	got := (&Scanner{Runner: endless{}, Config: config.Scanners{Zizmor: true}}).Weaknesses(t.Context(), t.TempDir())
	if want := "zizmor could not run: its report is larger than 64 MB"; len(got.Checked) != 0 || !slices.Equal(got.Problems, []string{want}) {
		t.Errorf("got %+v, want %q", got, want)
	}
}

func TestAContainerIsStopped(t *testing.T) {
	t.Parallel()
	tools := &docker{errors: map[string]error{Zizmor: errors.New("docker: timed out after 10m0s")}}
	(&Scanner{Runner: tools, Config: config.Scanners{Zizmor: true}}).Weaknesses(context.Background(), t.TempDir())
	name := regexp.MustCompile(`--name (mendwire-zizmor-\w+) `).FindStringSubmatch(tools.ran[0])
	if len(tools.ran) != 2 || name == nil || tools.ran[1] != "docker rm --force "+name[1] {
		t.Errorf("ran %q", tools.ran)
	}
}

func TestNothingToDo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, scanner := range []*Scanner{nil, {Runner: &docker{missing: true}}} {
		scanner.Prepare(ctx, t.TempDir())
		report, err := scanner.Vulnerabilities(ctx, ".", nil)
		if got := scanner.Weaknesses(ctx, "."); report != nil || err != nil || len(got.Checked)+len(got.Problems) != 0 {
			t.Errorf("got %+v, %v, %v", got, report, err)
		}
	}
	tools := &docker{errors: map[string]error{Zizmor: errors.New("exit status 3")}, messages: map[string]string{Zizmor: "error\n    no inputs collected\n"}}
	got := (&Scanner{Runner: tools, Config: config.Scanners{Zizmor: true}}).Weaknesses(ctx, t.TempDir())
	if !slices.Equal(got.Checked, []string{Zizmor}) || len(got.Problems) != 0 {
		t.Errorf("a project without workflows: %+v", got)
	}
}

func TestImagesArePinned(t *testing.T) {
	t.Parallel()
	if len(images) != 3 || images[Trivy] == "" || images[Gitleaks] == "" || images[Zizmor] == "" {
		t.Errorf("images = %v", images)
	}
}
