package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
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

// opengrep is the image that the fake docker builds.
const opengrep = "sha256:0123456789abcdef"

const secret = "sk-live-4eC39HqLyjWDarjtT1zdp7dc" // made up, so gitleaks:allow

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
	if strings.HasPrefix(line, "docker build ") {
		_, _ = io.WriteString(command.Stdout, opengrep+"\n")
		return d.messages["build"], d.errors["build"]
	}
	for tool, image := range map[string]string{Trivy: images[Trivy], Gitleaks: images[Gitleaks], Zizmor: images[Zizmor], Opengrep: opengrep} {
		if strings.Contains(line, image) {
			_, _ = io.WriteString(command.Stdout, d.reports[tool])
			if command.Stderr != nil {
				_, _ = io.WriteString(command.Stderr, d.messages[tool])
			}
			return d.messages[tool], d.errors[tool]
		}
	}
	return "", nil
}

var all = config.Scanners{Trivy: true, TrivyConfig: true, Gitleaks: true, Zizmor: true, Opengrep: true}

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
	got := (&Scanner{Runner: tools, Config: config.Scanners{Gitleaks: true, Zizmor: true}}).Weaknesses(context.Background(), t.TempDir(), nil)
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
		for _, wanted := range []string{" --quiet ", " --network none ", ",target=/src,readonly ", " --read-only ", " --cap-drop ALL "} {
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

func TestSecretsInHistory(t *testing.T) {
	t.Parallel()
	const commit = "a8c18f051c765123b82db44302dcd3f739df7208"
	const report = `[{"RuleID":"private-key","Description":"` + secret + `","File":"old/key.pem","StartLine":3,"Commit":"` + commit + `","Secret":"` + secret + `","Author":"Sam","Message":"` + secret + `"}]`
	for name, tt := range map[string]struct{ report, message, problem string }{
		"all read":           {report, "", ""},
		"Git fails":          {"[]", "ERR [git] fatal: bad object " + secret, "gitleaks could not read all commits; run it by hand to see why"},
		"an unusable report": {secret, "", "the report of gitleaks could not be read"},
	} {
		tools := &docker{reports: map[string]string{Gitleaks: tt.report}, messages: map[string]string{Gitleaks: tt.message}}
		got, err := (&Scanner{Runner: tools}).SecretsInHistory(t.Context(), t.TempDir(), "refs/read/")
		if tt.problem != "" {
			if err == nil || err.Error() != tt.problem || got != nil {
				t.Errorf("%s: found %+v, error %v", name, got, err)
			}
			continue
		}
		want := model.Weakness{Tool: Gitleaks, Rule: "private-key", Title: "looks like a secret: private key", File: "old/key.pem", Line: 3, Commit: commit, Severity: model.SeverityCritical}
		if err != nil || !slices.Equal(got, []model.Weakness{want}) || CheckOf(got[0]) != GitleaksHistory {
			t.Errorf("%s: found %+v, error %v", name, got, err)
		}
		if files := (&Weaknesses{Found: got}).Secrets(); files != nil {
			t.Errorf("the agent could not read %q, which has no secret today", files)
		}
		for _, wanted := range []string{" --network none ", ",target=/src,readonly ", " --redact=100 ", " --log-opts=--full-history --all --diff-filter=tuxdb --not --glob=refs/read/* "} {
			if !strings.Contains(tools.ran[0], wanted) {
				t.Errorf("no %q in: %s", wanted, tools.ran[0])
			}
		}
	}
}

const badSettings = `{"SchemaVersion":2,"Results":[
	{"Target":"cloud","Class":"config","Type":"terraform","MisconfSummary":{"Successes":52,"Failures":0}},
	{"Target":"cloud/main.tf","Class":"config","Type":"terraform","Misconfigurations":[
		{"ID":"AWS-0092","Title":"S3 Buckets not publicly accessible through ACL.","Message":"` + secret + `","Severity":"HIGH","PrimaryURL":"https://avd.aquasec.com/misconfig/aws-0092","Status":"FAIL",
		 "CauseMetadata":{"StartLine":7,"Code":{"Lines":[{"Content":"password = ` + secret + `"}]}}},
		{"ID":"AWS-0001","Title":"fine","Severity":"HIGH","Status":"PASS"}]},
	{"Target":"Dockerfile","Class":"config","Type":"dockerfile","Misconfigurations":[
		{"ID":"DS-0026","Title":"No HEALTHCHECK defined","Severity":"LOW","Status":"FAIL","CauseMetadata":{}}]}]}`

func TestSettingsOfServersAndClouds(t *testing.T) {
	t.Parallel()
	const start = "2026-12-25T01:26:15Z\t"
	const usual = start + "INFO\t[terraform scanner] Scanning root module\tfile_path=\".\"\n" +
		start + "ERROR\t[misconfig] Falling back to embedded checks\terr=\"no cache\"\n" +
		start + "ERROR\t[terraform evaluator] Failed to load module. Maybe try 'terraform init'?\tmodule=\"root\" loc=\"main.tf:1-4\"\n"
	const mistake = start + "ERROR\t[terraform parser] Error parsing file\tmodule=\"root\" file_path=\"old/main.tf\" cause=\"" + secret + " file_path=\\\"x\\\"\" err=\"main.tf:2\"\n"
	const chart = start + "WARN\t[helm scanner] Skipping chart\tfile_path=\"charts/shop\" err=\"parse chart\"\n"
	var many strings.Builder
	for i := range 7 {
		many.WriteString(strings.Replace(chart, "shop", strconv.Itoa(i), 1))
	}
	for name, tt := range map[string]struct {
		messages string
		exclude  []string
		problem  string
	}{
		"all read":              {usual, nil, ""},
		"a mistake in a file":   {usual + mistake + mistake + chart, nil, "trivy could not read old/main.tf, charts/shop; correct it, or leave it out with exclude_paths"},
		"one of them left out":  {mistake + chart, []string{"old"}, "trivy could not read charts/shop; correct it, or leave it out with exclude_paths"},
		"both of them left out": {mistake + chart, []string{"old", "charts/*"}, ""},
		"many of them":          {many.String(), nil, "trivy could not read charts/0, charts/1, charts/2, charts/3, charts/4 and 2 more; correct it, or leave it out with exclude_paths"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tools := &docker{reports: map[string]string{Trivy: badSettings}, messages: map[string]string{Trivy: tt.messages}}
			got := (&Scanner{Runner: tools, Config: config.Scanners{TrivyConfig: true}}).Weaknesses(t.Context(), t.TempDir(), tt.exclude)
			want := []model.Weakness{
				{Tool: Trivy, Rule: "AWS-0092", Title: "S3 Buckets not publicly accessible through ACL.", File: "cloud/main.tf", Line: 7, Severity: model.SeverityHigh, URL: "https://avd.aquasec.com/misconfig/aws-0092"},
				{Tool: Trivy, Rule: "DS-0026", Title: "No HEALTHCHECK defined", File: "Dockerfile", Severity: model.SeverityLow},
			}
			if !slices.Equal(got.Found, want) {
				t.Errorf("found %+v", got.Found)
			}
			if strings.Join(got.Problems, "\n") != tt.problem || (len(got.Checked) == 0) != (tt.problem != "") {
				t.Errorf("checked %q, problems %q", got.Checked, got.Problems)
			}
			if len(tools.ran) != 1 || !strings.Contains(tools.ran[0], " --network none ") || !strings.Contains(tools.ran[0], ",target=/src,readonly ") {
				t.Errorf("ran %q", tools.ran)
			}
		})
	}
}

func TestFilesThatAToolLeavesOut(t *testing.T) {
	t.Parallel()
	const (
		skipped = "1:48AM ERR skipping file: could not get info error=\"lstat /src/a.py: permission denied\" path=/src/a.py\n"
		folder  = "1:48AM ERR skipping directory: could not get info error=\"x\" path=\"/src/my \\\"data\\\" path=x\"\n"
		known   = "DEBUG a:b{path=\"/src\"}: zizmor::registry::input: registering workflow input with key file:///src/.github/workflows/ci.yml\n"
		broken  = "DEBUG a:b{path=\"/src\"}: zizmor::registry::input: registering action input with key file:///src/my tests/action.yml\n" +
			" WARN a:b{path=\"/src\"}: zizmor::registry::input: failed to parse input: " + secret + "\n"
		unnamed = " WARN a:b{path=\"/src\"}: zizmor::registry::input: failed to parse input: " + secret + "\n"
		advice  = "; correct it, or leave it out with exclude_paths"
	)
	none := &failure{message: "no inputs collected"}
	for name, tt := range map[string]struct {
		tool, messages string
		exclude        []string
		fails          error
		problem        string
	}{
		"a secret file":             {Gitleaks, skipped, nil, nil, "gitleaks could not read a.py" + advice},
		"a file and a folder":       {Gitleaks, skipped + folder, []string{"a.*"}, nil, `gitleaks could not read my "data" path=x` + advice},
		"both left out":             {Gitleaks, skipped + folder, []string{"a.py", "my *"}, nil, ""},
		"another message":           {Gitleaks, skipped + "1:48AM ERR " + secret + "\n", []string{"a.py"}, nil, "gitleaks could not read all files; run it by hand to see why"},
		"all workflows read":        {Zizmor, known + " WARN zizmor::config: x\n", nil, nil, ""},
		"a mistake in an action":    {Zizmor, known + broken + known, nil, nil, "zizmor could not read my tests/action.yml" + advice},
		"the action is left out":    {Zizmor, known + broken, []string{"my tests"}, nil, ""},
		"a mistake without a name":  {Zizmor, broken + unnamed, []string{"my tests"}, nil, "zizmor could not read all workflows; run it by hand to see which"},
		"nothing but the mistake":   {Zizmor, broken + "fatal: x\nno inputs collected", nil, none, "zizmor could not read my tests/action.yml" + advice},
		"no workflow in the folder": {Zizmor, "fatal: x\nno inputs collected", nil, none, ""},
	} {
		tools := &docker{reports: map[string]string{Gitleaks: leaks, Zizmor: audits}, messages: map[string]string{tt.tool: tt.messages}, errors: map[string]error{tt.tool: tt.fails}}
		got := (&Scanner{Runner: tools, Config: config.Scanners{Gitleaks: tt.tool == Gitleaks, Zizmor: tt.tool == Zizmor}}).Weaknesses(t.Context(), t.TempDir(), tt.exclude)
		if strings.Join(got.Problems, "\n") != tt.problem || (len(got.Checked) == 0) != (tt.problem != "") {
			t.Errorf("%s: checked %q, problems %q", name, got.Checked, got.Problems)
		}
		if (len(got.Found) == 0) != (tt.fails != nil) { // what it could read still counts
			t.Errorf("%s: found %+v", name, got.Found)
		}
		if tt.tool == Zizmor && !strings.Contains(tools.ran[0], " --verbose ") { // otherwise it names no file
			t.Errorf("%s: ran %q", name, tools.ran)
		}
	}
}

func TestDockerSaysWhyItDoesNotStart(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), `my, "web":1`)
	for messages, want := range map[string]string{
		"Unable to find image\ndocker: Error response from daemon: bind source path does not exist: /x\n\nRun 'docker run --help' for more information": "docker: Error response from daemon: bind source path does not exist: /x",
		"failed to connect to the docker API at unix:///x: no such file":                                                                                "failed to connect to the docker API at unix:///x: no such file",
		"docker: " + secret: "run it by hand to see why", // Gitleaks quotes a file
	} {
		tools := &docker{messages: map[string]string{Gitleaks: messages}, errors: map[string]error{Gitleaks: errors.New("docker: exit status 1")}}
		got := (&Scanner{Runner: tools, Config: config.Scanners{Gitleaks: true}}).Weaknesses(t.Context(), dir, nil)
		if want = "gitleaks could not run: docker: exit status 1: " + want; !slices.Equal(got.Problems, []string{want}) {
			t.Errorf("problems %q, want %q", got.Problems, want)
		}
		if mount := `--mount type=bind,"source=` + strings.ReplaceAll(dir, `"`, `""`) + `",target=/src,readonly `; !strings.Contains(tools.ran[0], mount) {
			t.Errorf("no %q in: %s", mount, tools.ran[0])
		}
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
		{"crash", &docker{errors: map[string]error{Gitleaks: broken, Opengrep: broken, Zizmor: broken, Trivy: broken}, messages: map[string]string{Gitleaks: "one\nbad key: ghp_abcdefghijklmnopqrstuvwxyz\n", Opengrep: secret}}, "could not run: exit status 1"},
		{"crash with a long message", &docker{errors: map[string]error{Gitleaks: broken, Opengrep: broken, Zizmor: broken, Trivy: broken}, messages: map[string]string{Zizmor: long, Trivy: long}}, "could not run: exit status 1"},
		{"no report", &docker{}, "report"},
		{"broken report", &docker{reports: map[string]string{Gitleaks: `{"Secret":"` + secret, Opengrep: `{"results":[{"extra":"` + secret, Zizmor: secret, Trivy: `{"SchemaVersion":9}`}}, "report"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			scanner := &Scanner{Runner: tt.tools, Config: all}
			scanner.Prepare(context.Background(), t.TempDir())
			got := scanner.Weaknesses(context.Background(), t.TempDir(), nil)
			if len(got.Problems) != 4 || len(got.Checked) != 0 || !strings.Contains(got.Problems[0], tt.want) {
				t.Errorf("got %+v", got)
			}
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
	got := (&Scanner{Runner: endless{}, Config: config.Scanners{Zizmor: true}}).Weaknesses(t.Context(), t.TempDir(), nil)
	if want := "zizmor could not run: its report is larger than 64 MB"; len(got.Checked) != 0 || !slices.Equal(got.Problems, []string{want}) {
		t.Errorf("got %+v, want %q", got, want)
	}
}

func TestAContainerIsStopped(t *testing.T) {
	t.Parallel()
	tools := &docker{errors: map[string]error{Zizmor: errors.New("docker: timed out after 10m0s")}}
	(&Scanner{Runner: tools, Config: config.Scanners{Zizmor: true}}).Weaknesses(context.Background(), t.TempDir(), nil)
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
		if got := scanner.Weaknesses(ctx, ".", nil); report != nil || err != nil || len(got.Checked)+len(got.Problems) != 0 {
			t.Errorf("got %+v, %v, %v", got, report, err)
		}
	}
	tools := &docker{errors: map[string]error{Zizmor: errors.New("exit status 3")}, messages: map[string]string{Zizmor: "error\n    no inputs collected\n"}}
	got := (&Scanner{Runner: tools, Config: config.Scanners{Zizmor: true}}).Weaknesses(ctx, t.TempDir(), nil)
	if !slices.Equal(got.Checked, []string{Zizmor}) || len(got.Problems) != 0 {
		t.Errorf("a project without workflows: %+v", got)
	}
	// Certain files have to be there, and zizmor has to say which it cannot read.
	if _, err := (&Scanner{Runner: tools}).Workflows(ctx, t.TempDir(), []string{".github/workflows/ci.yml"}); err == nil {
		t.Error("a file that was not read counts as clean")
	}
	if last := tools.ran[len(tools.ran)-2]; !strings.Contains(last, " --strict-collection /src/.github/workflows/ci.yml") {
		t.Errorf("ran %s", last)
	}
}

func TestImagesArePinned(t *testing.T) {
	t.Parallel()
	if len(images) != 3 || images[Trivy] == "" || images[Gitleaks] == "" || images[Zizmor] == "" {
		t.Errorf("images = %v", images)
	}
}

func TestLeaksHaveTheirColumns(t *testing.T) {
	t.Parallel()
	const report = `[{"RuleID":"a","File":"/src/x.js","StartLine":2,"EndLine":2,"StartColumn":5,"EndColumn":9,"Secret":"` + secret + `"},{"RuleID":"a","File":"/src/y.js","StartLine":1,"EndLine":1}]`
	const skipped = `1:00AM ERR skipping %s: permission denied error="open: permission denied" path=/src/%s` + "\n"
	for name, tt := range map[string]struct{ message, problem string }{
		"all read":              {"", ""},
		"another file":          {fmt.Sprintf(skipped, "file", "z.js"), ""},
		"one of these":          {fmt.Sprintf(skipped, "file", "x.js"), "gitleaks could not read x.js"},
		"its folder":            {`1:00AM ERR skipping directory: permission denied error="x" path="/src/my data"` + "\n", "gitleaks could not read my data"},
		"a message of its kind": {"ERR " + secret + "\n", "gitleaks could not read all files; run it by hand to see why"},
	} {
		tools := &docker{reports: map[string]string{Gitleaks: report}, messages: map[string]string{Gitleaks: tt.message}}
		got, err := (&Scanner{Runner: tools}).Leaks(t.Context(), t.TempDir(), []string{"x.js", "my data/x.js"})
		if tt.problem != "" {
			if err == nil || err.Error() != tt.problem {
				t.Errorf("%s: error = %v", name, err)
			}
			continue
		}
		if err != nil || !slices.Equal(got, []Leak{{Rule: "a", File: "x.js", Line: 2, End: 2, From: 5, To: 9}}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if !strings.Contains(tools.ran[0], " --redact=100 ") {
			t.Errorf("the report would show the secrets: %s", tools.ran[0])
		}
	}
}
