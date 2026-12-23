package source

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
)

// A report as Gitleaks 8.30.1 writes it with --redact=100. The second entry
// is one that Gitleaks failed to hide: the words "not hidden" stand for a
// secret, in every field that could hold one.
const gitleaksReport = `[
 {"RuleID":"generic-api-key","Description":"Detected a Generic API Key","StartLine":4,"EndLine":4,"StartColumn":2,"EndColumn":34,
  "Match":"REDACTED","Secret":"REDACTED","File":"/src/sub/settings.py","SymlinkFile":"","Commit":"","Entropy":4.78,"Author":"","Email":"",
  "Date":"","Message":"","Tags":[],"Fingerprint":"/src/sub/settings.py:generic-api-key:4"},
 {"RuleID":"aws-access-token","Description":"not hidden","StartLine":3,"EndLine":3,"StartColumn":23,"EndColumn":42,
  "Match":"key = not hidden","Secret":"not hidden","Line":"aws_key = not hidden","File":"/src/sub/settings.py","SymlinkFile":"","Commit":"",
  "Entropy":3.68,"Author":"","Email":"","Date":"","Message":"not hidden","Tags":["not hidden"],"Fingerprint":"/src/sub/settings.py:aws-access-token:3"}
]`

// A report as zizmor 1.33.1 writes it with --format json-v1, shortened. Rows
// count from 0. In the first finding the primary place comes second, and the
// last finding is one that a comment in the workflow accepts.
const zizmorReport = `[
 {"ident":"excessive-permissions","desc":"overly broad permissions","url":"https://docs.zizmor.sh/audits/#excessive-permissions",
  "determinations":{"confidence":"Medium","severity":"Medium","persona":"Regular"},
  "locations":[
   {"symbolic":{"key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}},"annotation":"this job","kind":"Related"},
    "concrete":{"location":{"start_point":{"row":2,"column":0}},"feature":"jobs: not shown"}},
   {"symbolic":{"key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}},"annotation":"default permissions used","kind":"Primary"},
    "concrete":{"location":{"start_point":{"row":9,"column":2}},"feature":"test: not shown"}}],
  "ignored":false},
 {"ident":"unpinned-uses","desc":"unpinned action reference","url":"https://docs.zizmor.sh/audits/#unpinned-uses",
  "determinations":{"confidence":"High","severity":"High","persona":"Regular"},
  "locations":[
   {"symbolic":{"key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}},"annotation":"not pinned","kind":"Primary"},
    "concrete":{"location":{"start_point":{"row":17,"column":8}},"feature":"uses: not shown"}}],
  "ignored":false},
 {"ident":"template-injection","desc":"code injection via template expansion","url":"javascript:alert(1)",
  "determinations":{"confidence":"Sure","severity":"Informational","persona":"Regular"},
  "locations":[
   {"symbolic":{"key":{"Local":{"verbatim_path":"/src/action.yml"}},"kind":"Primary"},"concrete":{"location":{"start_point":{"row":0,"column":0}}}}],
  "ignored":false},
 {"ident":"artipacked","desc":"credential persistence","url":"https://docs.zizmor.sh/audits/#artipacked",
  "determinations":{"confidence":"Low","severity":"Low","persona":"Regular"},
  "locations":[
   {"symbolic":{"key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}},"kind":"Primary"},"concrete":{"location":{"start_point":{"row":17,"column":8}}}}],
  "ignored":true}
]`

// exit is how a command ends with a code of its own.
type exit int

func (e exit) Error() string { return fmt.Sprintf("docker: exit status %d", int(e)) }
func (e exit) ExitCode() int { return int(e) }

// fakeTool stands in for docker. Its tool writes the report into the folder
// that is mounted at /out.
type fakeTool struct {
	missing bool
	// fails names the step that fails: version, inspect, pull or run.
	fails string
	// code is how a failing scan ends.
	code int
	// name and report are the file that the scan leaves, and prints is what it
	// prints.
	name, report, prints string
	// write replaces how the scan leaves its report.
	write func(out string) error

	mu  sync.Mutex
	got []string
}

func (f *fakeTool) Available(string) bool { return !f.missing }

func (f *fakeTool) Run(_ context.Context, command execx.Command) (string, error) {
	f.mu.Lock()
	f.got = append(f.got, command.String())
	f.mu.Unlock()
	step := command.Args[0]
	if step == "image" {
		step = "inspect"
	}
	if step == f.fails {
		return f.prints + "FATAL <!-- text that nobody here wrote -->", exit(max(f.code, 1))
	}
	if step != "run" {
		return "", nil
	}
	out := ""
	for _, arg := range command.Args {
		if folder, mounted := strings.CutSuffix(arg, ":/out"); mounted {
			out = folder
		}
	}
	if f.write != nil {
		return f.prints, f.write(out)
	}
	return f.prints, os.WriteFile(filepath.Join(out, f.name), []byte(f.report), 0o600)
}

func TestParseGitleaksKeepsOnlyThePlace(t *testing.T) {
	t.Parallel()
	got, err := ParseGitleaks([]byte(gitleaksReport))
	want := []model.Secret{
		{Rule: "aws-access-token", Path: "sub/settings.py", Line: 3},
		{Rule: "generic-api-key", Path: "sub/settings.py", Line: 4},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("secrets = %+v, error %v; want %+v", got, err, want)
	}
	if text := fmt.Sprintf("%+v", got); strings.Contains(text, "not hidden") {
		t.Errorf("a secret that Gitleaks did not hide was kept: %s", text)
	}

	for name, report := range map[string]string{
		"not JSON":            "<html>not hidden",
		"empty":               "",
		"an object":           `{"Secret":"not hidden"}`,
		"a line as text":      `[{"RuleID":"x","File":"/src/a","StartLine":"not hidden"}]`,
		"outside the project": `[{"RuleID":"x","File":"/etc/not hidden","StartLine":1}]`,
		"a path that climbs":  `[{"RuleID":"x","File":"/src/../not hidden","StartLine":1}]`,
		"a relative path":     `[{"RuleID":"x","File":"not hidden","StartLine":1}]`,
	} {
		if got, err := ParseGitleaks([]byte(report)); err == nil || got != nil || strings.Contains(err.Error(), "not hidden") {
			t.Errorf("%s: secrets = %v, error = %v; want an error that repeats nothing from the report", name, got, err)
		}
	}
	if got, err := ParseGitleaks([]byte("[]")); err != nil || len(got) != 0 {
		t.Errorf("a report without findings: %v, %v", got, err)
	}
	long, err := ParseGitleaks([]byte(`[{"RuleID":"` + strings.Repeat("r", 5000) + `","File":"/src/a","StartLine":-4}]`))
	if err != nil || len(long) != 1 || len(long[0].Rule) != maxRule || long[0].Line != 0 {
		t.Errorf("a rule with a long name: %+v, %v", long, err)
	}
}

func TestParseZizmor(t *testing.T) {
	t.Parallel()
	got, err := ParseZizmor([]byte(zizmorReport))
	want := []model.Workflow{
		{Rule: "unpinned-uses", Description: "unpinned action reference", Severity: model.SeverityHigh, Confidence: "high", URL: "https://docs.zizmor.sh/audits/#unpinned-uses", Path: ".github/workflows/ci.yml", Line: 18},
		{Rule: "excessive-permissions", Description: "overly broad permissions", Severity: model.SeverityMedium, Confidence: "medium", URL: "https://docs.zizmor.sh/audits/#excessive-permissions", Path: ".github/workflows/ci.yml", Line: 10},
		{Rule: "template-injection", Description: "code injection via template expansion", Severity: model.SeverityLow, Path: "action.yml", Line: 1},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("workflows = %+v, error %v; want %+v", got, err, want)
	}
	if text := fmt.Sprintf("%+v", got); strings.Contains(text, "not shown") {
		t.Errorf("lines of the workflow were kept: %s", text)
	}

	for name, report := range map[string]string{
		"not JSON":            "<html>",
		"empty":               "",
		"no place":            `[{"ident":"x","locations":[]}]`,
		"outside the project": `[{"ident":"x","locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"/etc/passwd"}},"kind":"Primary"}}]}]`,
		"another repository":  `[{"ident":"x","locations":[{"symbolic":{"key":{"Remote":{"slug":"a/b"}},"kind":"Primary"}}]}]`,
	} {
		if got, err := ParseZizmor([]byte(report)); err == nil || got != nil {
			t.Errorf("%s: workflows = %v, error = %v; want an error", name, got, err)
		}
	}
	unrated, err := ParseZizmor([]byte(`[{"ident":"x","determinations":{"severity":"Dire"},"locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"/src/a.yml"}}},"concrete":{"location":{"start_point":{"row":-7}}}}]}]`))
	if err != nil || len(unrated) != 1 || unrated[0].Severity != model.SeverityUnknown || unrated[0].Line != 0 {
		t.Errorf("a level that is not known must stay unknown, never harmless: %+v, %v", unrated, err)
	}
}

func TestGitleaksRunsLockedDownAndNeverLogsWhatItPrints(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	docker := &fakeTool{fails: "inspect", name: gitleaksReportName, report: gitleaksReport, prints: "found: not hidden\n"}
	gitleaks := &Gitleaks{Runner: docker, Image: config.DefaultGitleaksImage, Log: slog.New(slog.NewTextHandler(&log, nil))}
	project := t.TempDir()
	found, err := gitleaks.Inspect(t.Context(), project)
	if err != nil || len(found.Secrets) != 2 || len(found.Workflows) != 0 || gitleaks.Name() != "gitleaks" {
		t.Fatalf("found %+v from %s, error %v; want the 2 secrets of the report", found, gitleaks.Name(), err)
	}
	if _, err := gitleaks.Inspect(t.Context(), project); err != nil {
		t.Fatal(err)
	}
	if len(docker.got) != 5 {
		t.Fatalf("docker ran:\n%s\nwant one check of Docker, one pull and two scans", strings.Join(docker.got, "\n"))
	}
	out := strings.TrimSuffix(strings.Fields(strings.SplitAfter(docker.got[3], project+":/src:ro -v ")[1])[0], ":/out")
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) || strings.HasPrefix(out, project) {
		t.Errorf("the report folder %q must be outside the project and gone afterwards: %v", out, err)
	}
	image := config.DefaultGitleaksImage
	want := []string{
		"docker version --format {{.Server.Version}}",
		"docker image inspect --format {{.Id}} " + image,
		"docker pull --quiet " + image,
		fmt.Sprintf("docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp --user %d:%d --network none -v %s:/src:ro -v %s:/out %s "+
			"dir /src --redact=100 --no-banner --no-color --exit-code 0 --report-format json --report-path /out/gitleaks.json", os.Getuid(), os.Getgid(), project, out, image),
	}
	if !slices.Equal(docker.got[:4], want) {
		t.Errorf("docker ran:\n%s\nwant:\n%s", strings.Join(docker.got[:4], "\n"), strings.Join(want, "\n"))
	}

	docker = &fakeTool{fails: "run", prints: "found: not hidden\n"}
	gitleaks = &Gitleaks{Runner: docker, Image: image, Log: slog.New(slog.NewTextHandler(&log, nil))}
	if _, err := gitleaks.Inspect(t.Context(), project); err == nil || err.Error() != "the scan failed (docker: exit status 1)" {
		t.Errorf("error = %v", err)
	}
	if text := log.String(); strings.Contains(text, "not hidden") || !strings.Contains(text, "Gitleaks: the scan failed") {
		t.Errorf("the log must name the failure and repeat nothing that Gitleaks printed:\n%s", text)
	}
}

func TestZizmorRunsLockedDown(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	docker := &fakeTool{name: zizmorReportName, report: zizmorReport}
	zizmor := &Zizmor{Runner: docker, Image: config.DefaultZizmorImage, Log: slog.New(slog.NewTextHandler(&log, nil))}
	project := t.TempDir()
	found, err := zizmor.Inspect(t.Context(), project)
	if err != nil || len(found.Workflows) != 3 || len(found.Secrets) != 0 || zizmor.Name() != "zizmor" {
		t.Fatalf("found %+v from %s, error %v; want the 3 findings of the report", found, zizmor.Name(), err)
	}
	locked := fmt.Sprintf("docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp --user %d:%d --network none --entrypoint /bin/sh -v %s:/src:ro -v ", os.Getuid(), os.Getgid(), project)
	script := ":/out " + config.DefaultZizmorImage + " -c exec zizmor --offline --no-progress --no-exit-codes --format json-v1 /src > /out/zizmor.json"
	if len(docker.got) != 3 || !strings.HasPrefix(docker.got[2], locked) || !strings.HasSuffix(docker.got[2], script) {
		t.Errorf("docker ran:\n%s\nwant a scan that starts with\n%s\nand ends with\n%s", strings.Join(docker.got, "\n"), locked, script)
	}

	// zizmor ends with 3 when the project has nothing for it to read.
	docker = &fakeTool{fails: "run", code: zizmorNoInputs}
	zizmor = &Zizmor{Runner: docker, Image: config.DefaultZizmorImage, Log: slog.New(slog.NewTextHandler(&log, nil))}
	found, err = zizmor.Inspect(t.Context(), project)
	if err != nil || len(found.Workflows) != 0 || log.Len() != 0 {
		t.Errorf("a project without workflows: found %+v, error %v, log %q; want nothing, and no failure", found, err, log.String())
	}
	docker = &fakeTool{fails: "run", prints: "error in: password: not hidden\n"}
	zizmor = &Zizmor{Runner: docker, Image: config.DefaultZizmorImage, Log: slog.New(slog.NewTextHandler(&log, nil))}
	if _, err := zizmor.Inspect(t.Context(), project); err == nil || err.Error() != "the scan failed (docker: exit status 1)" {
		t.Errorf("error = %v", err)
	}
	if text := log.String(); strings.Contains(text, "not hidden") || !strings.Contains(text, "zizmor: the scan failed") {
		t.Errorf("the log must name the failure and repeat nothing that zizmor printed:\n%s", text)
	}
	// A plain error says nothing about how zizmor ended, so it is a failure.
	zizmor = &Zizmor{Image: config.DefaultZizmorImage, Runner: runnerFunc(func(_ context.Context, command execx.Command) (string, error) {
		if command.Args[0] == "run" {
			return "", errors.New("docker: timed out after 10m0s")
		}
		return "", nil
	})}
	if _, err := zizmor.Inspect(t.Context(), project); err == nil || !strings.Contains(err.Error(), "the scan failed (docker: timed out") {
		t.Errorf("error = %v, want the failed scan", err)
	}
}

func TestInspectorsNeverPassAFailureForNothingFound(t *testing.T) {
	t.Parallel()
	link := func(out string) error { return os.Symlink("/etc/hosts", filepath.Join(out, zizmorReportName)) }
	tests := []struct {
		name   string
		docker *fakeTool
		image  string
		want   string
	}{
		{"no docker", &fakeTool{missing: true}, "", "docker is not installed, and zizmor only runs in a container"},
		{"docker is stopped", &fakeTool{fails: "version"}, "", "Docker does not answer; is it running? (docker: exit status 1)"},
		{"scan fails", &fakeTool{fails: "run"}, "", "the scan failed (docker: exit status 1)"},
		{"wrong arguments", &fakeTool{fails: "run", code: 2}, "", "the scan failed (docker: exit status 2)"},
		{"no report", &fakeTool{write: func(string) error { return nil }}, "", "wrote no report"},
		{"report is a link", &fakeTool{write: link}, "", "not a plain file"},
		{"report is too large", &fakeTool{name: zizmorReportName, report: strings.Repeat(" ", MaxReportSize+1)}, "", "larger than 64 MB"},
		{"report is not JSON", &fakeTool{name: zizmorReportName, report: "<html>"}, "", "not the JSON that zizmor writes"},
		{"report is empty", &fakeTool{name: zizmorReportName}, "", "not the JSON that zizmor writes"},
		{"image without a digest", &fakeTool{}, "ghcr.io/zizmorcore/zizmor:1.33.1", "has no @sha256: digest"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			zizmor := &Zizmor{Runner: tt.docker, Image: config.DefaultZizmorImage}
			if tt.image != "" {
				zizmor.Image = tt.image
			}
			found, err := zizmor.Inspect(t.Context(), t.TempDir())
			if err == nil || found.Workflows != nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("found = %v, error = %v; want an error with %q", found, err, tt.want)
			}
			if strings.Contains(err.Error(), "nobody here wrote") {
				t.Errorf("the error repeats what the tool printed: %v", err)
			}
		})
	}

	// Gitleaks without its image: the pull fails once, and every scan says so.
	docker := &fakeTool{fails: "inspect"}
	pulls := 0
	gitleaks := &Gitleaks{Image: config.DefaultGitleaksImage, Runner: runnerFunc(func(ctx context.Context, command execx.Command) (string, error) {
		if command.Args[0] == "pull" {
			pulls++
			return "denied", exit(1)
		}
		return docker.Run(ctx, command)
	})}
	for range 3 {
		if _, err := gitleaks.Inspect(t.Context(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "could not pull the image "+config.DefaultGitleaksImage) {
			t.Errorf("error = %v; every scan must report the failed pull", err)
		}
	}
	if pulls != 1 {
		t.Errorf("%d pulls, want 1", pulls)
	}
}

func FuzzParseGitleaks(f *testing.F) {
	f.Add([]byte(gitleaksReport))
	f.Add([]byte(`[{"RuleID":"x","File":"/src/../a","StartLine":1}]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		secrets, err := ParseGitleaks(data)
		if err != nil && secrets != nil {
			t.Errorf("secrets together with the error %v", err)
		}
		for _, secret := range secrets {
			if secret.Path == "" || strings.HasPrefix(secret.Path, "/") || strings.HasPrefix(secret.Path, "../") || secret.Line < 0 || len([]rune(secret.Rule)) > maxRule {
				t.Errorf("secret = %+v", secret)
			}
		}
	})
}

func FuzzParseZizmor(f *testing.F) {
	f.Add([]byte(zizmorReport))
	f.Add([]byte(`[{"ident":"x","locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"/src/a.yml"}}},"concrete":{"location":{"start_point":{"row":9223372036854775807}}}}]}]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		workflows, err := ParseZizmor(data)
		if err != nil && workflows != nil {
			t.Errorf("workflows together with the error %v", err)
		}
		for _, workflow := range workflows {
			if workflow.Path == "" || strings.HasPrefix(workflow.Path, "/") || strings.HasPrefix(workflow.Path, "../") || workflow.Line < 0 ||
				workflow.URL != "" && !strings.HasPrefix(workflow.URL, "https://") {
				t.Errorf("workflow = %+v", workflow)
			}
		}
	})
}
