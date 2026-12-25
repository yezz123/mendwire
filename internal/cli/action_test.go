package cli

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
)

// actionRun is what one use of action.yml left behind.
type actionRun struct {
	code         int
	outputs      map[string]string
	log, summary string
}

// useAction runs the action like GitHub does: every input is there, with its
// default from action.yml.
func useAction(t *testing.T, with map[string]string) actionRun {
	t.Helper()
	return useActionFor(t, nil, with)
}

// useActionFor runs the action with the variables that an event sets.
func useActionFor(t *testing.T, event, with map[string]string) actionRun {
	t.Helper()
	return useActionWith(t, localTools{}, event, with)
}

func useActionWith(t *testing.T, tools execx.Runner, event, with map[string]string) actionRun {
	t.Helper()
	inputs := map[string]string{}
	for name, input := range actionFile(t, "../../action.yml").Inputs {
		inputs[name] = input.Default
	}
	inputs["github-token"] = ""
	maps.Copy(inputs, with)
	encoded, err := json.Marshal(inputs)
	if err != nil {
		t.Fatal(err)
	}
	temp := t.TempDir()
	variables := map[string]string{
		"INPUTS": string(encoded), "RUNNER_TEMP": temp,
		"GITHUB_OUTPUT": filepath.Join(temp, "output"), "GITHUB_STEP_SUMMARY": filepath.Join(temp, "summary"),
	}
	maps.Copy(variables, event)
	app := newApp(t)
	app.Getenv, app.Runner = environment(variables), tools

	run := actionRun{code: app.Run(t.Context(), []string{"action"}), outputs: map[string]string{}, log: app.stdout.String() + app.stderr.String()}
	for line := range strings.Lines(read(t, variables["GITHUB_OUTPUT"])) {
		name, value, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		run.outputs[name] = value
	}
	run.summary = read(t, variables["GITHUB_STEP_SUMMARY"])
	return run
}

func TestAction(t *testing.T) {
	t.Parallel()
	vulnerable := map[string]string{"package-lock.json": lockfile("1.0.0")}
	harmless := map[string]string{"package-lock.json": lockfile("1.0.0"), "mendwire.yml": "version: 1\nfail_on: critical\nsources: {kev: false}\n"}
	broken := map[string]string{"package-lock.json": "{"}
	for name, tt := range map[string]struct {
		files map[string]string
		with  map[string]string
		code  int
		want  map[string]string // outputs, "" for one that must be missing
		log   string
	}{
		"clean": {
			files: map[string]string{"package-lock.json": lockfile("1.0.1")},
			want:  map[string]string{"result": "passed", "findings": "0", "failing": "0", "high": "0"},
			log:   "No known vulnerabilities",
		},
		"vulnerable": {
			files: vulnerable,
			code:  ExitFindings,
			want:  map[string]string{"result": "failed", "findings": "1", "failing": "1", "exploited": "1", "critical": "0", "high": "1", "medium": "0", "low": "0", "unknown": "0"},
			log:   "::error title=Mendwire::Found 1 vulnerability in 1 component in 1 file: 1 high. 1 of them counts against",
		},
		"found, but nothing counts": {
			files: harmless,
			want:  map[string]string{"result": "passed", "findings": "1", "failing": "0", "exploited": "0", "high": "1"},
		},
		"an input wins over the configuration": {
			files: harmless,
			with:  map[string]string{"fail-on": "HIGH"},
			code:  ExitFindings,
			want:  map[string]string{"result": "failed", "failing": "1"},
		},
		"incomplete": {
			files: broken,
			code:  ExitError,
			want:  map[string]string{"result": "error", "findings": "0"},
			log:   "::error title=Mendwire::the check is incomplete: package-lock.json",
		},
		"incomplete in many places": {
			files: map[string]string{"a/package-lock.json": "{", "b/package-lock.json": "{", "c/package-lock.json": "{", "d/package-lock.json": "{", "e/package-lock.json": "{"},
			code:  ExitError,
			want:  map[string]string{"result": "error"},
			log:   "; and 2 more, which are in the report\n",
		},
		"incomplete, but allowed": {
			files: broken,
			with:  map[string]string{"allow-partial": "true"},
			want:  map[string]string{"result": "passed"},
			log:   "::warning title=Mendwire::the check is incomplete: package-lock.json",
		},
		"incomplete, but allowed, and vulnerable": {
			files: map[string]string{"a/package-lock.json": "{", "b/package-lock.json": lockfile("1.0.0")},
			with:  map[string]string{"allow-partial": "true"},
			code:  ExitFindings,
			want:  map[string]string{"result": "failed", "findings": "1"},
			log:   "::warning title=Mendwire::the check is incomplete: a/package-lock.json",
		},
		"nothing to check": {
			want: map[string]string{"result": "passed", "findings": "0"},
			log:  "::warning title=Mendwire::Nothing to check: no supported",
		},
		"no exact version": {
			files: map[string]string{"Dockerfile": "FROM node:26\n"},
			want:  map[string]string{"result": "passed", "findings": "0"},
			log:   "::warning title=Mendwire::Nothing was checked in 1 file.",
		},
		"two things to check": {
			with: map[string]string{"rootfs": t.TempDir()},
			code: ExitError,
			want: map[string]string{"result": "error"},
			log:  "use either directory or rootfs, not both",
		},
		"no such folder": {
			with: map[string]string{"directory": "missing"},
			code: ExitError,
			want: map[string]string{"result": "error", "findings": "", "json-file": ""},
			log:  "missing",
		},
		"wrong severity": {
			with: map[string]string{"fail-on": "severe"},
			code: ExitError,
			want: map[string]string{"result": "error"},
			log:  "use low, medium, high or critical",
		},
		"neither true nor false": {
			with: map[string]string{"allow-partial": "yes"},
			code: ExitError,
			want: map[string]string{"result": "error"},
			log:  `the input allow-partial is "yes": use true or false`,
		},
		"path with a line break": { // as from "json-file: |" in YAML
			files: vulnerable,
			with:  map[string]string{"json-file": "report.json\n"},
			code:  ExitError,
			want:  map[string]string{"result": "error"},
			log:   "::error title=Mendwire::sarif-file, json-file and markdown-file take a path without a line break",
		},
		"one path for two reports": {
			files: vulnerable,
			with:  map[string]string{"json-file": "out/report", "markdown-file": "./out/report"},
			code:  ExitError,
			want:  map[string]string{"result": "error"},
			log:   "two reports have the path out/report, so only one would be left",
		},
		"misspelled input": {
			with: map[string]string{"fail_on": "low"},
			code: ExitError,
			want: map[string]string{"result": "error"},
			log:  "fail_on",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			with := map[string]string{"directory": project(t, tt.files)}
			maps.Copy(with, tt.with)
			got := useAction(t, with)
			if got.code != tt.code || !strings.Contains(got.log, tt.log) {
				t.Errorf("exit %d, want %d with %q in:\n%s", got.code, tt.code, tt.log, got.log)
			}
			for output, want := range tt.want {
				if got.outputs[output] != want {
					t.Errorf("output %s = %q, want %q", output, got.outputs[output], want)
				}
			}
			if got.outputs["version"] == "" {
				t.Error("no version")
			}
			if strings.Count(got.log, "::warning ") > 1 {
				t.Errorf("one warning is enough:\n%s", got.log)
			}
		})
	}
}

func TestActionIgnoresWhatHasNoFix(t *testing.T) {
	t.Parallel()
	// The configuration leaves such a vulnerability out, and the input decides again.
	files := map[string]string{"package-lock.json": lockfile("1.0.0"), "mendwire.yml": "version: 1\nignore_unfixed: true\n"}
	for value, want := range map[string]string{"": "true", "true": "true", "TRUE": "true", "false": "false", "False": "false"} {
		settings, err := actionInputs{Directory: project(t, files), IgnoreUnfixed: value}.settings()
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := checkConfig(settings.checkOptions)
		if err != nil || (want == "true") != cfg.IgnoreUnfixed {
			t.Errorf("ignore-unfixed %q: %v, %v", value, cfg.IgnoreUnfixed, err)
		}
	}
}

func TestActionCountsWhatAttackersUseWithoutAFix(t *testing.T) {
	t.Parallel()
	found := model.Finding{Advisory: model.Advisory{ID: "CVE-2026-1", Exploited: &model.Exploited{}}}
	if got := counts(report.Report{Findings: []model.Finding{found}}); !slices.Contains(got, output{"exploited", "1"}) {
		t.Errorf("outputs = %v", got)
	}
}

func TestActionChecksTheFilesOfAnImage(t *testing.T) {
	t.Parallel()
	root := project(t, map[string]string{"app/node_modules/left-pad/package.json": `{"name":"left-pad","version":"1.0.0"}`})
	got := useAction(t, map[string]string{"rootfs": root})
	if got.outputs["result"] != "failed" || got.outputs["high"] != "1" || !strings.Contains(got.summary, "container filesystem") {
		t.Errorf("outputs = %v\n%s\n%s", got.outputs, got.log, got.summary)
	}
}

func TestActionReadsFilesFromAnotherFolder(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0")})
	elsewhere := project(t, map[string]string{
		"trivy.json":  trivyReport,
		"central.yml": "version: 1\nignore:\n  - id: GHSA-1\n    reason: not reachable\n",
	})
	got := useAction(t, map[string]string{
		"directory": dir, "trivy-report": filepath.Join(elsewhere, "trivy.json"), "config": filepath.Join(elsewhere, "central.yml"),
	})
	if got.outputs["result"] != "passed" || got.outputs["findings"] != "1" || got.outputs["low"] != "1" || !strings.Contains(got.log, "right-pad") {
		t.Errorf("only what Trivy found must be left: %v\n%s", got.outputs, got.log)
	}
}

func TestActionWritesReports(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0")})
	chosen := filepath.Join(t.TempDir(), "new folder", "mendwire.sarif")
	got := useAction(t, map[string]string{"directory": dir, "sarif-file": chosen})
	if got.outputs["sarif-file"] != chosen {
		t.Errorf("sarif-file = %q", got.outputs["sarif-file"])
	}
	for output, text := range map[string]string{"sarif-file": `"version": "2.1.0"`, "json-file": `"failing": 1`, "markdown-file": "left-pad"} {
		if report := read(t, got.outputs[output]); !strings.Contains(report, text) {
			t.Errorf("%s has no %s:\n%s", output, text, report)
		}
	}
	if got.summary != read(t, got.outputs["markdown-file"]) {
		t.Errorf("summary = %q", got.summary)
	}
	if got := useAction(t, map[string]string{"directory": dir, "summary": "false"}); got.summary != "" {
		t.Errorf("summary = %q, although it is off", got.summary)
	}
}

// Code scanning needs paths from the top of the repository. Without git,
// actions/checkout only downloads the files.
func TestActionNamesPathsFromTheTop(t *testing.T) {
	t.Parallel()
	for _, git := range []bool{true, false} {
		workspace := project(t, map[string]string{"services/web/package-lock.json": lockfile("1.0.0")})
		if git {
			writeFiles(t, workspace, map[string]string{".git/HEAD": "ref: refs/heads/main\n"})
		}
		got := useActionFor(t, map[string]string{"GITHUB_WORKSPACE": workspace}, map[string]string{"directory": filepath.Join(workspace, "services", "web")})
		if report := read(t, got.outputs["sarif-file"]); !strings.Contains(report, `"uri": "services/web/package-lock.json"`) {
			t.Errorf("with .git %v:\n%s", git, report)
		}
	}
}

func TestActionReportsOnlyWhatAChangeAdds(t *testing.T) {
	t.Parallel()
	origin := t.TempDir()
	git := func(dir string, args ...string) string {
		t.Helper()
		return gittest.Git(t, dir, append([]string{"-c", "protocol.file.allow=always"}, args...)...) // for the submodule
	}
	commit := func(files map[string]string) {
		t.Helper()
		writeFiles(t, origin, files)
		gittest.Commit(t, origin)
	}
	git(origin, "init", "--quiet", "--initial-branch", "main")
	commit(map[string]string{"old/package-lock.json": lockfile("1.0.0")})
	module := repository(t, map[string]string{"package-lock.json": lockfile("1.0.0")})
	git(origin, "submodule", "--quiet", "add", "file://"+filepath.ToSlash(module)+"/acme/web.git", "module")
	commit(nil)
	git(origin, "switch", "--quiet", "--create", "change")
	commit(map[string]string{"new/package-lock.json": lockfile("1.0.0"), "old/notes": "text"})
	git(origin, "switch", "--quiet", "main")
	commit(map[string]string{"other": "text"})
	git(origin, "switch", "--quiet", "--create", "current", "change")
	git(origin, "merge", "--quiet", "--no-ff", "--message", "bring the change up to date", "main")
	git(origin, "switch", "--quiet", "main")
	git(origin, "merge", "--quiet", "--no-ff", "--message", "merge", "current")
	tested := git(origin, "rev-parse", "HEAD")
	clone := func(depth string, args ...string) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "clone")
		git(origin, slices.Concat([]string{"clone", "--quiet", "--depth", depth}, args, []string{"file://" + filepath.ToSlash(origin), dir})...)
		return dir
	}
	merged, withModule := clone("2"), clone("2", "--recurse-submodules")
	event := func(ref, base string) map[string]string {
		return map[string]string{"GITHUB_REF": ref, "GITHUB_SHA": tested, "MERGE_QUEUE_BASE": base}
	}
	pull := event("refs/pull/7/merge", "")
	queue := event("refs/heads/gh-readonly-queue/main/pr-7", git(origin, "rev-parse", "HEAD^1"))

	for name, tt := range map[string]struct {
		event  map[string]string
		dir    string
		result string
		log    string
	}{
		"the change is in another folder": {pull, filepath.Join(merged, "old"), "passed", "1 vulnerability in the baseline too"},
		"the change adds the folder":      {pull, filepath.Join(merged, "new"), "failed", "Found 1 vulnerability"},
		"the whole project had it":        {pull, merged, "passed", "2 vulnerabilities in the baseline too"},
		"in a merge queue":                {queue, filepath.Join(merged, "old"), "passed", "1 vulnerability in the baseline too"},
		"a merge queue adds the folder":   {queue, filepath.Join(merged, "new"), "failed", "Found 1 vulnerability"},
		// Also after a pull request was merged, where the commit before can have a part of it.
		"a submodule":          {pull, filepath.Join(withModule, "module"), "failed", "::notice title=Mendwire::only-new has no effect in a git submodule"},
		"a project with one":   {pull, withModule, "passed", "3 vulnerabilities in the baseline too"},
		"another event":        {event("refs/heads/main", ""), filepath.Join(merged, "old"), "failed", "::notice title=Mendwire::only-new has no effect here"},
		"too little history":   {pull, clone("1"), "error", "set fetch-depth: 2 in actions/checkout"},
		"not the merged state": {pull, clone("2", "--branch", "change"), "error", "leave ref out of actions/checkout"},
		// Its last commit is a merge too, but the commit before that has the vulnerability already.
		"a change that merged main": {pull, filepath.Join(clone("2", "--branch", "current"), "new"), "error", "leave ref out of actions/checkout"},
		"no repository":             {pull, t.TempDir(), "error", "not a git repository"},
		"no such folder":            {pull, filepath.Join(merged, "misspelled"), "error", "misspelled: "},
	} {
		t.Run(name, func(t *testing.T) {
			got := useActionFor(t, tt.event, map[string]string{"directory": tt.dir, "only-new": "true"})
			if got.outputs["result"] != tt.result || !strings.Contains(got.log, tt.log) {
				t.Errorf("result = %q, want %q with %q in:\n%s", got.outputs["result"], tt.result, tt.log, got.log)
			}
		})
	}
	report := filepath.Join(project(t, map[string]string{"trivy.json": trivyReport}), "trivy.json")
	if got := useActionFor(t, pull, map[string]string{"directory": filepath.Join(merged, "old"), "only-new": "true", "trivy-report": report}); got.outputs["findings"] != "1" || got.outputs["low"] != "1" {
		t.Errorf("only right-pad is new, because nothing else says that the older version had it: %v\n%s", got.outputs, got.log)
	}
	if got := useActionFor(t, pull, map[string]string{"rootfs": merged, "only-new": "true"}); !strings.Contains(got.log, "does not work with rootfs") {
		t.Error(got.log)
	}
	if left := git(merged, "worktree", "list"); strings.Contains(left, "\n") {
		t.Errorf("the older version was not deleted:\n%s", left)
	}
}

type actionYAML struct {
	Inputs map[string]struct {
		Description string `yaml:"description"`
		Default     string `yaml:"default"`
	} `yaml:"inputs"`
	Outputs map[string]struct {
		Description string `yaml:"description"`
		Value       string `yaml:"value"`
	} `yaml:"outputs"`
	Runs struct {
		Steps []struct {
			ID  string            `yaml:"id"`
			Env map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"runs"`
}

func actionFile(t *testing.T, path string) actionYAML {
	t.Helper()
	var file actionYAML
	if err := yaml.Unmarshal([]byte(read(t, path)), &file); err != nil {
		t.Fatal(err)
	}
	return file
}

// action.yml, the code and the documentation name the same inputs and outputs.
func TestActionFileMatchesTheCode(t *testing.T) {
	t.Parallel()
	file := actionFile(t, "../../action.yml")
	var known []string
	for _, field := range reflect.VisibleFields(reflect.TypeFor[actionInputs]()) {
		known = append(known, field.Tag.Get("json"))
	}
	if declared := slices.Sorted(maps.Keys(file.Inputs)); !slices.Equal(declared, slices.Sorted(slices.Values(known))) {
		t.Errorf("inputs in action.yml = %q\ninputs in the code = %q", declared, known)
	}
	got := useAction(t, map[string]string{"directory": project(t, nil)})
	if declared, written := slices.Sorted(maps.Keys(file.Outputs)), slices.Sorted(maps.Keys(got.outputs)); !slices.Equal(declared, written) {
		t.Errorf("outputs in action.yml = %q\noutputs in the code = %q", declared, written)
	}
	for name, output := range file.Outputs {
		want := "${{ steps.check.outputs." + name + " }}"
		if name == "result" { // must not be empty when Mendwire could not even start
			want = "${{ steps.check.outputs.result || 'error' }}"
		}
		if output.Value != want {
			t.Errorf("output %s = %s, want %s", name, output.Value, want)
		}
	}
	// What the command reads, apart from the variables that GitHub sets.
	last := file.Runs.Steps[len(file.Runs.Steps)-1]
	if want := map[string]string{
		"INPUTS": "${{ toJSON(inputs) }}", "GITHUB_TOKEN": "${{ inputs.github-token }}", "GH_TOKEN": "", "MERGE_QUEUE_BASE": "${{ github.event.merge_group.base_sha }}",
	}; last.ID != "check" || !maps.Equal(last.Env, want) {
		t.Errorf("the step %q gets %q, want %q", last.ID, last.Env, want)
	}

	page := read(t, "../../docs/action.md")
	for _, name := range slices.Concat(slices.Collect(maps.Keys(file.Inputs)), slices.Collect(maps.Keys(file.Outputs))) {
		if !strings.Contains(page, "`"+name+"`") {
			t.Errorf("docs/action.md does not explain %s", name)
		}
	}
}
