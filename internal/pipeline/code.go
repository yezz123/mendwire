package pipeline

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	// codeSteps is how many runs of the agent a repair needs at least: one for a test
	// that shows the mistake, and one for the change.
	codeSteps = 2
	// maxChange is how much the files of a repair may hold together.
	maxChange = 32 << 20
)

// repairCode prepares repairs for the mistakes in the project's own code that
// triage calls real, the most severe first.
func (w *worker) repairCode(ctx context.Context, found bundle.Repository) ([]bundle.CodeRepair, error) {
	if !w.repairsCode() {
		return nil, nil
	}
	var made []bundle.CodeRepair
	for _, repair := range realMistakes(found, w.pipeline.Config.Threshold()) {
		err := w.repairMistake(ctx, found, &repair)
		if ctx.Err() != nil {
			return made, ctx.Err()
		}
		if err != nil {
			return made, err
		}
		made = append(made, repair)
	}
	return made, nil
}

func (w *worker) repairsCode() bool { return w.pipeline.Config.RepairsCode() && w.agentReady() }

// realMistakes returns one empty repair for each rule and file.
func realMistakes(found bundle.Repository, threshold model.Severity) []bundle.CodeRepair {
	var all []bundle.CodeRepair
	places := found.Weaknesses.InCode()
	slices.SortStableFunc(places, func(a, b model.Weakness) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), cmp.Compare(a.File, b.File), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Line, b.Line))
	})
	for _, place := range places {
		one := bundle.CodeRepair{Rule: place.Rule, File: place.File, Lines: []int{place.Line}}
		if place.Severity < threshold || len(one.Judgements(found.Judged)) == 0 {
			continue
		}
		index := slices.IndexFunc(all, func(r bundle.CodeRepair) bool { return r.Rule == one.Rule && r.File == one.File })
		if index < 0 {
			all = append(all, one)
		} else if !slices.Contains(all[index].Lines, place.Line) {
			all[index].Lines = append(all[index].Lines, place.Line)
		}
	}
	return all
}

// repairMistake fills in the repair, or why there is none.
func (w *worker) repairMistake(ctx context.Context, found bundle.Repository, repair *bundle.CodeRepair) error {
	path := filepath.Join(w.bundleDir, repair.PatchFor(w.repository.Name))
	if err := deleteFile(path); err != nil { // the folder can hold one of an earlier run
		return err
	}
	var open bool
	if repair.Skipped, open = w.waitsWithCode(ctx, found, *repair); repair.Skipped != "" {
		return nil
	}
	key := w.codeKey(*repair)
	err := w.tryRepair(ctx, found, repair, path)
	if ctx.Err() != nil {
		return errors.Join(ctx.Err(), deleteFile(path))
	}
	if !errors.Is(err, agent.ErrNoMoney) { // with more money, it can go on
		w.tried(key, repair.Agent) // an open pull request is found before this counts
	}
	if err != nil {
		w.pipeline.Log.Warn("the agent could not repair a mistake in the code", "repository", w.repository.Name, "rule", repair.Rule, "file", repair.File, "error", err)
		repair.Tests, repair.Output, repair.Skipped = nil, "", redact.Text(err.Error())
		return deleteFile(path)
	}
	w.pipeline.Memory.keepWorkaround(key)
	if err := w.keepRepair(key, *repair, path); err != nil {
		return err
	}
	repair.Patch = repair.PatchFor(w.repository.Name)
	if !open { // that one has its place already
		w.places--
	}
	return nil
}

func deleteFile(path string) error {
	if err := os.Remove(path); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// codeKey names a repair for the memory. One more place is a new reason to try.
func (w *worker) codeKey(repair bundle.CodeRepair) string {
	return fmt.Sprintf("%s code %s %d", w.repository.Name, proposal.CodeKey(repair), len(repair.Lines))
}

// waitsWithCode says why the agent does not work on a repair now, and whether a pull
// request for it is open.
func (w *worker) waitsWithCode(ctx context.Context, found bundle.Repository, repair bundle.CodeRepair) (reason string, open bool) {
	switch {
	case len(w.repository.Test) == 0:
		return "Mendwire has no test command for this repository, so nothing could check a repair", false
	case !found.Weaknesses.Followed():
		return "Opengrep could not follow all input from file to file, so it could not check a repair", false
	case len(bundle.Protected([]string{repair.File})) > 0:
		return "a person has to repair this, because Mendwire never changes this file", false
	}
	if w.pipeline.GitHub != nil {
		earlier, err := proposal.FindCode(ctx, w.pipeline.GitHub, w.repository.Name, repair)
		if err != nil { // the work would be paid for twice
			w.pipeline.Log.Warn("could not read pull requests, so the agent repairs nothing", "repository", w.repository.Name, "error", err)
			return "GitHub could not say whether there is a pull request already", false
		}
		if open = earlier.Open; open {
			w.places--
		}
		if earlier.Settled != "" {
			return earlier.Settled, open
		}
	}
	key := w.codeKey(repair)
	_, saved := w.pipeline.Memory.work(key, w.commit) // it is paid for
	switch {
	case w.pipeline.Memory.hasWorkaround(key) && w.isPublic(ctx):
		return "the agent wrote a repair less than 30 days ago", open
	case w.pipeline.Memory.gaveUp(key):
		return "the agent worked on this less than a week ago", open
	case !open && w.places <= 0:
		return "it waits for a later run, because limits.pull_requests is reached", open
	case !saved && w.agentRuns+codeSteps > w.pipeline.Config.Limits.AgentRuns:
		return "it waits for a later run, because limits.agent_runs is reached", open
	case !saved && w.agentRuns+codeSteps > w.mostRuns:
		return "it waits for a later run, because the plan of this run has no more money for it", open
	case !saved && !w.pays(codeSteps, false):
		return noMoney, open
	case !saved:
		if err := w.allow(ctx, steer.RepairCode, repair.File, codeSteps); err != nil {
			return err.Error(), open
		}
	}
	return "", open
}

// tryRepair lets the agent write a test and then the repair. It keeps both only
// when the test fails before and passes after, all other tests still pass, and
// Opengrep finds the mistake no more.
func (w *worker) tryRepair(ctx context.Context, found bundle.Repository, repair *bundle.CodeRepair, path string) error {
	tests, err := w.testBefore(ctx)
	if err != nil {
		return err
	}
	if tests.status != bundle.TestsPassed {
		return errors.New("the tests fail without any change, so they could not check a repair")
	}
	if holds, err := w.reuseRepair(ctx, found, repair, path); holds || err != nil {
		return err
	}
	title, _, _ := scanner.CodeRule(repair.Rule)
	notes, organization, private := w.facts(ctx)
	task := agent.MistakeTask{
		Repository: w.repository.Name, Dir: w.repo.Dir, Closed: w.closed, Rule: repair.Rule, Problem: title, File: repair.File,
		TestCommands: w.repository.Test, Notes: notes, Organization: organization, PrivateRepository: private,
	}
	for _, judgement := range repair.Judgements(found.Judged) {
		task.Places = append(task.Places, agent.MistakePlace{Line: judgement.Line, Reason: judgement.Reason, Proof: judgement.Proof})
	}
	record := &bundle.Agent{Model: w.pipeline.Config.Agent.Model}
	repair.Agent = record
	test := w.repo.Dir + "-test.patch" // not in the bundle, and gone with the checkout
	about, err := w.showMistake(ctx, task, repair, test)
	if err != nil {
		return err
	}
	task.Tests, task.Failure = repair.Tests, repair.Output
	reply, err := w.changeCode(ctx, task, found, repair, test, path)
	if err != nil {
		return err
	}
	record.Changed, record.Summary = true, strings.TrimSpace(reply+"\n"+about)
	return nil
}

// keepRepair saves a repair at once, as keep does with other work of the agent.
func (w *worker) keepRepair(key string, repair bundle.CodeRepair, path string) error {
	patch, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	w.pipeline.Memory.keepWork(key, work{Commit: w.commit, Patch: patch, Agent: *repair.Agent, Tests: repair.Tests, Output: repair.Output})
	w.pipeline.save()
	return nil
}

// reuseRepair takes over a repair from a run that was stopped, and reports whether
// it still holds. It is checked like new work.
func (w *worker) reuseRepair(ctx context.Context, found bundle.Repository, repair *bundle.CodeRepair, path string) (bool, error) {
	saved, known := w.pipeline.Memory.work(w.codeKey(*repair), w.commit)
	if !known {
		return false, nil
	}
	refused, err := w.applyRepair(ctx, found, *repair, saved, path)
	if err == nil && refused != "" {
		err = errors.New(refused)
	}
	if err != nil {
		w.pipeline.Log.Warn("a saved repair does not hold any more", "repository", w.repository.Name, "file", repair.File, "error", redact.Text(err.Error()))
		return false, ctx.Err()
	}
	record := saved.again()
	repair.Agent, repair.Tests, repair.Output = &record, saved.Tests, saved.Output
	return true, nil
}

// applyRepair makes a saved repair in a clean checkout, and says why it does not
// count.
func (w *worker) applyRepair(ctx context.Context, found bundle.Repository, repair bundle.CodeRepair, saved work, path string) (string, error) {
	if err := os.WriteFile(path, saved.Patch, 0o600); err != nil {
		return "", err
	}
	if err := w.repo.Reset(ctx); err != nil {
		return "", err
	}
	if err := w.repo.Apply(ctx, path); err != nil {
		return "", err
	}
	files, err := w.repo.Changed(ctx)
	if err != nil {
		return "", err
	}
	tests, changed := []string{}, []string{}
	for _, file := range files {
		if slices.Contains(saved.Tests, file) {
			tests = append(tests, file)
		} else {
			changed = append(changed, file)
		}
	}
	if len(tests) == 0 || len(tests) < len(saved.Tests) || len(changed) == 0 {
		return "a test or the change is missing", nil
	}
	if err := w.onlyTests(ctx, tests); err != nil {
		return "", err
	}
	return w.checkRepair(ctx, found, repair, nil, changed, path)
}

// showMistake lets the agent write a test that fails, and saves it as a patch. It
// returns the last message of the agent.
func (w *worker) showMistake(ctx context.Context, task agent.MistakeTask, repair *bundle.CodeRepair, path string) (string, error) {
	settings := w.pipeline.Config
	for tries := 0; tries < settings.Agent.Attempts && w.agentRuns < w.mostRuns-1; tries++ {
		if err := w.repo.Reset(ctx); err != nil {
			return "", err
		}
		reply, err := w.pipeline.Agent.ShowMistake(ctx, task)
		w.count(repair.Agent, reply, err)
		if err != nil {
			return "", err
		}
		files, err := w.repo.Changed(ctx)
		if err != nil {
			return "", err
		}
		if len(files) == 0 {
			return "", fmt.Errorf("the agent wrote no test that shows the mistake: %s", reply.Summary)
		}
		if err := w.onlyTests(ctx, files); err != nil {
			task.Refused = err.Error()
			continue
		}
		if err := w.repo.WritePatch(ctx, path); err != nil {
			return "", err
		}
		if err := w.repo.Commit(ctx, "Show a mistake"); err != nil {
			return "", err
		}
		run := w.test(ctx)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if run.status == bundle.TestsFailed {
			repair.Tests, repair.Output = files, run.output
			return reply.Summary, nil
		}
		task.Refused = "all tests pass with the new one, so it does not show the mistake, or the test commands do not run it"
	}
	return "", fmt.Errorf("no test shows the mistake: %s", task.Refused)
}

// onlyTests refuses everything but new files that have the name of a test.
func (w *worker) onlyTests(ctx context.Context, files []string) error {
	added, err := w.repo.Added(ctx)
	if err != nil {
		return err
	}
	wrong := slices.DeleteFunc(slices.Clone(files), func(file string) bool {
		return slices.Contains(added, file) && scanner.IsTest(file) && !offLimits(file)
	})
	if len(wrong) > 0 {
		return fmt.Errorf("only new files with the name of a test are allowed, and not %s", few(wrong))
	}
	return w.plainFiles(ctx)
}

// offLimits reports whether a repair of the code may not touch a file.
func offLimits(file string) bool {
	return len(bundle.Protected([]string{file})) > 0 || triage.Declares(file)
}

func few(files []string) string { return report.Shorten(strings.Join(files, ", "), 300) }

func (w *worker) plainFiles(ctx context.Context) error {
	special, err := w.repo.ModeChanges(ctx)
	if err == nil && len(special) > 0 {
		err = fmt.Errorf("links and programs are not allowed: %s", few(special))
	}
	return err
}

// changeCode lets the agent change the code until everything holds, and saves the
// change with the test as a patch. It returns the last message of the agent.
func (w *worker) changeCode(ctx context.Context, task agent.MistakeTask, found bundle.Repository, repair *bundle.CodeRepair, test, path string) (string, error) {
	settings := w.pipeline.Config
	for tries := 0; tries < settings.Agent.Attempts && w.agentRuns < w.mostRuns; tries++ {
		if err := w.repo.Reset(ctx); err != nil {
			return "", err
		}
		if err := w.repo.Apply(ctx, test); err != nil {
			return "", err
		}
		shown, _, err := w.repo.Contents(ctx, maxChange)
		if err != nil {
			return "", err
		}
		reply, err := w.pipeline.Agent.RepairMistake(ctx, task)
		w.count(repair.Agent, reply, err)
		if err != nil {
			return "", err
		}
		changed, err := w.repo.Changed(ctx)
		if err != nil {
			return "", err
		}
		changed = slices.DeleteFunc(changed, func(file string) bool { return slices.Contains(repair.Tests, file) })
		if len(changed) == 0 && w.onlyRepair(ctx, shown, nil) == nil {
			return "", fmt.Errorf("the agent found no safe repair: %s", reply.Summary)
		}
		if task.Refused, err = w.checkRepair(ctx, found, *repair, shown, changed, path); err != nil {
			return "", err
		}
		if task.Refused == "" {
			return reply.Summary, nil
		}
	}
	first, _, _ := strings.Cut(task.Refused, "\n")
	return "", fmt.Errorf("no change of the agent repaired the mistake: %s", cmp.Or(first, "no run of the agent was left"))
}

// checkRepair saves the change in the checkout with its test, and says why it does
// not count. Shown holds the new tests as they were before the change.
func (w *worker) checkRepair(ctx context.Context, found bundle.Repository, repair bundle.CodeRepair, shown map[string][]byte, changed []string, path string) (refused string, err error) {
	if err := w.onlyRepair(ctx, shown, changed); err != nil {
		return err.Error(), nil //nolint:nilerr // the agent hears why, and can try again
	}
	if err := w.repo.WritePatch(ctx, path); err != nil {
		return "", err
	}
	if err := bundle.CheckPatch(w.bundleDir, filepath.Base(path)); err != nil {
		return "", fmt.Errorf("the repair cannot be proposed: %w", err)
	}
	if err := w.repo.Commit(ctx, "Repair a mistake"); err != nil {
		return "", err
	}
	if refused, err := w.stillUnsafe(ctx, found, repair, changed); refused != "" || err != nil {
		return refused, err
	}
	run := w.test(ctx)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if run.status != bundle.TestsPassed {
		return "the tests fail with the change:\n" + run.output, nil
	}
	return "", nil
}

// onlyRepair refuses a change that could hide the mistake instead of repairing it:
// one to a test, or one in a file that Opengrep does not look at. Shown holds the
// new tests as they were before.
func (w *worker) onlyRepair(ctx context.Context, shown map[string][]byte, changed []string) error {
	contents, _, err := w.repo.Contents(ctx, maxChange)
	if err != nil {
		return err
	}
	for name, before := range shown {
		if after, there := contents[name]; !there || !bytes.Equal(before, after) {
			return fmt.Errorf("the test %s has to stay as it is", name)
		}
	}
	exclude := w.pipeline.Config.Reading(w.repository).Exclude
	var wrong []string
	for _, file := range changed {
		if offLimits(file) || scanner.LeavesOut(file) || glob.MatchAny(exclude, file) {
			wrong = append(wrong, file)
		}
	}
	if len(wrong) > 0 {
		return fmt.Errorf("a repair must not touch these files: %s", few(wrong))
	}
	return w.plainFiles(ctx)
}

// stillUnsafe looks at the changed project with Opengrep again, and says why the
// repair does not count. It is an error when Opengrep cannot tell.
func (w *worker) stillUnsafe(ctx context.Context, found bundle.Repository, repair bundle.CodeRepair, changed []string) (string, error) {
	if err := w.repo.DeleteIgnored(ctx); err != nil { // the first look did not see them either
		w.pipeline.Log.Warn("could not delete every ignored file", "repository", w.repository.Name, "error", err)
	}
	exclude := w.pipeline.Config.Reading(w.repository).Exclude
	now, err := w.pipeline.Scanner.Code(ctx, w.repo.Dir, exclude)
	if err != nil {
		return "", fmt.Errorf("nothing could check the repair: %w", err)
	}
	after := scanner.Weaknesses{Found: now}
	after.Exclude(exclude)
	before := found.Weaknesses.InCode()
	for _, accepted := range found.Weaknesses.Accepted {
		if accepted.Tool == scanner.Opengrep {
			before = append(before, accepted.Weakness)
		}
	}
	return compareCode(before, after, repair, changed), nil
}

// compareCode says why the code is not better than before. It counts, because the
// lines have moved.
func compareCode(before []model.Weakness, after scanner.Weaknesses, repair bundle.CodeRepair, changed []string) string {
	for _, one := range after.Found {
		if one.Rule == scanner.Unread && slices.Contains(changed, one.File) {
			return fmt.Sprintf("Opengrep cannot read %s completely after the change", one.File)
		}
	}
	count := func(all []model.Weakness, is func(model.Weakness) bool) (sum int) {
		for _, one := range all {
			if is(one) {
				sum++
			}
		}
		return sum
	}
	repaired := func(one model.Weakness) bool {
		return one.Rule == repair.Rule && one.File == repair.File && slices.Contains(repair.Lines, one.Line)
	}
	left := after.InCode()
	for _, scope := range []func(model.Weakness) bool{
		func(one model.Weakness) bool { return one.Rule == repair.Rule && one.File == repair.File },
		func(one model.Weakness) bool { return one.Rule == repair.Rule }, // it may have moved to another file
	} {
		if count(left, scope) > count(before, scope)-count(before, repaired) {
			return fmt.Sprintf("the rule %s still finds the mistake after the change", repair.Rule)
		}
	}
	for _, one := range left {
		same := func(other model.Weakness) bool { return other.Rule == one.Rule }
		if count(left, same) > count(before, same) {
			return fmt.Sprintf("the change brings in another mistake: %s, in %s:%d", one.Title, one.File, one.Line)
		}
	}
	return ""
}
