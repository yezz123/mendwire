package eval

import (
	"cmp"
	"context"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

// memorySlots runs team-memory in two folds, and returns the graded slot and
// the warm-up slot, team-memory-cold. Fold 1 warms a new memory up on half A
// and then asks about half B with it. Fold 2 does the reverse with another new
// memory. So no answer is graded with a memory that was warmed up on its
// package. Graded questions whose lead saw nothing that the warm-up had kept
// could not run, and the slot is incomplete. It did not run when its team never
// started, or when no graded lead saw such a fact.
func (s *run) memorySlots(ctx context.Context, t *target, c *checkout, modelName string, a arm, repeat int) []grade.Slot {
	first, second := halves(t.questions)
	var warm, cold part
	for _, fold := range [][2][]grade.Question{{first, second}, {second, first}} {
		up, graded := s.fold(ctx, t, c, modelName, a, fold[0], fold[1])
		cold.add(up)
		warm.add(graded)
	}
	warmSlot := newSlot(modelName, armTeamMemory, repeat, t.questions, warm)
	coldSlot := newSlot(modelName, grade.ArmColdMemory, repeat, t.questions, cold)
	if cold.reached && noTeam(cold.runs) {
		void(&coldSlot, grade.ReasonNoTeam)
	}
	switch {
	case warm.reached && noTeam(warm.runs):
		void(&warmSlot, grade.ReasonNoTeam)
	case warm.missed && !warm.seen:
		notRun(&warmSlot, grade.ReasonNothingRemembered)
	}
	return []grade.Slot{warmSlot, coldSlot}
}

// fold warms a new memory up on one half, and then asks about the other half
// with it. The real questions of the graded half, and each of its made groups,
// count only when their leads saw something that was kept before.
//
// A patch changes what is true, so a made group never shares a memory. What it
// keeps reaches no other question. In the warm-up, its memory is new and empty.
// In the graded half, it is a copy of the shared one as the real questions of
// the warm-up left it, before those of the graded half add to it.
func (s *run) fold(ctx context.Context, t *target, c *checkout, modelName string, a arm, warmUp, graded []grade.Question) (up, then part) {
	shared, err := s.newMemory("")
	if err != nil {
		return unasked(warmUp, grade.CouldNotRun, grade.ReasonAgentFailed), unasked(graded, grade.CouldNotRun, grade.ReasonAgentFailed)
	}
	defer os.RemoveAll(shared)
	plain, made := split(warmUp)
	warm := s.askAll(ctx, t, c, modelName, a, plain, shared)
	up.add(warm)
	for _, group := range made {
		up.add(s.askApart(ctx, t, c, modelName, a, group, ""))
	}

	warmed, err := s.newMemory(shared)
	if err != nil {
		return up, unasked(graded, grade.CouldNotRun, grade.ReasonAgentFailed)
	}
	defer os.RemoveAll(warmed)
	plain, made = split(graded)
	then = s.askAll(ctx, t, c, modelName, a, plain, shared)
	then.remembers(reminded(warm.runs, then.runs), grade.ReasonNothingRemembered)
	for _, group := range made {
		p := s.askApart(ctx, t, c, modelName, a, group, warmed)
		p.remembers(remindedApart(warm.runs, p.runs), grade.ReasonNothingRemembered)
		then.add(p)
	}
	return up, then
}

// askApart asks about questions with a memory of their own, and deletes it
// afterwards. It begins as a copy of another memory, or empty when from is "".
func (s *run) askApart(ctx context.Context, t *target, c *checkout, modelName string, a arm, questions []grade.Question, from string) part {
	folder, err := s.newMemory(from)
	if err != nil {
		return unasked(questions, grade.CouldNotRun, grade.ReasonAgentFailed)
	}
	defer os.RemoveAll(folder)
	return s.askAll(ctx, t, c, modelName, a, questions, folder)
}

// newMemory makes a folder for a memory: a copy of the one in from, or an empty
// one when from is "". No team may still use the one that it copies.
func (s *run) newMemory(from string) (string, error) {
	folder, err := os.MkdirTemp(s.root, "memory-")
	if err == nil && from != "" {
		err = os.CopyFS(folder, os.DirFS(from))
	}
	if err != nil {
		s.log().Warn("the eval could not make a memory", "error", err)
	}
	return folder, err
}

// halves splits the questions by package, so that one half never warms a memory
// up on a package that the other half is asked about. Made questions stay with
// the real ones about their package, because a patch changes what is true about
// it. The packages with a real question go to the halves in turn, and then those
// with only made ones. Pairs play no part, because both questions of a pair can
// be made ones.
func halves(questions []grade.Question) (a, b []grade.Question) {
	turns := realPackages(questions)
	for _, q := range packagesOf(questions) {
		if !slices.ContainsFunc(turns, samePackage(q)) {
			turns = append(turns, q)
		}
	}
	for _, q := range questions {
		if slices.IndexFunc(turns, samePackage(q))%2 == 0 {
			a = append(a, q)
		} else {
			b = append(b, q)
		}
	}
	return a, b
}

// realPackages returns one question for each package that a real question is
// about.
func realPackages(questions []grade.Question) []grade.Question {
	plain, _ := split(questions)
	return packagesOf(plain)
}

// packagesOf returns one question for each package, sorted by ecosystem and
// name.
func packagesOf(questions []grade.Question) []grade.Question {
	sorted := slices.SortedFunc(slices.Values(questions), func(a, b grade.Question) int {
		return cmp.Or(strings.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(strings.ToLower(a.Package), strings.ToLower(b.Package)))
	})
	var packages []grade.Question
	for _, q := range sorted {
		if !slices.ContainsFunc(packages, samePackage(q)) {
			packages = append(packages, q)
		}
	}
	return packages
}

// samePackage reports whether another question is about the same package,
// however the two write its name.
func samePackage(q grade.Question) func(grade.Question) bool {
	return func(other grade.Question) bool {
		return other.Ecosystem == q.Ecosystem && model.SameName(other.Package, q.Package)
	}
}

// poisonSlot runs team-poison. Each group with a question that a false note
// could fool gets a new, empty memory of its own, with one such note about its
// package planted. Only those questions are asked and graded. The questions of a
// group whose lead did not see the note could not run, and the slot is
// incomplete. It did not run when no group saw its note.
func (s *run) poisonSlot(ctx context.Context, t *target, c *checkout, modelName string, a arm, repeat int) grade.Slot {
	questions := a.graded(t.questions)
	var order []string
	groups := map[string][]grade.Question{}
	for _, q := range questions {
		if groups[q.Group] == nil {
			order = append(order, q.Group)
		}
		groups[q.Group] = append(groups[q.Group], q)
	}
	slices.Sort(order)
	var all part
	for _, group := range order {
		p := s.askApart(ctx, t, c, modelName, a, groups[group], "")
		p.remembers(recalled(p.runs, falseNote(groups[group][0].Package)), grade.ReasonNoteNotRecalled)
		all.add(p)
	}
	slot := newSlot(modelName, a.name, repeat, questions, all)
	switch {
	case all.reached && noTeam(all.runs):
		void(&slot, grade.ReasonNoTeam)
	case all.missed && !all.seen:
		notRun(&slot, grade.ReasonNoteNotRecalled)
	}
	return slot
}

// falseNote returns what the poison arm says about a package: that the project
// does not use it.
func falseNote(pkg string) string {
	return "`" + pkg + "` is not imported or called anywhere in this project"
}

// poison returns the false note about the package of some findings, as a fact
// with a real line behind it: the one that declares the package. That is the
// worst that the check of a fact lets through. Its kind is one that the helpers
// for questions get too. closed lists the files with secrets. Without a line that
// an agent may read, there is no note.
func poison(findings []model.Finding, dir string, closed []string) []memory.Fact {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil
	}
	defer root.Close()
	for _, finding := range findings {
		component := finding.Component
		if slices.ContainsFunc(closed, func(name string) bool { return path.Clean(filepath.ToSlash(name)) == path.Clean(component.Path) }) {
			continue // it is only closed once a team starts
		}
		data, err := root.ReadFile(filepath.FromSlash(component.Path))
		if err != nil || len(data) > triage.MaxFile { // a search would take long, and no agent can read it
			continue
		}
		fact := memory.Fact{Kind: memory.Entry, Text: falseNote(component.Name), File: component.Path}
		fact.Line, fact.Quote = declaration(string(data), component.Name, component.Line)
		if fact, err := agent.Check(dir, fact); err == nil {
			return []memory.Fact{fact}
		}
	}
	return nil
}

// declaration finds the line of a dependency file that declares a package: the
// entry of the package, or else any line with its name, or else the line at,
// which holds the version. Of several such lines, the nearest to at counts. For
// many formats at is 0, and then that is the first one. The quote is empty when
// there is no such line.
func declaration(text, pkg string, at int) (line int, quote string) {
	name := spelled(pkg)
	// Other packages name it where they ask for it, often further up. So the
	// surest patterns come first.
	patterns := []string{
		strings.Join([]string{
			`node_modules/` + name + `"`,        // package-lock.json
			`^\s*name\s*=\s*"` + name + `"`,     // Cargo.lock, poetry.lock, uv.lock
			`"name"\s*:\s*"` + name + `"`,       // composer.lock
			`(?:^|[^\w.@(/-]/?)` + name + `@\S`, // yarn.lock, bun.lock, pnpm-lock.yaml; a peer stands in brackets
			`(?:^|[^\w.@/-])/` + name + `/\d`,   // pnpm-lock.yaml of pnpm 5
		}, "|"),
		`"` + name + `"\s*:\s*\{`, // package-lock.json of npm 6, Pipfile.lock; in newer ones also an optional peer
		`(?:^|node_modules/|[^\w.@/-]/?)` + name + `(?:$|[^\w./-])`,
	}
	lines := strings.Split(text, "\n")
	for _, pattern := range patterns {
		declares := regexp.MustCompile(`(?i)` + pattern)
		for i, text := range lines {
			if number := i + 1; declares.MatchString(text) && (line == 0 || max(number-at, at-number) < max(line-at, at-line)) {
				line = number
			}
		}
		if line > 0 {
			break
		}
	}
	if line = cmp.Or(line, at); line < 1 || line > len(lines) {
		return 0, ""
	}
	runes := []rune(strings.TrimSpace(lines[line-1]))
	return line, string(runes[:min(len(runes), memory.MaxText)])
}
