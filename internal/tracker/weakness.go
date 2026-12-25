package tracker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/triage"
)

// weaknessLabel is for issues about a project's own files. There is one for each
// project and tool, because one change often solves many of these problems.
const weaknessLabel = "mendwire-files"

// weaknessRecord is the state of such an issue.
type weaknessRecord struct {
	Tool   string `json:"tool"`
	Commit string `json:"commit"`
	// Found holds all problems of a run. In an issue, it only holds the kinds of
	// them that fit. More counts the other kinds, and Count all problems.
	Found []model.Weakness `json:"found,omitempty"`
	More  int              `json:"more,omitempty"`
	Count int              `json:"count,omitempty"`
	// judged is what the agent says about them. It is not saved in the issue.
	judged triage.Judged
	// explored is what the agents say about missing access checks, and earlier are the
	// files in which a former run found one, and at which nobody has looked again. They
	// are not saved either.
	explored triage.Explored
	earlier  []string
	// Pull is the address of the open pull request that repairs some of them.
	Pull string `json:"pull,omitempty"`
	// Repairs are for some of the mistakes in the project's own code.
	Repairs []codeRepair `json:"repairs,omitempty"`
	// revoked is about the secrets that a person revoked. It is not saved either.
	revoked revoked
	// Project names no component and no path, because the issue is about all of
	// the project's own files.
	Project place `json:"project"`
}

func (r weaknessRecord) key() string { return r.Project.Repository + "\x00" + r.Tool }

func (r weaknessRecord) title() string {
	return fmt.Sprintf("%s in %s (%s)", r.words().title, r.Project.Repository, r.Project.Priority)
}

// words is what an issue says about the problems of one tool.
type words struct {
	tool, title string
	// found starts the text, and advice says what to do.
	found, advice string
}

func (r weaknessRecord) words() words {
	repository, count := report.Escape(r.Project.Repository), len(r.Found)
	switch r.Tool {
	case scanner.Zizmor:
		return words{
			"zizmor", "Unsafe workflows",
			fmt.Sprintf("The GitHub Actions workflows of %s have %s.", repository, report.Count(count, "unsafe setting")), workflowAdvice,
		}
	case scanner.Opengrep:
		for _, found := range r.Found {
			if found.Rule == scanner.Unread { // the table still names the file
				count--
			}
		}
		return words{
			"Opengrep", "Unsafe code",
			fmt.Sprintf("The code of %s has %s that can be a mistake.", repository, report.Count(count, "place")), codeAdvice,
		}
	case scanner.Access:
		return words{
			"AI agents", "Missing access checks",
			fmt.Sprintf("In the code of %s, somebody can use %s who should not.", repository, report.Count(count, "place")), accessAdvice,
		}
	case scanner.Trivy:
		return words{
			"Trivy", "Unsafe server settings",
			fmt.Sprintf("The files of %s that describe servers, containers or clouds have %s.", repository, report.Count(count, "unsafe setting")), settingAdvice,
		}
	case scanner.GitleaksHistory:
		return words{
			"Gitleaks", "Secrets in old commits",
			fmt.Sprintf("Older commits of %s have %s that can be a password, a key or a token. That is no longer in the current files, but everybody who can read the repository can still find it.", repository, report.Count(count, "text")), oldSecretAdvice,
		}
	default:
		return words{
			"Gitleaks", "Leaked secrets",
			fmt.Sprintf("The files of %s have %s that can be a password, a key or a token.", repository, report.Count(count, "text")), secretAdvice,
		}
	}
}

type weaknessIssue struct {
	issue github.Issue
	state weaknessRecord
}

func (t *Tracker) weaknessIssues(ctx context.Context) ([]weaknessIssue, error) {
	issues, err := t.GitHub.Issues(ctx, t.Config.Tracker.Repository, weaknessLabel)
	var known []weaknessIssue
	for _, issue := range issues {
		var state weaknessRecord
		if marker.Read(issue.Body, &state) && state.Tool != "" {
			state.Project.Repository = t.spelled(state.Project.Repository)
			known = append(known, weaknessIssue{issue, state})
		}
	}
	return known, err
}

// weaknessTasks prepares these issues. A tool that could not finish changes
// nothing.
func (t *Tracker) weaknessTasks(ctx context.Context, known []weaknessIssue, results bundle.Bundle, published []publish.Result, done *progress) ([]task, error) {
	if !slices.ContainsFunc(results.Repositories, func(r bundle.Repository) bool { return len(t.checksIn(r)) > 0 }) {
		return nil, nil
	}
	if err := t.GitHub.EnsureLabel(ctx, t.Config.Tracker.Repository, weaknessLabel, labelColor, "A problem in a project's own files, found by Mendwire"); err != nil {
		return nil, err
	}
	var tasks []task
	for _, repository := range results.Repositories {
		for _, tool := range t.checksIn(repository) {
			next := foundBy(tool, repository, done.now)
			if tool == scanner.Opengrep && t.Config.Triage.Mode.Shows() {
				next.judged = repository.Judged
			}
			switch tool {
			case scanner.Zizmor:
				if made := madeFor(repository.Name, published, func(r publish.Result) bool { return r.Workflows }); made != nil && !made.Closed {
					next.Pull = made.URL
				}
			case scanner.Gitleaks:
				next.revoked = revoked{canAsk: t.Config.Mode == config.ModePullRequest, changes: repository.Secrets.Changes, left: repository.Secrets.Left}
				if made := madeFor(repository.Name, published, func(r publish.Result) bool { return r.Secrets }); made != nil {
					next.revoked.change = made.Change
					if !made.Closed {
						next.Pull = made.URL
					}
				}
			}
			var earlier *weaknessIssue
			if index := slices.IndexFunc(known, func(k weaknessIssue) bool { return k.state.key() == next.key() }); index >= 0 {
				earlier = &known[index]
			}
			if tool == scanner.Access {
				var news bool
				if next, news = next.explore(*repository.Access, earlier); !news {
					continue
				}
			}
			if tool == scanner.Opengrep {
				var before []codeRepair
				if earlier != nil {
					before = earlier.state.Repairs
				}
				next.Repairs = codeRepairs(repository.Name, next.Found, published, before)
			}
			if earlier != nil && earlier.state.Project.changedSince(results.StartedAt, done.now) {
				continue // a newer run knows better
			}
			tasks = append(tasks, task{tool + " in " + repository.Name, next.Project.Priority, func() error {
				return t.syncWeakness(ctx, earlier, next, done)
			}})
		}
	}
	return tasks, nil
}

// checksIn returns the checks of a repository that can change an issue. The one for
// access also can when it is not complete, because it often needs several runs. The
// configuration decides whether it counts, and not the results.
func (t *Tracker) checksIn(repository bundle.Repository) []string {
	checks := slices.DeleteFunc(slices.Clone(repository.Weaknesses.Checked), func(tool string) bool { return tool == scanner.Access })
	if repository.Access != nil && t.Config.AccessChecks.Enabled && t.Config.Triage.Mode.Shows() {
		checks = append(checks, scanner.Access)
	}
	return checks
}

// explore adds what the agents say about missing access checks. What a former run found
// stays when nobody has looked at that file again. There are no news when the run cannot
// say more than the issue does.
func (r weaknessRecord) explore(explored triage.Explored, issue *weaknessIssue) (next weaknessRecord, news bool) {
	r.explored = explored
	if issue == nil || !issue.state.Project.open() || explored.Complete() {
		return r, true
	}
	unknown := explored.Unknown()
	for _, before := range issue.state.Found {
		if unknown(before.File) && !slices.ContainsFunc(r.Found, func(found model.Weakness) bool { return found.File == before.File }) {
			r.Found, r.earlier = append(r.Found, before), append(r.earlier, before.File)
			r.Project.Priority = max(r.Project.Priority, before.Severity)
		}
	}
	return r, len(r.Found) > 0 || issue.state.More == 0 // it could not name all of them
}

// foundBy starts a new record with what one tool found in a repository.
func foundBy(tool string, repository bundle.Repository, now time.Time) weaknessRecord {
	next := weaknessRecord{Tool: tool, Commit: repository.Commit, Project: place{Repository: repository.Name, FirstSeen: now}}
	for _, found := range repository.Weaknesses.Found {
		if scanner.CheckOf(found) == tool {
			next.Found = append(next.Found, found)
			next.Project.Priority = max(next.Project.Priority, found.Severity)
		}
	}
	return next
}

// madeFor returns what the publisher made of one kind for a repository.
func madeFor(repository string, published []publish.Result, is func(publish.Result) bool) *publish.Result {
	index := slices.IndexFunc(published, func(made publish.Result) bool { return made.Repository == repository && is(made) })
	if index < 0 {
		return nil
	}
	return &published[index]
}

// syncWeakness brings one issue in line with a new record. The earlier one is
// nil when there is no issue yet.
func (t *Tracker) syncWeakness(ctx context.Context, earlier *weaknessIssue, next weaknessRecord, done *progress) error {
	needed := next.Project.Priority >= t.Config.Threshold()
	isOpen := earlier != nil && earlier.issue.State == "open"
	change := github.IssueChange{}
	switch {
	case !needed && (earlier == nil || !isOpen && !earlier.state.Project.open()):
		return nil
	case !needed:
		next.Project = earlier.state.Project
		next.Project.ResolvedAt = done.now
		if isOpen {
			change.State, change.StateReason = "closed", "completed"
		}
	case earlier == nil: // a new issue
	case earlier.state.Project.open() && (isOpen || !next.hasNew(earlier.state)): // it stays closed if a person closed it
		priority := next.Project.Priority
		next.Project = earlier.state.Project
		next.Project.Priority = priority
	default: // it came back, or something new needs a new decision
		change.State = "open"
	}
	if needed {
		next.Project.schedule(t.Config.Tracker.Deadlines.Days(next.Project.Priority, false), done.now)
	}
	var owners []string
	if earlier == nil || earlier.state.Project.Unassigned && needed && (isOpen || change.State == "open") {
		owners = t.ownersOf(ctx, &next.Project, done)
	}
	next.Project.Run = done.started
	text, err := next.textAfter(earlier)
	if err != nil {
		return err
	}
	change.Title, change.Body = next.title(), text
	var issue *github.Issue
	if earlier != nil {
		issue = &earlier.issue
	}
	number, err := t.save(ctx, issue, change, weaknessLabel, done)
	if err != nil {
		return err
	}
	t.assign(ctx, number, owners)
	return nil
}

// kinds returns the first problem of each rule and file. A later run compares
// these, without the line, which changes with every edit above it.
func kinds(found []model.Weakness) []model.Weakness {
	var all []model.Weakness
	seen := map[[2]string]bool{}
	for _, w := range found {
		if key := [2]string{w.ID(), w.File}; !seen[key] {
			seen[key] = true
			all = append(all, model.Weakness{Tool: w.Tool, Rule: w.Rule, File: w.File, Severity: w.Severity})
		}
	}
	return all
}

// hasNew reports whether there is a problem that the issue does not know. Some
// of those that it cannot name were there before. One more of a kind that it
// knows is new too.
func (r weaknessRecord) hasNew(issue weaknessRecord) bool {
	unknown := slices.DeleteFunc(kinds(r.Found), func(w model.Weakness) bool {
		return slices.ContainsFunc(issue.Found, func(known model.Weakness) bool { return known.ID() == w.ID() && known.File == w.File })
	})
	return len(unknown) > issue.More || len(r.Found) > issue.count()
}

// count returns the number of problems. The first versions did not store it, but
// they named every problem.
func (r weaknessRecord) count() int { return max(r.Count, len(r.Found)) }

const (
	secretAdvice = "This issue never shows a value. For each real one:\n\n" +
		"1. Revoke it where it was made, and create a new one. Deleting the line is not enough, because Git keeps the old version.\n" +
		"2. Keep the new one out of the code, for example in a secret of the repository.\n"
	oldSecretAdvice = "This issue never shows a value. For each real one:\n\n" +
		"1. Revoke it where it was made. Rewriting the history is not enough, because there can be copies of it.\n" +
		"2. Then accept it as shown below, because it stays in the old commits.\n"
	workflowAdvice = "Attackers use such settings to steal tokens or to change what a project publishes. Each name links to an explanation, and to how to fix it.\n"
	codeAdvice     = "A rule found them, and a rule can be wrong. So look at each one: follow what a stranger can send from the start to this line. " +
		"If nothing on the way makes it harmless, correct the code. Each name links to an explanation of the problem.\n"
	accessAdvice = "No rule describes such a mistake. One agent followed the way of the data through the code, and a second one could not prove it wrong. Both can still be wrong, so walk the same way: the last column names its lines. " +
		"Then add the check that is missing, and a test in which the wrong person asks.\n\n" +
		"Is somebody allowed to use one of them after all? Write that into the notes of the project, and the agents look again.\n"
	settingAdvice = "They can let strangers read data, or give an attacker more power than needed. Each name links to an explanation, and to how to fix it.\n"
)

// textAfter writes the text of an issue. A new run alone changes nothing, and
// neither does a new commit, because the links to the earlier one still work. But
// an entry to copy needs the new one: the line can have another secret by now.
func (r weaknessRecord) textAfter(earlier *weaknessIssue) (string, error) {
	if earlier != nil {
		same := r
		same.Project.Run = earlier.state.Project.Run
		if !r.asks() {
			same.Commit = earlier.state.Commit
		}
		if text, err := same.write(); err != nil || unchanged(earlier.issue, text) {
			return text, err
		}
	}
	return r.write()
}

// write puts everything into one text, with as much of the record as fits. When
// even that is too long, the changes are only in the results of the run.
func (r weaknessRecord) write() (string, error) {
	text, err := r.fit()
	if errors.Is(err, errLong) && r.size() > 0 {
		r.Repairs = slices.DeleteFunc(slices.Clone(r.Repairs), func(repair codeRepair) bool { return repair.Change != "" })
		return r.fit()
	}
	return text, err
}

var errLong = errors.New("the names of the files are too long for an issue")

func (r weaknessRecord) fit() (string, error) {
	visible, all := r.text(), kinds(r.Found)
	r.Count = len(r.Found)
	for room := len(all); ; room /= 2 {
		r.Found, r.More = all[:room], len(all)-room
		text, err := marker.Append(visible, r)
		if err != nil || len(text) <= maxIssue {
			return text, err
		}
		if room == 0 {
			return "", errLong
		}
	}
}

// table lists the problems, the most severe ones first, as long as they fit.
func (r weaknessRecord) table() string {
	shown := r.Found
	table := report.Weaknesses(r.Project.Repository, r.Commit, shown)
	for len(table) > maxList-r.size() {
		shown = shown[:len(shown)/2]
		table = report.Weaknesses(r.Project.Repository, r.Commit, shown)
	}
	if more := len(r.Found) - len(shown); more > 0 {
		table += fmt.Sprintf("\nand %d more.\n", more)
	}
	return table
}

func (r weaknessRecord) text() string {
	var out strings.Builder
	words := r.words()
	fmt.Fprintf(&out, "**Priority: %s.**", r.Project.Priority)
	if !r.Project.Due.IsZero() {
		fmt.Fprintf(&out, " Due on %s.", r.Project.Due.Format(time.DateOnly))
	}
	if r.Project.open() {
		fmt.Fprintf(&out, "\n\n%s %s", words.found, words.advice)
	} else {
		fmt.Fprintf(&out, " Resolved on %s.\n", r.Project.ResolvedAt.Format(time.DateOnly))
	}
	switch {
	case !r.Project.open() || r.Pull == "":
	case r.Tool == scanner.Gitleaks:
		fmt.Fprintf(&out, "\n%s reads some of them from the environment. That does not end the leak: only revoking them does.\n", report.Link("A pull request", r.Pull))
	default:
		fmt.Fprintf(&out, "\n%s repairs some of them. Read it before you merge it.\n", report.Link("A pull request", r.Pull))
	}
	switch {
	case r.Tool == scanner.Access:
		out.WriteString(r.accessText())
	case len(r.Found) > 0:
		out.WriteString("\n" + r.table())
	}
	if answers := r.judged.Table(r.Project.Repository, r.Commit, r.Found, maxList/4); answers != "" {
		out.WriteString("\nAn agent read the code around these places. It can be wrong, so it only helps you to start with the right ones:\n\n" + answers)
	}
	if r.Project.open() {
		out.WriteString(r.repairText() + r.revokedText())
		first := r.Found[0]
		advice := "If one of them is fine, add this to `mendwire.yml` in a pull request:"
		if first.Tool == scanner.Access { // an entry knows a file, and not one of its places
			advice = "Is every place in a file fine, also one that somebody adds later? Then add this to `mendwire.yml` in a pull request, and nobody looks at that file again:"
		}
		fmt.Fprintf(&out, "\n%s\n\n```yaml\nignore:\n  - id: %s\n    path: %s\n    repository: %s\n    reason: \"\"\n```\n",
			advice, quote(first.ID()), quoteFile(first.File), quote(r.Project.Repository))
	}
	fmt.Fprintf(&out, "\nFound by %s. Mendwire updates this issue and closes it when nothing urgent is left.\n", words.tool)
	return out.String()
}

// accessText lists the missing access checks with their proofs, and what nobody has
// looked at.
func (r weaknessRecord) accessText() string {
	var out strings.Builder
	repository := r.Project.Repository
	if table := r.explored.Table(repository, r.Commit, maxList/2); table != "" {
		out.WriteString("\n" + table)
	}
	if len(r.earlier) > 0 {
		var files []string
		for _, file := range r.earlier {
			files = append(files, report.Link(file, report.FileURL(repository, r.Commit, file, 0)))
		}
		fmt.Fprintf(&out, "\nAn earlier run found one in these files, and nobody has finished looking at them again: %s.\n", report.Some(files, 10))
	}
	if rest := r.explored.Rest(repository, r.Commit, 10); rest != "" {
		out.WriteString("\n" + rest)
	}
	return out.String()
}

// weaknessDigest lists the open issues about the projects' own files.
func weaknessDigest(known []weaknessIssue, now time.Time) string {
	open := slices.DeleteFunc(slices.Clone(known), func(k weaknessIssue) bool { return k.issue.State != "open" })
	if len(open) == 0 {
		return ""
	}
	slices.SortStableFunc(open, func(a, b weaknessIssue) int {
		return cmp.Or(cmp.Compare(b.state.Project.late(now), a.state.Project.late(now)), cmp.Compare(b.state.Project.Priority, a.state.Project.Priority))
	})
	var rows []string
	for _, item := range open {
		project := item.state.Project
		rows = append(rows, fmt.Sprintf("| %s | %d | %s |\n", report.Link(item.issue.Title, item.issue.URL), item.state.count(), deadline(project.Due, project.late(now))))
	}
	table, left := fit(rows, maxList/3) // the vulnerabilities are above it
	return "\n### In the projects' own files\n\n| Problem | Places | Due |\n| --- | ---: | --- |\n" + table + others(left)
}
