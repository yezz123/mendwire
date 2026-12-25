package cli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	versions "github.com/yezz123/mendwire/internal/version"
)

// Most of each that an answer has. Agents pay for each word that they read, and
// their programs cut what is too long.
const (
	mostPackages        = 40
	mostVulnerabilities = 10 // of one package
	mostNotes           = 20 // problems and notices
	mostFiles           = 5  // of one package
)

// affected is a package or a runtime with its vulnerabilities.
type affected struct {
	Name      outside   `json:"name"`
	Ecosystem outside   `json:"ecosystem"`
	Version   outside   `json:"version"`
	Files     []outside `json:"files,omitempty"`
	// Use is "development" for what only tools for development need.
	Use model.Scope `json:"use,omitempty"`
	// UpdateTo is the lowest version against all that have a fix.
	UpdateTo        outside         `json:"update_to,omitempty"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
	More            int             `json:"more_vulnerabilities,omitempty"`
}

type vulnerability struct {
	ID       outside   `json:"id"`
	Aliases  []outside `json:"aliases,omitempty"`
	Severity string    `json:"severity"`
	// Counts says that `mendwire check` fails because of it.
	Counts    bool    `json:"counts_against_the_project"`
	Exploited bool    `json:"attackers_use_it,omitempty"`
	FixedIn   outside `json:"fixed_in,omitempty"`
	Accepted  outside `json:"accepted_in_the_configuration_because,omitempty"`
	Summary   outside `json:"summary_by_strangers"`
}

// describeFindings groups findings by package and version, the most pressing
// first. left counts the packages that the list leaves out.
func describeFindings(findings, failing []model.Finding) (list []affected, left int) {
	groups := map[string][]model.Finding{}
	var order []string
	for _, finding := range findings {
		key := finding.Component.Key()
		if groups[key] == nil {
			order = append(order, key)
		}
		groups[key] = append(groups[key], finding)
	}
	for _, key := range order[:min(len(order), mostPackages)] {
		list = append(list, describePackage(groups[key], failing))
	}
	return list, len(order) - len(list)
}

func describePackage(findings, failing []model.Finding) affected {
	component := findings[0].Component
	described := affected{
		Name: outside(component.Name), Ecosystem: outside(component.Ecosystem), Version: outside(component.Version),
		Use: component.Scope, UpdateTo: outside(scan.RequiredVersion(findings)),
	}
	var files, seen []string
	for _, finding := range findings {
		if place := finding.Component; place.Path != "" {
			file := place.Path
			if place.Line > 0 {
				file += fmt.Sprintf(":%d", place.Line)
			}
			if !slices.Contains(files, file) {
				files = append(files, file)
			}
		}
		if id := finding.Advisory.ID; !slices.Contains(seen, id) { // the same package can be in several files
			seen = append(seen, id)
			described.Vulnerabilities = append(described.Vulnerabilities, describeVulnerability(finding, failing))
		}
	}
	if more := len(files) - mostFiles; more > 0 {
		files = append(files[:mostFiles], fmt.Sprintf("and %d more", more))
	}
	described.Files = outsideAll(files)
	if described.More = max(0, len(described.Vulnerabilities)-mostVulnerabilities); described.More > 0 {
		described.Vulnerabilities = described.Vulnerabilities[:mostVulnerabilities]
	}
	return described
}

func describeVulnerability(finding model.Finding, failing []model.Finding) vulnerability {
	advisory := finding.Advisory
	fixed := finding.FixedVersion
	if !scan.HasUpdate(finding) {
		fixed = ""
	}
	return vulnerability{
		ID: outside(advisory.ID), Aliases: outsideAll(advisory.Aliases[:min(len(advisory.Aliases), mostVulnerabilities)]),
		Severity: advisory.Severity.String(), Exploited: advisory.Exploited != nil, FixedIn: outside(fixed),
		Counts: slices.ContainsFunc(failing, func(other model.Finding) bool {
			return other.Advisory.ID == advisory.ID && other.Component == finding.Component
		}),
		Summary: outside(report.Shorten(advisory.Summary, 300)),
	}
}

// glance is what a question found out about a folder.
type glance struct {
	place

	cfg    config.Config
	engine *scan.Engine
	result scan.Result
	// unchecked says which dependencies nobody could look up, such as those without
	// an exact version. The other notices are about what was looked up.
	unchecked []model.Notice
}

// open opens a folder and reads its configuration. The caller closes it.
func (q *questions) open(folder string) (glance, error) {
	from, err := q.folder(folder)
	if err != nil {
		return glance{}, err
	}
	cfg, err := q.config(from)
	if err != nil {
		_ = from.root.Close()
		return glance{}, err
	}
	return glance{place: from, cfg: cfg, engine: q.app.engine(cfg)}, nil
}

// look checks a folder. The caller closes it.
func (q *questions) look(ctx context.Context, folder string) (glance, error) {
	looked, err := q.open(folder)
	if err != nil {
		return glance{}, err
	}
	found, err := inventory.ProjectIn(looked.root, looked.cfg.Reading(config.Repository{}))
	if err == nil {
		looked.result, looked.unchecked = looked.engine.Scan(ctx, found), found.Notices
		err = ctx.Err()
	}
	if err != nil {
		_ = looked.root.Close()
		return glance{}, err
	}
	return looked, nil
}

func (g glance) failing() []model.Finding {
	return g.result.Failing(g.cfg.Threshold(), g.cfg.IgnoreUnfixed)
}

// say starts an answer. A check that saw nothing, or not all, must never look
// like a clean one.
func (g glance) say() said {
	unread := slices.Concat(g.result.Problems, g.result.Unsure(g.cfg.IgnoreUnfixed))
	private := report.Count(g.result.Private, "package")
	answer := said{Caution: caution}
	switch {
	case !g.cfg.Sources.OSV: // the others only know some packages
		answer.add("INCOMPLETE: the configuration turns off OSV.dev, which knows most vulnerabilities.")
	case len(unread) > 0:
		answer.add("INCOMPLETE: nobody can say that all is safe here. `problems` tells what could not be read or answered.")
	case g.result.Components == 0 && g.result.Private > 0:
		answer.add("NOT CHECKED: the configuration calls " + private + " here private, so nobody was asked about it.")
	case g.result.Components == 0:
		answer.add("NOT CHECKED: there is no exact version of a package or a runtime here that Mendwire can read. It may be the wrong folder, or a lockfile is missing.")
	case slices.ContainsFunc(g.result.Notices, func(notice model.Notice) bool { return listed(g.unchecked, notice) }):
		answer.add("INCOMPLETE: nobody could check some dependencies, such as those without an exact version. `notices` says where.")
	default:
		answer.Complete = true
		if g.result.Private > 0 {
			answer.add("The configuration calls " + private + " private, so nobody was asked about it.")
		}
	}
	for _, gap := range g.result.Gaps { // such as a missing score, which changes no answer
		if !slices.Contains(unread, gap) {
			unread = append(unread, gap)
		}
	}
	answer.Problems = outsideAll(unread[:min(len(unread), mostNotes)])
	if more := len(unread) - mostNotes; more > 0 {
		answer.Problems = append(answer.Problems, outside(fmt.Sprintf("and %d more", more)))
	}
	return answer
}

// add puts another sentence at the end of the answer.
func (s *said) add(sentence string) {
	s.Answer = strings.TrimSpace(s.Answer + " " + sentence)
}

// notice is something that a person should look at, such as a dependency without
// an exact version.
type notice struct {
	Title  outside `json:"title"`
	Detail outside `json:"detail"`
	Path   outside `json:"path,omitempty"`
}

// listed reports whether a list has the same notice.
func listed(notices []model.Notice, notice model.Notice) bool {
	return slices.ContainsFunc(notices, func(other model.Notice) bool {
		return other.Title == notice.Title && other.Detail == notice.Detail && other.Path == notice.Path
	})
}

func (s *said) notice(notices []model.Notice) {
	if len(notices) == 0 {
		return
	}
	s.add("Read the notices too: some name what nobody could check.")
	for _, item := range notices[:min(len(notices), mostNotes)] {
		s.Notices = append(s.Notices, notice{Title: outside(item.Title), Detail: outside(item.Detail), Path: outside(item.Path)})
	}
	if more := len(notices) - mostNotes; more > 0 {
		s.add(report.Count(more, "notice") + " did not fit.")
	}
}

type packageQuestion struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Folder    string `json:"folder"`
}

type packageAnswer struct {
	said
	Vulnerable bool `json:"vulnerable"`
	// CleanVersion was checked in the same way.
	CleanVersion    outside         `json:"version_without_known_vulnerabilities,omitempty"`
	Vulnerabilities []vulnerability `json:"vulnerabilities,omitempty"`
	More            int             `json:"more_vulnerabilities,omitempty"`
}

// exactVersion matches one release, and no range such as ^1.2, 1.x or "latest".
var (
	exactVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z.+!_-]*$`)
	anyPart      = regexp.MustCompile(`(?i)(^|\.)x(\.|$)`)
)

// component turns the question into what a lockfile would say.
func (p packageQuestion) component() (model.Component, error) {
	index := slices.IndexFunc(model.PackageEcosystems, func(name string) bool { return strings.EqualFold(name, p.Ecosystem) })
	if index < 0 {
		return model.Component{}, fmt.Errorf("the ecosystem has to be one of %s", strings.Join(model.PackageEcosystems, ", "))
	}
	ecosystem := model.PackageEcosystems[index]
	if p.Name == "" || len(p.Name) > 300 || strings.ContainsAny(p.Name, " \t\r\n") {
		return model.Component{}, errors.New("the name has to be the one in the registry")
	}
	release := strings.TrimPrefix(p.Version, "v")
	parts := 1
	if slices.Contains([]string{model.EcosystemNPM, model.EcosystemGo, model.EcosystemCrates}, ecosystem) {
		parts = 3 // their releases always have three, so fewer stand for a range
	}
	if len(release) > 300 || !exactVersion.MatchString(release) || anyPart.MatchString(release) || len(versions.Release(release)) < parts {
		return model.Component{}, errors.New("the version has to be exact, such as 4.17.21: ask the registry which one a range stands for")
	}
	return model.Component{Kind: model.KindPackage, Ecosystem: ecosystem, Name: model.PackageName(ecosystem, p.Name), Version: release}, nil
}

func (q *questions) checkPackage(ctx context.Context, question packageQuestion) (packageAnswer, error) {
	component, err := question.component()
	if err != nil {
		return packageAnswer{}, err
	}
	asked, err := q.open(question.Folder)
	if err != nil {
		return packageAnswer{}, err
	}
	defer asked.root.Close()
	check := func(release string) scan.Result {
		component.Version = release
		return asked.engine.Scan(ctx, inventory.Result{Components: []model.Component{component}})
	}
	asked.result = check(component.Version)
	if err := ctx.Err(); err != nil {
		return packageAnswer{}, err
	}
	answer := packageAnswer{said: asked.say()}
	if asked.result.Private == 0 {
		answer.describe(asked, check)
	}
	answer.notice(asked.result.Notices)
	return answer, ctx.Err()
}

// describe says what is known about the version, and looks for one without
// vulnerabilities.
func (p *packageAnswer) describe(asked glance, check func(release string) scan.Result) {
	findings, accepted := asked.result.Findings, asked.result.Ignored
	if p.Vulnerable = len(findings) > 0; p.Vulnerable {
		described := describePackage(findings, asked.failing())
		p.Vulnerabilities, p.More = described.Vulnerabilities, described.More
		p.add("This version has " + report.Count(len(findings), "known vulnerability") + ".")
	}
	if len(accepted) > 0 {
		p.add("The configuration accepts " + report.Count(len(accepted), "known vulnerability") + " of this version.")
		for _, ignored := range accepted[:min(len(accepted), mostVulnerabilities)] {
			known := describeVulnerability(ignored.Finding, nil)
			known.Accepted = outside(ignored.Reason)
			p.Vulnerabilities = append(p.Vulnerabilities, known)
		}
	}
	if !p.Vulnerable {
		p.add("The sources that were asked know " + pick(len(accepted) > 0, "no other", "no") + " vulnerability in this version. That does not say that the package exists, or that its author can be trusted.")
		return
	}
	clean, problems := cleanVersion(findings, check)
	switch {
	case clean != "":
		p.CleanVersion = outside(clean)
		p.add("The one in `version_without_known_vulnerabilities` has none.")
	case len(problems) > 0:
		p.Complete = false
		p.Problems = append(p.Problems, outsideAll(problems[:min(len(problems), mostNotes)])...)
		p.add("Nobody could check which version has none.")
	default:
		p.add("No version is known that fixes all of them.")
	}
}

func pick(condition bool, yes, no string) string {
	if condition {
		return yes
	}
	return no
}

// cleanVersion looks for the nearest version without a known vulnerability. The
// version that fixes one can have others.
func cleanVersion(findings []model.Finding, check func(release string) scan.Result) (clean string, problems []string) {
	const most = 5
	for range most {
		if slices.ContainsFunc(findings, func(finding model.Finding) bool { return !scan.HasUpdate(finding) }) {
			return "", nil
		}
		next := scan.RequiredVersion(findings)
		result := check(next)
		if !result.Complete() {
			return "", result.Problems
		}
		if len(result.Findings)+len(result.Ignored) == 0 {
			return next, nil
		}
		if findings = result.Findings; len(findings) == 0 {
			return "", nil // only what the project accepts is left
		}
	}
	return "", nil
}

type projectQuestion struct {
	Folder     string `json:"folder"`
	Everything bool   `json:"everything"`
}

type projectAnswer struct {
	said
	// ComparedWith is the main branch and the commit where the work left it.
	ComparedWith outside `json:"compared_with,omitempty"`
	// Known counts what the main branch has too.
	Known    int        `json:"known_in_the_main_branch,omitempty"`
	Accepted int        `json:"accepted_in_the_configuration,omitempty"`
	Packages []affected `json:"packages,omitempty"`
	// More counts the packages that are not in the list.
	More int `json:"more_packages,omitempty"`
}

func (q *questions) checkProject(ctx context.Context, question projectQuestion) (projectAnswer, error) {
	looked, err := q.look(ctx, question.Folder)
	if err != nil {
		return projectAnswer{}, err
	}
	defer looked.root.Close()
	var from string
	alone := "" // why there is nothing to compare with
	repeated := 0
	if !question.Everything && len(looked.result.Findings)+len(looked.result.Notices) > 0 {
		var older scan.Result
		if older, from, err = q.older(ctx, looked); err != nil {
			alone = "It could not be compared with the main branch, so this is everything."
		} else {
			looked.result = looked.result.Without(older)
			all := len(looked.result.Notices)
			looked.result.Notices = slices.DeleteFunc(slices.Clone(looked.result.Notices), func(notice model.Notice) bool { return listed(older.Notices, notice) })
			repeated = all - len(looked.result.Notices)
		}
	}
	if err := ctx.Err(); err != nil {
		return projectAnswer{}, err
	}
	answer := projectAnswer{said: looked.say(), ComparedWith: outside(from), Known: looked.result.Known, Accepted: len(looked.result.Ignored)}
	if alone != "" {
		answer.Problems = append(answer.Problems, outside("comparing: "+err.Error()))
	}
	findings, failing := looked.result.Findings, looked.failing()
	answer.Packages, answer.More = describeFindings(findings, failing)
	switch {
	case len(findings) > 0:
		answer.add(fmt.Sprintf("%s%s. By the rules of the configuration, %d of them %s against the project.",
			report.Count(len(findings), "known vulnerability"), pick(from != "", " that the main branch does not have", ""), len(failing), pick(len(failing) == 1, "counts", "count")))
	case looked.result.Components > 0:
		answer.add("The sources know no vulnerability" + pick(answer.Known > 0, " that the main branch does not have.", " in what was read."))
	}
	answer.add(alone)
	if answer.Known > 0 {
		answer.add(fmt.Sprintf("The main branch has %d more: ask with `everything` to see all.", answer.Known))
	}
	if repeated > 0 {
		answer.add("The main branch has " + report.Count(repeated, "notice") + " too, and the files did not change: `everything` shows them.")
	}
	if answer.Accepted > 0 {
		answer.add(fmt.Sprintf("The configuration accepts %d more.", answer.Accepted))
	}
	if answer.More > 0 {
		answer.add(report.Count(answer.More, "less pressing package") + " did not fit in the list: `mendwire check` shows all.")
	}
	answer.notice(looked.result.Notices)
	return answer, nil
}

// older checks the project as it was where the current work left the main branch.
// Its notices are only those about files that are still the same: a list without
// exact versions can have a new package now, and the notice about it does not tell.
func (q *questions) older(ctx context.Context, looked glance) (result scan.Result, from string, err error) {
	repository := gitx.Open(q.app.Runner, looked.dir)
	commit, branch, err := repository.Fork(ctx)
	if err != nil {
		return result, "", err
	}
	folder, err := os.MkdirTemp("", "mendwire-")
	if err != nil {
		return result, "", err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(folder)) }()
	before := folder + string(os.PathSeparator) + "before"
	if err := os.Mkdir(before, 0o700); err != nil {
		return result, "", err
	}
	if err := repository.Export(ctx, commit, before); err != nil {
		return result, "", err
	}
	found, err := inventory.Project(before, looked.cfg.Reading(config.Repository{}))
	if err != nil {
		return result, "", err
	}
	result = looked.engine.Scan(ctx, found)
	result.Notices = slices.DeleteFunc(result.Notices, func(notice model.Notice) bool {
		was, err := inventory.ReadFile(before, notice.Path)
		is, problem := inventory.ReadFileIn(looked.root, notice.Path)
		return err != nil || problem != nil || !bytes.Equal(unixLines(was), unixLines(is))
	})
	return result, branch + " at " + commit[:min(len(commit), 12)], nil
}

// unixLines undoes what Git does with the ends of lines on Windows.
func unixLines(text []byte) []byte { return bytes.ReplaceAll(text, []byte("\r\n"), []byte("\n")) }

type findingQuestion struct {
	ID      string `json:"id"`
	Package string `json:"package"`
	Folder  string `json:"folder"`
}

type findingAnswer struct {
	said
	Advisory *advisory  `json:"advisory,omitempty"`
	Packages []affected `json:"packages,omitempty"`
	// More counts the packages that are not in the list.
	More    int       `json:"more_packages,omitempty"`
	Earlier []earlier `json:"earlier_answers_of_an_agent,omitempty"`
}

type advisory struct {
	ID        outside   `json:"id"`
	Aliases   []outside `json:"aliases,omitempty"`
	Severity  string    `json:"severity"`
	URL       outside   `json:"url,omitempty"`
	Published string    `json:"published,omitempty"`
	// ExploitedSince is the day when CISA listed that attackers use it.
	ExploitedSince outside `json:"attackers_use_it_since,omitempty"`
	Ransomware     bool    `json:"used_by_ransomware,omitempty"`
	// Chance is the EPSS score.
	Chance   string  `json:"chance_of_attacks_in_30_days,omitempty"`
	Briefing outside `json:"briefing,omitempty"`
	Summary  outside `json:"summary_by_strangers"`
	Text     outside `json:"text_by_strangers,omitempty"`
}

// earlier is what `mendwire triage` found out in this folder.
type earlier struct {
	Package  outside   `json:"package"`
	Verdict  outside   `json:"verdict"`
	Priority outside   `json:"priority"`
	Reason   outside   `json:"reason_by_a_model"`
	Proof    []outside `json:"proof,omitempty"`
	Asked    string    `json:"asked"`
}

func (q *questions) explainFinding(ctx context.Context, question findingQuestion) (findingAnswer, error) {
	if question.ID == "" {
		return findingAnswer{}, errors.New("name the ID of a vulnerability, such as CVE-2021-23337")
	}
	looked, err := q.look(ctx, question.Folder)
	if err != nil {
		return findingAnswer{}, err
	}
	defer looked.root.Close()
	asked := func(finding model.Finding) bool {
		return hasID(finding, question.ID) && (question.Package == "" || model.SameName(question.Package, finding.Component.Name))
	}
	answer := findingAnswer{said: looked.say()}
	answer.notice(looked.result.Notices)
	var found []model.Finding
	for _, finding := range looked.result.Findings {
		if asked(finding) {
			found = append(found, finding)
		}
	}
	answer.Packages, answer.More = describeFindings(found, looked.failing())
	for _, ignored := range looked.result.Ignored {
		if !asked(ignored.Finding) {
			continue
		}
		known := slices.ContainsFunc(found, func(other model.Finding) bool { return other.Component.Key() == ignored.Component.Key() })
		found = append(found, ignored.Finding)
		switch {
		case known:
		case len(answer.Packages) == mostPackages:
			answer.More++
		default:
			described := describePackage([]model.Finding{ignored.Finding}, nil)
			described.Vulnerabilities[0].Accepted = outside(ignored.Reason)
			answer.Packages = append(answer.Packages, described)
		}
	}
	if len(found) == 0 {
		answer.add("Nothing that Mendwire read in this folder has this vulnerability. Its ID may be wrong, or it is about something that Mendwire cannot see, such as the project's own code.")
		return answer, nil
	}
	answer.add("The project has this vulnerability in " + report.Count(len(answer.Packages)+answer.More, "package") + ".")
	if answer.More > 0 {
		answer.add(fmt.Sprintf("%d of them did not fit in the list: `mendwire check` shows all.", answer.More))
	}
	if answer.Advisory, err = q.advisory(ctx, looked.engine, found[0].Advisory); err != nil {
		answer.Complete = false
		answer.Problems = append(answer.Problems, outside("the text of the advisory: "+err.Error()))
		answer.add("The text of the advisory is missing or not whole.")
	}
	if answer.Earlier = q.earlier(looked.dir, found); len(answer.Earlier) > 0 {
		answer.add("An agent looked at it before. The code may have changed since then.")
	} else {
		answer.add("Mendwire knows no earlier answer about whether it really affects the project. `mendwire triage` asks an AI model, which costs money: a person has to decide that.")
	}
	return answer, ctx.Err()
}

func (q *questions) advisory(ctx context.Context, engine *scan.Engine, known model.Advisory) (*advisory, error) {
	described := &advisory{
		ID: outside(known.ID), Aliases: outsideAll(known.Aliases[:min(len(known.Aliases), mostVulnerabilities)]), Severity: known.Severity.String(),
		URL: outside(known.URL), Briefing: outside(known.Briefing), Summary: outside(known.Summary),
	}
	if !known.Published.IsZero() {
		described.Published = known.Published.UTC().Format(time.DateOnly)
	}
	if known.Exploited != nil {
		described.ExploitedSince, described.Ransomware = outside(cmp.Or(known.Exploited.Added, "an unknown day")), known.Exploited.Ransomware
	}
	if known.EPSS != nil {
		described.Chance = fmt.Sprintf("%.1f%%", known.EPSS.Score*100)
	}
	details := source.Details(engine.Sources)
	if details == nil {
		return described, nil
	}
	text, err := details(ctx, known)
	described.Text = outside(text)
	return described, err
}

// earlier returns the newest answer about each package, from the journals of this
// computer. Only a person can turn these on.
func (q *questions) earlier(dir string, found []model.Finding) []earlier {
	if q.journals.Folder == "" {
		return nil
	}
	runs, err := q.journals.Runs(time.Now())
	if err != nil {
		return nil
	}
	var answers []earlier
	known := map[string]bool{}
	for _, run := range runs {
		if run.Start.Command != "triage" || run.Start.Folder != fromHome(dir) {
			continue
		}
		for _, answer := range run.Answers {
			index := slices.IndexFunc(found, func(finding model.Finding) bool {
				component := finding.Component
				return component.Ecosystem == answer.Ecosystem && component.Name == answer.Package && slices.Contains(answer.Versions, component.Version) && hasID(finding, answer.Vulnerability)
			})
			if index < 0 || known[found[index].Component.Key()] {
				continue
			}
			known[found[index].Component.Key()] = true
			answers = append(answers, earlier{
				Package: outside(found[index].Component.String()), Verdict: outside(answer.Verdict), Priority: outside(answer.Priority),
				Reason: outside(answer.Reason), Proof: outsideAll(answer.Proof), Asked: run.Started.UTC().Format(time.DateOnly),
			})
		}
	}
	return answers[:min(len(answers), mostPackages)]
}

type updateQuestion struct {
	Folder     string `json:"folder"`
	Package    string `json:"package"`
	Everything bool   `json:"everything"`
}

type updateAnswer struct {
	said
	Updates []update `json:"updates,omitempty"`
	More    int      `json:"more_updates,omitempty"`
	// WithoutFix lists what counts, and has no update yet.
	WithoutFix []outside `json:"without_a_fix,omitempty"`
}

type update struct {
	Name      outside   `json:"name"`
	Ecosystem outside   `json:"ecosystem"`
	Files     []outside `json:"files"`
	Steps     []step    `json:"steps"`
	Resolves  []outside `json:"resolves"`
}

type step struct {
	From []outside `json:"from"`
	To   outside   `json:"to_at_least"`
}

func (q *questions) planUpdate(ctx context.Context, question updateQuestion) (updateAnswer, error) {
	looked, err := q.look(ctx, question.Folder)
	if err != nil {
		return updateAnswer{}, err
	}
	defer looked.root.Close()
	options := fixOptions{all: question.Everything}
	if question.Package != "" {
		options.packages = []string{question.Package}
		if checkNames(options.packages, looked.result.Found) != nil {
			return updateAnswer{}, errors.New("this package or runtime is not among those that were checked in this folder")
		}
	}
	answer := updateAnswer{said: looked.say()}
	answer.notice(looked.result.Notices)
	plans := options.plans(looked.cfg, looked.result)
	for _, plan := range plans[:min(len(plans), mostPackages)] {
		answer.Updates = append(answer.Updates, describePlan(plan))
	}
	if answer.More = len(plans) - len(answer.Updates); answer.More > 0 {
		answer.add(report.Count(answer.More, "update") + " did not fit in the list: `mendwire fix --dry-run` shows all.")
	}
	left := options.named(looked.result)
	if !question.Everything {
		left.Findings = left.Failing(looked.cfg.Threshold(), false)
	}
	var names []string
	for _, finding := range left.Findings {
		if name := finding.Component.String() + ": " + finding.Advisory.ID; !scan.HasUpdate(finding) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	answer.WithoutFix = outsideAll(names[:min(len(names), mostPackages)])
	switch {
	case len(plans) > 0:
		answer.add(report.Count(len(plans), "update") + " to make. `mendwire fix` makes all, and `mendwire fix --package NAME` makes one. Both change files, so ask the person first, and run the tests after it.")
	case question.Everything || looked.result.Components == 0:
		answer.add("There is nothing to update.")
	default:
		answer.add("Nothing that counts against the project has an update.")
	}
	if len(names) > 0 {
		answer.add(report.Count(len(names), "vulnerability") + " without a fix yet: an update does not help there.")
	}
	return answer, nil
}

func describePlan(plan fix.Plan) update {
	described := update{Name: outside(plan.Name), Ecosystem: outside(plan.Ecosystem)}
	var files, resolves []string
	for _, target := range plan.Targets {
		files = append(files, target.Path)
	}
	for _, finding := range plan.Findings {
		if !slices.Contains(resolves, finding.Advisory.ID) {
			resolves = append(resolves, finding.Advisory.ID)
		}
	}
	if more := len(files) - mostFiles; more > 0 {
		files = append(files[:mostFiles], fmt.Sprintf("and %d more", more))
	}
	if more := len(resolves) - mostVulnerabilities; more > 0 {
		resolves = append(resolves[:mostVulnerabilities], fmt.Sprintf("and %d more", more))
	}
	described.Files, described.Resolves = outsideAll(files), outsideAll(resolves)
	for _, part := range plan.Steps() {
		described.Steps = append(described.Steps, step{From: outsideAll(part.From), To: outside(part.To)})
	}
	return described
}
