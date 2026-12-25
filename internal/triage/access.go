package triage

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/traces"
)

// No rule can know who may see what. So a lead first lists the entries of a project:
// the places where data from outside comes in, and who should be allowed to use each.
// Then one agent looks for a missing check behind each entry, and a second one tries to
// prove wrong what the first one found.

// MissingCheck is the ID of the only problem that is found in this way.
const MissingCheck = scanner.Access + "/missing-check"

// aboutMissing explains it to people.
const (
	missingTitle = "Somebody can use this who should not"
	missingURL   = "https://mendwire.dev/what-it-checks#missing-access-checks"
)

// Entry is a place where data from outside comes in.
type Entry struct {
	File string `json:"file"`
	Line int    `json:"line"`
	// Text is copied from the line.
	Text string `json:"text"`
	// Name says what it is, such as "GET /orders/:id".
	Name string `json:"name"`
	// Who should be allowed to use it, such as "the customer who placed the order".
	Who string `json:"who"`
}

const (
	maxEntryName = 120 // characters
	maxEntryWho  = 200
	maxEntryText = 400
	// maxEntries is how many entries one project can have. More would be a mistake of
	// the lead, or somebody who wants to fill the results.
	maxEntries = 2000
	// maxNewEntries is how many one answer of the lead can add. The files of the
	// others count as not read, so the next run goes on there.
	maxNewEntries = 150
	// maxFiles is how many files one question to the lead is about.
	maxFiles = 200
)

// Validate checks the form, also of what was saved.
func (e Entry) Validate() error {
	text := func(name, value string, most int) error {
		switch {
		case strings.TrimSpace(value) == "":
			return fmt.Errorf("%s is missing", name)
		case utf8.RuneCountInString(value) > most:
			return fmt.Errorf("%s is longer than %d characters", name, most)
		case redact.Text(value) != value:
			return fmt.Errorf("%s contains something that looks like a password or key", name)
		}
		return nil
	}
	if !filepath.IsLocal(e.File) || e.Line < 1 {
		return fmt.Errorf("%s:%d is not a line of the project", e.File, e.Line)
	}
	return errors.Join(text("text", e.Text, maxEntryText), text("name", e.Name, maxEntryName), text("who", e.Who, maxEntryWho))
}

// question is the entry in the way in which a Judge asks about places.
func (e Entry) question() model.Weakness {
	return model.Weakness{
		Tool: scanner.Access, Rule: strings.TrimPrefix(MissingCheck, scanner.Access+"/"), File: e.File, Line: e.Line,
		Title: fmt.Sprintf("%s. Who should be allowed to use it: %s", strings.TrimRight(e.Name, "."), e.Who),
	}
}

// entry reports whether the place comes from an Explorer, and not from a rule.
func (i *place) entry() bool { return i.found.Tool == scanner.Access }

// unproven reports whether the second agent still has to look at a mistake.
func (i *place) unproven() bool {
	return i.entry() && i.judgement != nil && i.judgement.Verdict == Real && !i.judgement.Mistake()
}

// Mistake reports whether an answer about an entry counts: it is "real", and a second
// agent could not prove it wrong.
func (j Judgement) Mistake() bool {
	return j.Rule == MissingCheck && j.Verdict == Real && j.Second != nil && !j.Second.missing()
}

// isWay checks the proof of a missing check: it has to show how the data gets from the
// entry to the harm. Nobody can see that in one line that stands alone.
func (j Judgement) isWay() error {
	if len(j.Proof) < 2 {
		return errors.New("a missing check needs the whole way as its proof: first the line where the data comes in, and last the line where it does harm, also when both are the same line")
	}
	if first := path.Clean(filepath.ToSlash(j.Proof[0].File)); first != j.File {
		return fmt.Errorf("the proof has to begin where the data comes in, so its first line has to be in %s and not in %s", j.File, first)
	}
	return nil
}

// anyFile stands for all files, when nobody knows which ones an agent has opened.
const anyFile = ""

// opened writes down which files an agent has opened for its answers.
func opened(places []*place, reply CodeReply) {
	files := reply.Files
	if files == nil {
		files = []string{anyFile}
	}
	for _, item := range places {
		item.files = append(item.files, files...)
	}
}

// behind returns the checksums of all files that an answer depends on.
func (p *Project) behind(item *place) map[string]string {
	sums, err := p.sums()
	if err != nil {
		return nil // so nobody uses the answer again
	}
	if slices.Contains(item.files, anyFile) {
		return map[string]string{anyFile: together(sums)}
	}
	files := append([]string{item.found.File}, item.files...)
	proofs := item.judgement.Proof
	if second := item.judgement.Second; second != nil {
		proofs = slices.Concat(proofs, second.Proof)
	}
	for _, proof := range proofs {
		files = append(files, proof.File)
	}
	read := map[string]string{}
	for _, name := range files {
		name = strings.TrimPrefix(path.Clean("/"+filepath.ToSlash(name)), "/") // an agent may write ./a.js or /a.js
		// Every update changes a list of packages, and that says nothing about this.
		if sum := sums[name]; sum != "" && !Declares(name) {
			read[name] = sum
		}
	}
	return read
}

// unchanged reports whether files still are as they were.
func (p *Project) unchanged(read map[string]string) bool {
	sums, err := p.sums()
	if err != nil || len(read) == 0 {
		return false
	}
	for name, sum := range read {
		if name == anyFile && together(sums) != sum || name != anyFile && sums[name] != sum {
			return false
		}
	}
	return true
}

// together is one checksum of all code.
func together(sums map[string]string) string {
	var all strings.Builder
	for _, name := range slices.Sorted(maps.Keys(sums)) {
		if !Declares(name) {
			fmt.Fprintf(&all, "%q %s\n", name, sums[name])
		}
	}
	return checksum([]byte(all.String()))
}

// EntryQuestion asks for the entries of a project.
type EntryQuestion struct {
	Repository string `json:"-"`
	// Models are as in Question.
	Models []string `json:"-"`
	// Files are those to list the entries of.
	Files []string
	// These are as in CodeQuestion.
	Notes, Organization string   `json:",omitempty"`
	Refused             []string `json:",omitempty"`
}

// EntryReply is what the lead answers.
type EntryReply struct {
	Entries []Entry
	// Unread are files and folders that the lead did not get to.
	Unread  []string
	CostUSD float64
	// Model and Notes are as in Reply.
	Model string
	Notes []string
}

// EntryAsker lets a lead list the entries of the checkout in dir.
type EntryAsker interface {
	ListEntries(ctx context.Context, dir string, question EntryQuestion, budgetUSD float64) (EntryReply, error)
}

// Listed is the list of entries of one project, as the memory keeps it.
type Listed struct {
	Entries []Entry `json:"entries,omitempty"`
	// Files has the checksum of each file that the list covers. When one is new or has
	// changed, the lead reads it again, and only that.
	Files map[string]string `json:"files,omitempty"`
	// Basis is a checksum of what people wrote about the project.
	Basis string `json:"basis,omitempty"`
	// Models are all that had a part in the list.
	Models []string  `json:"models,omitempty"`
	Asked  time.Time `json:"asked,omitzero"`
	// Part is how many files the lead gets at once, after it could not finish more.
	Part int `json:"part,omitempty"`
}

func (l Listed) part() int {
	if l.Part < 1 {
		return maxFiles
	}
	return min(l.Part, maxFiles)
}

// EntryMemory keeps the lists between runs.
type EntryMemory interface {
	Listed(repository string) (Listed, bool)
	SaveListed(repository string, listed Listed)
}

// Explorer looks for mistakes that no rule describes.
type Explorer struct {
	Lead EntryAsker
	// Judge asks about each entry. Its Doubter must be there, because nobody sees a
	// mistake that only one agent has found.
	Judge  *Judge
	Memory EntryMemory // may be nil
}

// With returns an Explorer that spends the money of another budget.
func (e *Explorer) With(budget *Budget) *Explorer {
	other, judge := *e, *e.Judge
	judge.Budget, other.Judge = budget, &judge
	return &other
}

// search is the whole look for missing access checks in a project. One yes covers the
// list of its entries and all questions about them.
func (j *Judge) search(repository string) steer.Job {
	return steer.Job{Kind: steer.Access, Repository: repository, MostUSD: j.Budget.limit}
}

// ExploreRequest describes a project to look at.
type ExploreRequest struct {
	Repository, Dir string
	// These are as in Request.
	Notes, Organization string
	Closed              []string
	// Skip leaves out files, such as tests. It may be nil.
	Skip func(file string) bool
	// Accepted reports whether people decided to live with a missing check there. It
	// may be nil.
	Accepted func(found model.Weakness) bool
}

// Explored is what came out.
type Explored struct {
	Entries    []Entry     `json:"entries,omitempty"`
	Judgements []Judgement `json:"judgements,omitempty"`
	CostUSD    float64     `json:"cost_usd,omitempty"`
	// Accepted counts entries that nobody looked at, because the configuration says so.
	Accepted int `json:"accepted,omitempty"`
	// Unread are files and folders in which nobody looked for entries. A dot stands for
	// the whole project.
	Unread   []string `json:"unread,omitempty"`
	Problems []string `json:"problems,omitempty"`
	// Notes are as in Result.
	Notes []string `json:"notes,omitempty"`
}

// wholeProject is what Unread holds when nobody has read anything.
const wholeProject = "."

// Run lists the entries, and asks about as many as the budget allows. When the context
// ends, it returns what was found until then.
func (e *Explorer) Run(ctx context.Context, request ExploreRequest) (result Explored, err error) {
	request.Notes, request.Organization = redact.Text(request.Notes), redact.Text(request.Organization)
	project, err := Open(request.Dir, request.Closed)
	if err != nil {
		return Explored{Unread: []string{wholeProject}}, err
	}
	defer func() { err = errors.Join(err, project.Close()) }()

	result = e.list(ctx, project, request)
	wanted := CodeRequest{Repository: request.Repository, Dir: request.Dir, Notes: request.Notes, Organization: request.Organization}
	entries := result.Entries
	result.Entries = nil
	for _, entry := range entries {
		if found := entry.question(); request.Accepted != nil && request.Accepted(found) {
			result.Accepted++
		} else {
			result.Entries, wanted.Found = append(result.Entries, entry), append(wanted.Found, found)
		}
	}
	judged, err := e.Judge.run(ctx, project, wanted)
	for i := range judged.Judgements {
		judged.Judgements[i].Read = nil
	}
	result.Judgements = judged.Judgements
	result.CostUSD += judged.CostUSD
	result.Problems = append(result.Problems, judged.Problems...)
	result.Notes = append(result.Notes, judged.Notes...)
	return result, err
}

// list returns the entries of a project. The lead only reads files that are new or
// have changed since the last run.
func (e *Explorer) list(ctx context.Context, project *Project, request ExploreRequest) (result Explored) {
	sums, err := project.sums()
	if err != nil {
		return Explored{Unread: []string{wholeProject}, Problems: []string{"nobody looked for missing access checks: " + redact.Text(err.Error())}}
	}
	leftOut := func(name string) bool {
		return !project.shows(name) || !mayHaveEntries(name) || request.Skip != nil && request.Skip(name)
	}
	maps.DeleteFunc(sums, func(name, _ string) bool { return leftOut(name) })
	known := e.recall(request)
	maps.DeleteFunc(known.Files, func(name, _ string) bool { return sums[name] == "" })
	var open []string
	for _, name := range slices.Sorted(maps.Keys(sums)) {
		if known.Files[name] != sums[name] {
			open = append(open, name)
		}
	}
	// What a line was about may have changed with its file. The list still has it until
	// the lead has read that file again.
	entries := project.still(known.Entries, sums)
	left := open
	if len(open) > 0 && e.Judge.Steer.Allow(ctx, e.Judge.search(request.Repository)) == nil {
		fresh, err := e.askAll(ctx, project, request, open, &known)
		left, result.CostUSD, result.Notes = fresh.Unread, fresh.CostUSD, fresh.Notes
		if err != nil {
			result.Problems = append(result.Problems, "the list of the places where data comes in is not complete: "+redact.Text(err.Error()))
		}
		read := slices.DeleteFunc(slices.Clone(open), func(name string) bool { return slices.Contains(left, name) })
		entries = merge(entries, fresh.Entries, read)
		for _, name := range read {
			known.Files[name] = sums[name]
		}
	}
	if len(entries) > maxEntries {
		result.Problems = append(result.Problems, fmt.Sprintf("the project has more than %d places where data comes in, and nobody looks at the others", maxEntries))
		for _, entry := range entries[maxEntries:] { // or the next run would take their files for read
			if delete(known.Files, entry.File); !slices.Contains(left, entry.File) {
				left = append(left, entry.File)
			}
		}
		slices.Sort(left)
		entries = entries[:maxEntries]
	}
	known.Entries = entries
	if e.Memory != nil {
		e.Memory.SaveListed(request.Repository, known)
	}
	result.Entries = entries
	if len(left) > 0 && len(left) == len(sums) {
		left = []string{wholeProject}
	}
	// Closed files can hold entries that no agent may see, and nobody reads huge ones.
	for _, name := range slices.Sorted(slices.Values(slices.Concat(slices.Collect(maps.Keys(project.closed)), project.large))) {
		if !leftOut(name) {
			left = append(left, name)
		}
	}
	result.Unread = left
	return result
}

// noEntries are types of files that hold no code: styles, data, settings, pictures and
// the like. The function behind an address is never in one of them.
var noEntries = map[string]bool{
	".css": true, ".scss": true, ".sass": true, ".less": true, ".csv": true, ".tsv": true, ".txt": true, ".snap": true,
	".map": true, ".po": true, ".pot": true, ".lock": true, ".log": true, ".pem": true, ".crt": true, ".ics": true,
	".json": true, ".jsonl": true, ".yaml": true, ".yml": true, ".toml": true, ".ini": true, ".cfg": true, ".conf": true, ".xml": true, ".parquet": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".avif": true, ".ico": true, ".pdf": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp3": true, ".mp4": true, ".mov": true, ".webm": true, ".wav": true, ".ogg": true, ".zip": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true, ".jar": true, ".war": true,
	".wasm": true, ".so": true, ".dll": true, ".dylib": true, ".exe": true, ".bin": true, ".db": true, ".sqlite": true, ".psd": true, ".onnx": true,
}

func mayHaveEntries(name string) bool {
	kind := strings.ToLower(path.Ext(name))
	return !noEntries[kind] && (kind == "" || kind != strings.ToLower(path.Base(name))) // .gitignore holds settings too
}

// recall returns the saved list when it still holds, or an empty one.
func (e *Explorer) recall(request ExploreRequest) Listed {
	fresh := Listed{
		Files: map[string]string{}, Asked: e.Judge.Now().UTC().Truncate(time.Second), Basis: checksum([]byte(request.Notes)),
	}
	if e.Memory == nil {
		return fresh
	}
	saved, known := e.Memory.Listed(request.Repository)
	age := e.Judge.Now().Sub(saved.Asked)
	other := func(name string) bool { return !oneOf(e.Judge.Models, name) }
	if !known || saved.Files == nil || slices.ContainsFunc(saved.Models, other) || saved.Basis != fresh.Basis || age < 0 || age >= MaxAge {
		return fresh
	}
	saved.Files, saved.Models = maps.Clone(saved.Files), slices.Clone(saved.Models)
	return saved
}

// still returns the entries whose lines are still there.
func (p *Project) still(entries []Entry, files map[string]string) []Entry {
	var held []Entry
	for _, entry := range entries {
		if files[entry.File] == "" {
			continue
		}
		checked, err := p.entry(entry)
		if err == nil && !slices.ContainsFunc(held, checked.sameLine) {
			held = append(held, checked)
		}
	}
	return held
}

func (e Entry) sameLine(other Entry) bool { return e.File == other.File && e.Line == other.Line }

// entry looks up the line of an entry, and corrects its number.
func (p *Project) entry(entry Entry) (Entry, error) {
	entry.Name, entry.Who = tidy(entry.Name), tidy(entry.Who)
	line, err := p.line(Proof{File: entry.File, Line: entry.Line, Text: entry.Text})
	if err != nil {
		return entry, err
	}
	entry.File, entry.Line, entry.Text = line.File, line.Line, line.Text
	if text := []rune(line.Text); len(text) > maxEntryText { // the start is enough to find it again
		entry.Text = string(text[:maxEntryText])
	}
	return entry, entry.Validate()
}

// merge puts the entries that the lead found in the files that it has read in the place
// of the old ones there. When it found one again, the old words stay: other words would
// be another question, and cost money. That needs a line that is there only once.
func merge(old, fresh []Entry, read []string) []Entry {
	type line struct{ file, text string }
	count, before := map[line]int{}, map[line]Entry{}
	for _, entry := range old {
		count[line{entry.File, entry.Text}]++
		before[line{entry.File, entry.Text}] = entry
	}
	again := map[line]int{}
	for _, entry := range fresh {
		again[line{entry.File, entry.Text}]++
	}
	for i, entry := range fresh {
		if key := (line{entry.File, entry.Text}); count[key] == 1 && again[key] == 1 {
			fresh[i].Name, fresh[i].Who = before[key].Name, before[key].Who
		}
	}
	kept := slices.DeleteFunc(slices.Clone(old), func(entry Entry) bool { return slices.Contains(read, entry.File) })
	return append(fresh, kept...) // nobody has looked at the new ones yet
}

// askAll lets the lead read files, some at a time. It stops early when half of the money
// is gone, because a list alone finds no mistake. It returns the entries in the files, and
// which files it did not get to. When it cannot finish some of them, it still goes on, or
// one file could keep it from all those behind it.
func (e *Explorer) askAll(ctx context.Context, project *Project, request ExploreRequest, open []string, known *Listed) (all EntryReply, err error) {
	for len(open) > 0 && all.CostUSD < e.Judge.Budget.limit/2 {
		part := open[:min(len(open), known.part())]
		budget := e.Judge.Budget.take(false)
		if budget == 0 {
			break // the others wait for a later run
		}
		found, problem := e.ask(ctx, project, request, part, budget)
		e.Judge.Budget.settle(budget, found.CostUSD)
		all.CostUSD += found.CostUSD
		all.Entries, all.Unread, open = append(all.Entries, found.Entries...), append(all.Unread, found.Unread...), open[len(part):]
		for _, note := range found.Notes {
			if !slices.Contains(all.Notes, note) { // it can be the same for each part
				all.Notes = append(all.Notes, note)
			}
		}
		if len(found.Unread) < len(part) && found.Model != "" && !slices.Contains(known.Models, found.Model) {
			known.Models = append(known.Models, found.Model)
		}
		if problem == nil {
			continue
		}
		err = problem
		if !errors.Is(problem, ErrUnfinished) && len(found.Unread) == len(part) || ctx.Err() != nil {
			break // it would go wrong again
		}
		if errors.Is(problem, ErrUnfinished) && budget >= e.Judge.Budget.Most() { // so many are too many for this model and its limit
			known.Part = max(1, len(part)/2)
		}
	}
	all.Unread = append(all.Unread, open...)
	return all, err
}

// ask lets the lead read some files, and tells it once what is wrong with its list. It
// returns only what holds, and all that it cost.
func (e *Explorer) ask(ctx context.Context, project *Project, request ExploreRequest, files []string, budget float64) (list EntryReply, err error) {
	question := EntryQuestion{Repository: request.Repository, Models: e.Judge.Models, Files: files, Notes: request.Notes, Organization: request.Organization}
	ctx, span := traces.Begin(ctx, request.Repository, "question: the places where data comes in")
	span.Set(traces.Given, question)
	defer func() {
		span.Set(traces.CameOut, list.Entries)
		span.End(err)
	}()
	for attempt := 1; ; attempt++ {
		reply, err := e.Lead.ListEntries(ctx, request.Dir, question, budget-list.CostUSD)
		list.CostUSD += reply.CostUSD
		list.Model, list.Notes = reply.Model, append(list.Notes, reply.Notes...)
		if err != nil {
			list.Entries, list.Unread = nil, files
			return list, err
		}
		var refused []string
		list.Entries, list.Unread, refused = project.entries(reply, files)
		if len(refused) > 0 && attempt < attempts && budget-list.CostUSD >= LeastBudget {
			question.Refused, question.Models = refused, from(question.Models, reply.Model) // the same one hears what was wrong
			continue
		}
		if len(refused) > 0 {
			err = fmt.Errorf("%s in the list did not pass Mendwire's checks, such as %s", report.Count(len(refused), "place"), refused[0])
		}
		return list, err
	}
}

// entries checks the answer of the lead. It returns the entries that hold, the files
// that nobody has read well enough, and what is wrong with the other entries.
func (p *Project) entries(reply EntryReply, asked []string) (held []Entry, unread, refused []string) {
	missed := map[string]bool{}
	for _, name := range asked {
		missed[name] = slices.ContainsFunc(reply.Unread, func(folder string) bool { return within(name, folder) })
	}
	for _, entry := range reply.Entries {
		checked, err := p.entry(entry)
		if err != nil {
			refused = append(refused, redact.Text(report.Shorten(fmt.Sprintf("%s:%d: %v", tidy(entry.File), entry.Line, err), maxReason)))
		}
		_, wanted := missed[checked.File]
		same := slices.IndexFunc(held, checked.sameLine)
		switch {
		case !wanted: // such as a test, or a file that has not changed
		case err != nil || same < 0 && len(held) == maxNewEntries:
			missed[checked.File] = true
		case same >= 0: // one line can stand for several
			held[same].Name = report.Shorten(held[same].Name+", "+checked.Name, maxEntryName)
			held[same].Who = report.Shorten(held[same].Who+"; "+checked.Who, maxEntryWho)
		default:
			held = append(held, checked)
		}
	}
	for _, name := range asked {
		if missed[name] {
			unread = append(unread, name)
		}
	}
	return held, unread, refused
}

// within reports whether a file is in a folder, or is the file itself.
func within(name, folder string) bool {
	folder = path.Clean(strings.TrimRight(filepath.ToSlash(strings.TrimSpace(folder)), "*"))
	return folder == wholeProject || folder == name || strings.HasPrefix(name, folder+"/")
}

// Validate checks the form, because another process wrote it.
func (e Explored) Validate() error {
	var problems []error
	if len(e.Entries) > maxEntries || len(e.Judgements) > len(e.Entries) {
		problems = append(problems, errors.New("there are too many places where data comes in"))
	}
	for _, entry := range e.Entries[:min(len(e.Entries), maxEntries)] {
		if err := entry.Validate(); err != nil {
			problems = append(problems, fmt.Errorf("the place %s:%d: %w", entry.File, entry.Line, err))
		}
	}
	for _, judgement := range e.Judgements[:min(len(e.Judgements), maxEntries)] {
		err := judgement.Validate()
		if err == nil && judgement.Rule != MissingCheck {
			err = fmt.Errorf("%q is another problem", judgement.Rule)
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("the answer about %s:%d: %w", judgement.File, judgement.Line, err))
		}
	}
	return errors.Join(problems...)
}

// Of returns the answer about an entry, or nil when nobody has looked at it. A mistake
// that no second agent has looked at is none yet.
func (e Explored) Of(entry Entry) *Judgement {
	index := slices.IndexFunc(e.Judgements, func(one Judgement) bool { return one.about(entry.question()) })
	if index < 0 || e.Judgements[index].Verdict == Real && !e.Judgements[index].Mistake() {
		return nil
	}
	return &e.Judgements[index]
}

// Waiting returns the entries that nobody has looked at.
func (e Explored) Waiting() []Entry {
	return slices.DeleteFunc(slices.Clone(e.Entries), func(entry Entry) bool { return e.Of(entry) != nil })
}

// Complete reports whether finding nothing means that there is nothing.
func (e Explored) Complete() bool { return len(e.Unread) == 0 && len(e.Waiting()) == 0 }

// Unknown returns what reports whether a file can have a mistake that this run did not
// see.
func (e Explored) Unknown() func(file string) bool {
	waiting := map[string]bool{}
	for _, entry := range e.Waiting() {
		waiting[entry.File] = true
	}
	return func(file string) bool {
		return waiting[file] || slices.ContainsFunc(e.Unread, func(folder string) bool { return within(file, folder) })
	}
}

// Mistakes returns what counts as a problem in the project's own files. The severity is
// always the same, because no agent sets it.
func (e Explored) Mistakes() []model.Weakness {
	var found []model.Weakness
	for _, entry := range e.Entries {
		if judgement := e.Of(entry); judgement != nil && judgement.Mistake() {
			mistake := entry.question()
			mistake.Title, mistake.URL, mistake.Severity = missingTitle, missingURL, model.SeverityHigh
			found = append(found, mistake)
		}
	}
	return found
}

// Table lists the mistakes, and then the entries about which the agents are not sure, in
// at most size characters. It returns "" when there is none.
func (e Explored) Table(repository, commit string, size int) string {
	named := mixed(e.Judgements)
	var rows []string
	for _, kind := range []struct {
		verdict CodeVerdict
		text    string
	}{{Real, "a check is missing"}, {Unclear, "not sure"}} {
		for _, entry := range e.Entries {
			if judgement := e.Of(entry); judgement != nil && judgement.Verdict == kind.verdict {
				rows = append(rows, fmt.Sprintf("| %s | %s in %s | %s | %s |\n", kind.text, report.Escape(entry.Name),
					linkTo(repository, commit, entry.File, entry.Line), report.Escape(entry.Who), judgement.why(repository, commit, named)))
			}
		}
	}
	return fitting("| The agents say | Place | Who should be allowed to use it | Why |\n| --- | --- | --- | --- |\n", rows, size)
}

// Rest says in Markdown which entries are fine, and what nobody has looked at, with at
// most limit names in each list. It returns "" when there is nothing to say.
func (e Explored) Rest(repository, commit string, limit int) string {
	var out strings.Builder
	fine := 0
	for _, entry := range e.Entries {
		if judgement := e.Of(entry); judgement != nil && judgement.Verdict == Harmless {
			fine++
		}
	}
	if fine > 0 {
		fmt.Fprintf(&out, "An agent found no missing check behind %s.\n", report.Count(fine, "other place"))
	}
	if e.Accepted > 0 {
		fmt.Fprintf(&out, "The configuration accepts %s.\n", report.Count(e.Accepted, "place"))
	}
	list := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		if out.Len() > 0 {
			out.WriteString("\n")
		}
		out.WriteString(title + "\n\n")
		for _, item := range items[:min(len(items), limit)] {
			fmt.Fprintf(&out, "- %s\n", item)
		}
		if more := len(items) - limit; more > 0 {
			fmt.Fprintf(&out, "- and %d more\n", more)
		}
	}
	var waiting, unread []string
	for _, entry := range e.Waiting() {
		waiting = append(waiting, report.Escape(entry.Name)+" in "+linkTo(repository, commit, entry.File, entry.Line))
	}
	for _, name := range e.Unread {
		if name == wholeProject {
			name = "all of the code"
		} else {
			name = report.Code(name)
		}
		unread = append(unread, name)
	}
	list("Nobody has finished looking at these places yet:", waiting)
	list("Nobody has read these files to look for such places:", unread)
	return out.String()
}
