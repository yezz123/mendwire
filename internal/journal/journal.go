// Package journal writes down what Mendwire does, so that the dashboard can show
// it: the commands, the turns and tokens of the agents, their answers, the
// updates, the pull requests and the log.
//
// It is off until a person turns it on, and stays on the computer. A workflow on
// GitHub can keep its own for the dashboard, which trusts it less. An entry
// holds names and numbers, never a prompt, a line of a project's code or a key.
// A journal can be nil. Then nothing is written, so nobody has to check.
package journal

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/steer"
)

const (
	suffix = ".jsonl"
	// beat is how often a running command shows that it still works.
	beat = 10 * time.Second
	// maxFile is the most that one command writes. A run of a day needs less.
	maxFile = 32 << 20
	// keep and maxAge limit what stays on the disk.
	keep   = 1000
	maxAge = 90 * 24 * time.Hour

	maxText  = 600 // characters of a reason or a problem
	maxName  = 200 // characters of a name or a path
	maxItems = 20  // versions, vulnerabilities or places in one entry

	maxWeaknesses = 200 // problems in the files of one repository
)

// Journal is the file of one command.
type Journal struct {
	mu      sync.Mutex
	file    *os.File
	written int
	works   int
	stop    chan struct{}
	now     func() time.Time
	// numbersOnly is as in Start.
	numbersOnly bool
}

// Folder returns where the journals are, or "" for none. A person can name a
// folder, or write "off". Otherwise the usual folder counts, once Create has
// made it.
func Folder(named string) string {
	switch named {
	case "off":
		return ""
	case "":
		usual := Usual()
		if info, err := os.Lstat(usual); usual == "" || err != nil || !info.IsDir() {
			return ""
		}
		return usual
	}
	folder, err := filepath.Abs(named)
	if err != nil {
		return ""
	}
	return folder
}

// Usual returns the folder for a person who named none, or "" when this computer
// has no place for it. It is never in a checkout, where a stranger could write.
func Usual() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "mendwire", "journal")
}

// Create turns the journal on.
func Create(folder string) error { return os.MkdirAll(folder, 0o700) }

// Forget deletes everything that was written, and turns the usual folder off. It
// only deletes files that a journal has made.
func Forget(folder string) error {
	names, err := files(folder)
	if err != nil {
		return err
	}
	var problems []error
	for _, name := range names {
		problems = append(problems, os.Remove(filepath.Join(folder, name)))
	}
	if err := os.Remove(folder); !errors.Is(err, fs.ErrNotExist) { // it fails when something else is in there
		problems = append(problems, err)
	}
	return errors.Join(problems...)
}

// Open begins the journal of one command. Without a folder there is none.
func Open(folder string, start Start) (*Journal, error) {
	if folder == "" {
		return nil, nil //nolint:nilnil // a nil journal is a journal that is off
	}
	if err := Create(folder); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tidy(folder, now)
	name := now.Format("20060102T150405Z") + "-" + strings.ToLower(rand.Text()[:8]) + suffix
	file, err := os.OpenFile(filepath.Join(folder, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	j := &Journal{file: file, stop: make(chan struct{}), now: time.Now, numbersOnly: start.NumbersOnly}
	go j.alive(file.Name())
	j.write(Entry{Start: &start})
	return j, nil
}

// alive touches the file, which tells a command that works from one that was
// killed.
func (j *Journal) alive(path string) {
	ticker := time.NewTicker(beat)
	defer ticker.Stop()
	for {
		select {
		case <-j.stop:
			return
		case now := <-ticker.C:
			_ = os.Chtimes(path, now, now)
		}
	}
}

// Close writes how the command ended.
func (j *Journal) Close(exit int, problem error) error {
	if j == nil {
		return nil
	}
	end := End{Exit: exit}
	if problem != nil {
		end.Error = problem.Error()
	}
	j.write(Entry{End: &end})
	close(j.stop)
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.file.Close()
}

// write adds one line. What Mendwire does must not fail because of its journal,
// so a full disk only costs the entry.
func (j *Journal) write(entry Entry) {
	if j == nil {
		return
	}
	if j.numbersOnly {
		entry.hide()
	}
	entry.clean()
	entry.Time = j.now().UTC()
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.written += len(line) + 1; j.written > maxFile && entry.End == nil {
		return
	}
	_, _ = j.file.Write(append(line, '\n'))
}

// Repository writes down a repository that was checked.
func (j *Journal) Repository(checked Repository) { j.write(Entry{Repository: &checked}) }

// Weaknesses writes down the problems in a project's own files, which have to be
// sorted. Of very many, it keeps the most severe ones. It comes before Repository,
// which says that the earlier ones are old.
func (j *Journal) Weaknesses(repository string, found []model.Weakness) {
	for _, one := range found[:min(len(found), maxWeaknesses)] {
		j.write(Entry{Weakness: &Weakness{repository, one}})
	}
}

// Answer writes down what the agent found out about a vulnerability.
func (j *Journal) Answer(answer Answer) { j.write(Entry{Answer: &answer}) }

// Update writes down an update that was tried.
func (j *Journal) Update(update Update) { j.write(Entry{Update: &update}) }

// Pull writes down what happened to a pull request.
func (j *Journal) Pull(pull Pull) { j.write(Entry{Pull: &pull}) }

// Work is one piece of work for a model. Like a journal, it can be nil.
type Work struct {
	journal *Journal
	id      int
}

// Begin writes down that a model gets something to do.
func (j *Journal) Begin(job Job) *Work {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	j.works++
	job.Work = j.works
	j.mu.Unlock()
	j.write(Entry{Job: &job})
	return &Work{j, job.Work}
}

// ID returns the number of the work in its journal, or 0 without a journal.
func (w *Work) ID() int {
	if w == nil {
		return 0
	}
	return w.id
}

// Turn writes down one request to the model.
func (w *Work) Turn(turn Turn) {
	if w != nil {
		turn.Work = w.id
		w.journal.write(Entry{Turn: &turn})
	}
}

// Tool writes down the use of a tool.
func (w *Work) Tool(tool Tool) {
	if w != nil {
		tool.Work = w.id
		w.journal.write(Entry{Tool: &tool})
	}
}

// End writes down how the work ended. The cost is unknown when the model has no
// price.
func (w *Work) End(costUSD float64, unknown bool, problem error) {
	if w == nil {
		return
	}
	done := Done{Work: w.id, CostUSD: costUSD, Unknown: unknown, Stopped: errors.Is(problem, steer.ErrStopped)}
	if problem != nil {
		done.Error = problem.Error()
	}
	w.journal.write(Entry{Done: &done})
}

// noReason stands for an error in a journal with numbers only. Without any text,
// what failed would look as if it had worked.
const noReason = "The journal of an eval does not say why."

// telling are the values of a message that say nothing about a question.
var telling = []string{"repository", "model", "arm"}

// hide takes out everything that can name a package or a file, or repeat a part of
// a request, as the error of a provider can. The tokens, the costs, the times and
// the names of the tools stay.
func (e *Entry) hide() {
	reason := func(text *string) {
		if *text != "" {
			*text = noReason
		}
	}
	if e.End != nil {
		reason(&e.End.Error)
	}
	if e.Log != nil {
		e.Log.Values = slices.DeleteFunc(slices.Clone(e.Log.Values), func(v Value) bool { return !slices.Contains(telling, v.Name) })
	}
	if e.Job != nil {
		e.Job.Subject = ""
	}
	if e.Turn != nil {
		reason(&e.Turn.Error)
	}
	if e.Tool != nil {
		e.Tool.Target = ""
	}
	if e.Done != nil {
		reason(&e.Done.Error)
	}
	e.Repository, e.Weakness, e.Answer, e.Update, e.Pull = nil, nil, nil, nil, nil // an eval writes none
}

// The highest numbers that anybody believes. Without them, a broken journal could
// make a sum that no answer can hold.
const (
	maxNumber = 1_000_000_000_000
	maxAmount = 1_000_000_000.0 // dollars, or seconds
)

// clean makes the texts of an entry short and safe to keep, and its numbers
// possible. They can come from a project, a model or a provider, which may repeat
// a key.
func (e *Entry) clean() {
	number := func(numbers ...*int) {
		for _, n := range numbers {
			*n = min(max(*n, 0), maxNumber)
		}
	}
	amount := func(amounts ...*float64) {
		for _, a := range amounts {
			*a = min(max(*a, 0), maxAmount)
		}
	}
	name := func(texts ...*string) {
		for _, text := range texts {
			*text = tidyText(*text, maxName)
		}
	}
	list := func(texts *[]string) {
		*texts = slices.Clone((*texts)[:min(len(*texts), maxItems)])
		for i := range *texts {
			name(&(*texts)[i])
		}
	}
	long := func(text *string) { *text = tidyText(*text, maxText) }
	if e.Start != nil {
		name(&e.Start.Command, &e.Start.Version, &e.Start.Project)
		if e.Start.Folder != tidyText(e.Start.Folder, maxText) { // what is left could be the way to another project
			e.Start.Folder = ""
		}
	}
	if e.End != nil {
		long(&e.End.Error)
	}
	if e.Log != nil {
		name(&e.Log.Level)
		long(&e.Log.Message)
		e.Log.Values = slices.Clone(e.Log.Values[:min(len(e.Log.Values), maxItems)])
		for i := range e.Log.Values {
			name(&e.Log.Values[i].Name)
			long(&e.Log.Values[i].Text)
		}
	}
	if e.Job != nil {
		name(&e.Job.Kind, &e.Job.Repository, &e.Job.Subject, &e.Job.Model, &e.Job.Runs)
		amount(&e.Job.BudgetUSD)
	}
	if e.Turn != nil {
		name(&e.Turn.Agent, &e.Turn.Model)
		long(&e.Turn.Error)
		number(&e.Turn.Turns, &e.Turn.Usage.Input, &e.Turn.Usage.Cached, &e.Turn.Usage.Output)
		amount(&e.Turn.CostUSD, &e.Turn.Seconds)
	}
	if e.Tool != nil {
		name(&e.Tool.Agent, &e.Tool.Name, &e.Tool.Target)
		number(&e.Tool.Characters)
	}
	if e.Done != nil {
		long(&e.Done.Error)
		amount(&e.Done.CostUSD)
	}
	if e.Repository != nil {
		name(&e.Repository.Name, &e.Repository.Commit, &e.Repository.Folder)
		long(&e.Repository.Error)
		list(&e.Repository.Problems)
		list(&e.Repository.Looked)
		number(&e.Repository.Findings, &e.Repository.Urgent, &e.Repository.Updates, &e.Repository.Waiting, &e.Repository.Later, &e.Repository.Weaknesses)
		amount(&e.Repository.Seconds)
	}
	if e.Weakness != nil {
		name(&e.Weakness.Repository, &e.Weakness.Tool, &e.Weakness.Rule, &e.Weakness.File, &e.Weakness.URL, &e.Weakness.Commit)
		long(&e.Weakness.Title)
		number(&e.Weakness.Line)
	}
	if e.Answer != nil {
		name(&e.Answer.Repository, &e.Answer.Vulnerability, &e.Answer.Package, &e.Answer.Ecosystem, &e.Answer.Verdict, &e.Answer.Reach, &e.Answer.Priority)
		long(&e.Answer.Reason)
		list(&e.Answer.Versions)
		list(&e.Answer.Proof)
	}
	if e.Update != nil {
		name(&e.Update.Repository, &e.Update.Package, &e.Update.Ecosystem, &e.Update.From, &e.Update.To, &e.Update.Status, &e.Update.TestsBefore, &e.Update.TestsAfter)
		long(&e.Update.Reason)
		list(&e.Update.Vulnerabilities)
	}
	if e.Pull != nil {
		name(&e.Pull.Repository, &e.Pull.Package, &e.Pull.Status, &e.Pull.URL)
		long(&e.Pull.Reason)
	}
}

func tidyText(text string, limit int) string {
	return report.Shorten(report.Plain(redact.Text(text)), limit) // cut last, because half a key looks like none
}

var fileName = regexp.MustCompile(`^\d{8}T\d{6}Z-[a-z0-9]{8}\.jsonl$`)

// files lists the journals in a folder, the oldest first.
func files(folder string) ([]string, error) {
	entries, err := os.ReadDir(folder)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var names []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && fileName.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names) // the names start with the time
	return names, err
}

// tidy deletes the journals that nobody needs any more.
func tidy(folder string, now time.Time) {
	names, _ := files(folder)
	oldest := now.Add(-maxAge).Format("20060102T150405Z")
	for i, name := range names {
		if cmp.Compare(name, oldest) < 0 || i <= len(names)-keep {
			_ = os.Remove(filepath.Join(folder, name))
		}
	}
}
