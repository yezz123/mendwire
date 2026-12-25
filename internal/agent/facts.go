package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/memory"
)

// notKept starts what the lead hears about a fact that nobody will read.
const notKept = failed + "the fact was not kept: "

// page is a file as an agent may read it, or why it may not.
type page struct {
	name          string
	lines, proofs []string
	err           error
}

func (w *workspace) page(file string) page {
	name, lines, err := w.lines(file)
	p := page{name: name, lines: lines, proofs: make([]string, len(lines)), err: err}
	for i, line := range lines {
		p.proofs[i] = memory.ProofOf(name, line)
	}
	return p
}

// Check looks up the line behind a fact about the project in dir, as a team does
// before its agents get the fact. An eval asks before it pays for a team.
func Check(dir string, fact memory.Fact) (memory.Fact, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return memory.Fact{}, err
	}
	defer root.Close()
	return (&workspace{root: root}).check(fact, map[string]page{})
}

// check looks for the line behind a fact where an agent would read it, so a fact
// can say nothing about a file that stays closed. That is the line with the proof,
// or with the quote when the fact is new. It returns the fact with a proof and the
// number of the nearest such line, because the text is what counts. The pages are
// those that were read for other facts, and it adds its own. No line shows that a
// decision is true, so it refuses all of them.
func (w *workspace) check(fact memory.Fact, pages map[string]page) (memory.Fact, error) {
	if fact.Kind == memory.Decision {
		return memory.Fact{}, errors.New("only people decide, and Mendwire reads it on GitHub")
	}
	fact, err := fact.Clean()
	if err != nil {
		return memory.Fact{}, err
	}
	p, read := pages[fact.File]
	if !read {
		p = w.page(fact.File)
		pages[fact.File] = p
	}
	if p.err != nil {
		return memory.Fact{}, p.err
	}
	best := 0
	for i, line := range p.lines {
		found := p.proofs[i] == fact.Proof
		if fact.Quote != "" {
			found = strings.Contains(strings.Join(strings.Fields(cut(line)), " "), fact.Quote)
		}
		if number := i + 1; found && (best == 0 || distance(number, fact.Line) < distance(best, fact.Line)) {
			best = number
		}
	}
	if best == 0 {
		return memory.Fact{}, fmt.Errorf("%s has no line with this quote", p.name)
	}
	fact.File, fact.Line, fact.Quote, fact.Proof = p.name, best, "", p.proofs[best-1]
	return fact, nil
}

func distance(a, b int) int { return max(a-b, b-a) }

// recall returns what is known about a project and holds today. A fact whose line
// is gone stays in the memory, because the line can be back on another day. The code
// of another project could have written a decision into the memory in the meantime, so
// it takes only those of the host.
func (h Host) recall(ctx context.Context, space *workspace, project string) []memory.Fact {
	known, err := memory.Load(h.Memory, project, time.Now())
	if err != nil {
		h.log().Warn("a team starts without what is known about the project", "project", project, "error", err)
	}
	held := append([]memory.Fact{}, h.Decisions.About(project)...) // never nil, which stands for a team without a memory
	facts := slices.Concat(known, h.Plant)
	last := map[string]int{} // where each file is needed for the last time
	for i, fact := range facts {
		last[fact.File] = i
	}
	pages := map[string]page{}
	for i, fact := range facts {
		if ctx.Err() != nil {
			break // the job is over, and reading large files takes time
		}
		if checked, err := space.check(fact, pages); err == nil {
			held = append(held, checked)
		}
		if last[fact.File] == i {
			delete(pages, fact.File) // many large files at once would take much memory
		}
	}
	return held
}

// keep saves what a team learned, and returns the texts of what was saved. The
// answer is already in, so a memory that does not work only costs the facts.
func (h Host) keep(project string, facts []memory.Fact) []string {
	if len(facts) == 0 {
		return nil
	}
	if err := memory.Save(h.Memory, project, facts, time.Now()); err != nil {
		h.log().Warn("what a team learned about the project could not be saved", "project", project, "error", err)
		return nil
	}
	texts := make([]string, len(facts))
	for i, fact := range facts {
		texts[i] = fact.Text
	}
	return texts
}

func (h Host) log() *slog.Logger { return cmp.Or(h.Log, slog.New(slog.DiscardHandler)) }

// remember notes a fact of the lead, and says at once whether it is kept. It is
// saved when the job ends well.
func (t *team) remember(request teamRequest) teamReply {
	if t.room(lead, 0) <= 0 {
		return teamReply{Error: noRoom}
	}
	var reply teamReply
	fact, err := t.note(memory.Fact{Kind: request.Kind, Text: request.Text, File: request.File, Line: request.Line, Quote: request.Quote})
	if err != nil {
		reply.Error = notKept + err.Error()
	} else {
		reply.Output = fmt.Sprintf("noted, with line %d of %s", fact.Line, fact.File)
	}
	t.room(lead, len(reply.Error)+len(reply.Output))
	return reply
}

func (t *team) note(fact memory.Fact) (memory.Fact, error) {
	if t.noFacts != "" {
		return fact, errors.New(t.noFacts)
	}
	fact, err := t.space.check(fact, map[string]page{}) // the files as they are now
	if err != nil {
		return fact, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	facts := memory.Add(t.facts, fact)
	if len(facts) > memory.MaxNew {
		return fact, fmt.Errorf("this job already has its %d facts", memory.MaxNew)
	}
	t.facts = facts
	return fact, nil
}
