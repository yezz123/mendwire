package pipeline

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/triage"
)

// retryAfter is how long the agent leaves an update alone that it could not
// solve. Without a pause, a daily run would pay for the same failure every day.
const retryAfter = 7 * 24 * time.Hour

const (
	// maxWork is the size of the largest change that a run saves for the next one.
	maxWork = 1 << 20
	// maxWorks is how many changes there can be. Each worker has a few.
	maxWorks = 200
)

// Memory remembers, between runs, which updates the agent could not solve, which
// workarounds it wrote and what it answered about findings, and which commits
// Gitleaks has read. Of a run that was stopped, it also keeps the plan and the
// changes by the agent that nobody has seen yet. It only saves money and time:
// losing it is harmless, and answers and changes are checked again before they
// count.
type Memory struct {
	path  string
	mu    sync.Mutex
	state memoryState
	now   func() time.Time
}

type memoryState struct {
	Failed      map[string]time.Time        `json:"failed"`
	Workarounds map[string]time.Time        `json:"workarounds,omitempty"`
	Answers     map[string]triage.Answer    `json:"answers"`
	Judgements  map[string]triage.Judgement `json:"judgements,omitempty"`
	Listed      map[string]triage.Listed    `json:"listed,omitempty"`
	Histories   map[string]history          `json:"histories,omitempty"`
	Works       map[string]work             `json:"works,omitempty"`
	Plan        *savedPlan                  `json:"plan,omitempty"`
}

// work is a change by the agent in a run that has not ended yet, or was stopped.
type work struct {
	Commit string       `json:"commit"` // what the change is for
	Patch  []byte       `json:"patch"`
	Agent  bundle.Agent `json:"agent"`
	// Tests are the new files that show a mistake in the code, and Output is what
	// they said before the repair.
	Tests  []string  `json:"tests,omitempty"`
	Output string    `json:"output,omitempty"`
	Made   time.Time `json:"made"`
}

// again returns the record of the work for a later run, which does not pay for it.
func (w work) again() bundle.Agent {
	record := w.Agent
	record.CostUSD = 0
	return record
}

// LoadMemory reads a memory file. A missing or damaged file is an empty memory.
// Without a path, nothing outlives the run.
func LoadMemory(path string) *Memory {
	memory := &Memory{path: path, now: time.Now}
	if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &memory.state) != nil {
		memory.state = memoryState{}
	}
	if memory.state.Failed == nil {
		memory.state.Failed = map[string]time.Time{}
	}
	if memory.state.Workarounds == nil {
		memory.state.Workarounds = map[string]time.Time{}
	}
	if memory.state.Histories == nil {
		memory.state.Histories = map[string]history{}
	}
	if memory.state.Works == nil {
		memory.state.Works = map[string]work{}
	}
	if memory.state.Answers == nil {
		memory.state.Answers = map[string]triage.Answer{}
	}
	if memory.state.Judgements == nil {
		memory.state.Judgements = map[string]triage.Judgement{}
	}
	if memory.state.Listed == nil {
		memory.state.Listed = map[string]triage.Listed{}
	}
	return memory
}

// Save writes the memory for the next run, without the entries that no longer
// matter.
func (m *Memory) Save() error {
	if m == nil || m.path == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, failed := range m.state.Failed {
		if !m.within(failed, retryAfter) {
			delete(m.state.Failed, key)
		}
	}
	for key, written := range m.state.Workarounds {
		if !m.within(written, triage.MaxAge) {
			delete(m.state.Workarounds, key)
		}
	}
	for key, answer := range m.state.Answers {
		if !m.within(answer.Asked, triage.MaxAge) {
			delete(m.state.Answers, key)
		}
	}
	for key, judgement := range m.state.Judgements {
		if !m.within(judgement.Asked, triage.MaxAge) {
			delete(m.state.Judgements, key)
		}
	}
	for key, listed := range m.state.Listed {
		if !m.within(listed.Asked, triage.MaxAge) {
			delete(m.state.Listed, key)
		}
	}
	for key, read := range m.state.Histories {
		if !m.within(read.Read, historyAge) {
			delete(m.state.Histories, key)
		}
	}
	for key, saved := range m.state.Works {
		if !m.within(saved.Made, retryAfter) {
			delete(m.state.Works, key)
		}
	}
	if m.state.Plan != nil && !m.within(m.state.Plan.Made, planAge) {
		m.state.Plan = nil
	}
	if err := m.write(); err != nil {
		return fmt.Errorf("the next run will ask the agent again, because its answers could not be saved: %w", err)
	}
	return nil
}

// write replaces the file in one step, because the run can be stopped at any
// moment. The old one could be a link, or readable for others, and does not stay.
func (m *Memory) write() error {
	data, err := json.Marshal(m.state)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(m.path), filepath.Base(m.path)+".*.new")
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err = errors.Join(err, file.Close()); err == nil {
		err = os.Rename(file.Name(), m.path)
	}
	if err != nil {
		_ = os.Remove(file.Name())
	}
	return err
}

// time also works without a memory.
func (m *Memory) time() time.Time {
	if m == nil {
		return time.Now().UTC()
	}
	return m.now().UTC()
}

func (m *Memory) within(moment time.Time, limit time.Duration) bool {
	age := m.now().Sub(moment)
	return age >= -time.Second && age < limit
}

// gaveUp reports whether the agent had its chance a short time ago. Work that is
// still here does not count, because no run has finished it.
func (m *Memory) gaveUp(key string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, unfinished := m.state.Works[key]
	return !unfinished && m.within(m.state.Failed[key], retryAfter)
}

func (m *Memory) giveUp(key string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Failed[key] = m.now().UTC()
}

// hasWorkaround reports whether the agent wrote one that is as young as an
// answer may be.
func (m *Memory) hasWorkaround(key string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, unfinished := m.state.Works[key]
	return !unfinished && m.within(m.state.Workarounds[key], triage.MaxAge)
}

func (m *Memory) keepWorkaround(key string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Workarounds[key] = m.now().UTC()
}

// history returns what is known about the commits of a repository. Without a
// young answer, it is empty.
func (m *Memory) history(repository string) history {
	if m == nil {
		return history{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if known := m.state.Histories[repository]; m.within(known.Read, historyAge) {
		return known
	}
	return history{}
}

func (m *Memory) keepHistory(repository string, known history) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Histories[repository] = known
}

// work returns a change that the agent made for the same commit before the run was
// stopped.
func (m *Memory) work(key, commit string) (work, bool) {
	if m == nil {
		return work{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	saved, known := m.state.Works[key]
	return saved, known && commit != "" && saved.Commit == commit && m.within(saved.Made, retryAfter)
}

func (m *Memory) keepWork(key string, saved work) {
	if m == nil || len(saved.Patch) > maxWork {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, known := m.state.Works[key]; known || len(m.state.Works) < maxWorks {
		saved.Made = m.now().UTC()
		m.state.Works[key] = saved
	}
}

// finished forgets the changes in a repository, because they are in the results.
func (m *Memory) finished(repository string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	maps.DeleteFunc(m.state.Works, func(key string, _ work) bool { return strings.HasPrefix(key, repository+" ") })
}

// plan returns the plan of a run that was stopped, or nil.
func (m *Memory) plan() *savedPlan {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if saved := m.state.Plan; saved != nil && m.within(saved.Made, planAge) {
		return saved
	}
	return nil
}

// keepPlan saves the plan of a run. Nil forgets it.
func (m *Memory) keepPlan(saved *savedPlan) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Plan = saved
}

// Answer implements triage.Memory.
func (m *Memory) Answer(key string) (triage.Answer, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	answer, known := m.state.Answers[key]
	return answer, known
}

// SaveAnswer implements triage.Memory.
func (m *Memory) SaveAnswer(key string, answer triage.Answer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Answers[key] = answer
}

// Judgement implements triage.CodeMemory.
func (m *Memory) Judgement(key string) (triage.Judgement, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	judgement, known := m.state.Judgements[key]
	return judgement, known
}

// SaveJudgement implements triage.CodeMemory.
func (m *Memory) SaveJudgement(key string, judgement triage.Judgement) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Judgements[key] = judgement
}

// Listed implements triage.EntryMemory.
func (m *Memory) Listed(repository string) (triage.Listed, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	listed, known := m.state.Listed[repository]
	return listed, known
}

// SaveListed implements triage.EntryMemory.
func (m *Memory) SaveListed(repository string, listed triage.Listed) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Listed[repository] = listed
}
