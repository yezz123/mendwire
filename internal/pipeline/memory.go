package pipeline

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/triage"
)

// retryAfter is how long the agent leaves an update alone that it could not
// solve. Without a pause, a daily run would pay for the same failure every day.
const retryAfter = 7 * 24 * time.Hour

// Memory remembers, between runs, which updates the agent could not solve and
// what it answered about findings. It only saves money: losing it is harmless,
// and answers are checked again before they count.
type Memory struct {
	mu    sync.Mutex
	state memoryState
	now   func() time.Time
}

type memoryState struct {
	Failed  map[string]time.Time     `json:"failed"`
	Answers map[string]triage.Answer `json:"answers"`
}

// LoadMemory reads a memory file. A missing or damaged file is an empty memory.
func LoadMemory(path string) *Memory {
	memory := &Memory{now: time.Now}
	if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &memory.state) != nil {
		memory.state = memoryState{}
	}
	if memory.state.Failed == nil {
		memory.state.Failed = map[string]time.Time{}
	}
	if memory.state.Answers == nil {
		memory.state.Answers = map[string]triage.Answer{}
	}
	return memory
}

// Save writes the memory, without the entries that no longer matter.
func (m *Memory) Save(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, failed := range m.state.Failed {
		if !m.within(failed, retryAfter) {
			delete(m.state.Failed, key)
		}
	}
	for key, answer := range m.state.Answers {
		if !m.within(answer.Asked, triage.MaxAge) {
			delete(m.state.Answers, key)
		}
	}
	data, err := json.Marshal(m.state)
	if err != nil {
		return err
	}
	// Always a new file: the old one could be a link, or readable for others.
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func (m *Memory) within(moment time.Time, limit time.Duration) bool {
	age := m.now().Sub(moment)
	return age >= -time.Second && age < limit
}

func (m *Memory) gaveUp(key string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.within(m.state.Failed[key], retryAfter)
}

func (m *Memory) giveUp(key string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Failed[key] = m.now().UTC()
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
