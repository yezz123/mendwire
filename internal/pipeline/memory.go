package pipeline

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"sync"
	"time"
)

// retryAfter is how long the agent leaves an update alone that it could not
// solve. Without a pause, a daily run would pay for the same failure every day.
const retryAfter = 7 * 24 * time.Hour

// Memory remembers, between runs, which updates the agent could not solve. It
// only saves money: losing it is harmless.
type Memory struct {
	mu     sync.Mutex
	failed map[string]time.Time
	now    func() time.Time
}

// LoadMemory reads a memory file. A missing or damaged file is an empty memory.
func LoadMemory(path string) *Memory {
	memory := &Memory{failed: map[string]time.Time{}, now: time.Now}
	if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &memory.failed) != nil || memory.failed == nil {
		memory.failed = map[string]time.Time{}
	}
	return memory
}

// Save writes the memory, without the entries that no longer matter.
func (m *Memory) Save(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.failed {
		if !m.recent(key) {
			delete(m.failed, key)
		}
	}
	data, err := json.Marshal(m.failed)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func (m *Memory) recent(key string) bool {
	age := m.now().Sub(m.failed[key])
	return age >= 0 && age < retryAfter
}

func (m *Memory) gaveUp(key string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.recent(key)
}

func (m *Memory) giveUp(key string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failed[key] = m.now().UTC()
}
