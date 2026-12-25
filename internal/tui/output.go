package tui

import (
	"slices"
	"strings"
	"sync"
)

const (
	mostLines = 10_000    // of one command
	mostPart  = 256 << 10 // bytes of a line that has no end yet
)

// output keeps what a command prints. The command writes while the screen reads.
type output struct {
	mu    sync.Mutex
	lines []string
	part  string // the last line, as long as it has no end
	lost  bool   // whether the first lines are gone
}

// Write implements io.Writer.
func (o *output) Write(data []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	lines := strings.Split(o.part+string(data), "\n")
	o.part = lines[len(lines)-1]
	if len(o.part) > mostPart {
		o.part = o.part[len(o.part)-mostPart:]
	}
	o.lines = append(o.lines, lines[:len(lines)-1]...)
	if more := len(o.lines) - mostLines; more > 0 {
		o.lines, o.lost = append([]string(nil), o.lines[more:]...), true
	}
	return len(data), nil
}

// all returns the lines so far.
func (o *output) all() (lines []string, lost bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	lines = slices.Clip(o.lines) // the next line must not change what the screen has
	if o.part != "" {
		lines = append(lines, o.part)
	}
	return lines, o.lost
}
