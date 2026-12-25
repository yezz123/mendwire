package journal

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/llm"
)

const (
	// silence is how long a command that works can leave its file alone.
	silence = 4 * beat
	maxLine = 256 << 10 // bytes, far more than an entry has
	maxLogs = 2000      // messages of one command
	most    = 5000      // entries of each other kind, of one command
	// maxAgents is how many agents one piece of work names.
	maxAgents = 100
	others    = "others"
)

// State says how a command is doing.
type State string

// States of a command.
const (
	Running  State = "running"
	Finished State = "finished" // also when it found vulnerabilities
	Failed   State = "failed"
	Stopped  State = "stopped" // a person stopped it, it was killed, or the computer went off
)

// Run is what the journal of one command says.
type Run struct {
	ID      string    `json:"id"`
	Start   Start     `json:"start"`
	State   State     `json:"state"`
	Started time.Time `json:"started"`
	// Ended is the last sign of life of a command that was stopped, and zero for
	// one that still runs.
	Ended        time.Time    `json:"ended,omitzero"`
	Error        string       `json:"error,omitempty"`
	Total        Total        `json:"total"`
	Works        []WorkState  `json:"works"`
	Repositories []Repository `json:"repositories"`
	Weaknesses   []Weakness   `json:"weaknesses"`
	Answers      []Answer     `json:"answers"`
	Updates      []Update     `json:"updates"`
	Pulls        []Pull       `json:"pulls"`
	Logs         []LogLine    `json:"logs"`
	// Cut says that the journal has more than this, or that a part of it cannot be
	// true.
	Cut bool `json:"cut,omitempty"`
	// Place is where it ran, and nil for this computer. No journal can say that
	// itself.
	Place *Place `json:"place,omitempty"`
}

// Total sums up requests to models.
type Total struct {
	Turns   int       `json:"turns"`
	Usage   llm.Usage `json:"usage"`
	CostUSD float64   `json:"cost_usd"`
	// Unknown says that a part of the requests has no price, so they cost more.
	Unknown bool `json:"unknown,omitempty"`
}

// Add counts other requests too.
func (t *Total) Add(more Total) {
	t.Turns += more.Turns
	t.Usage.Add(more.Usage)
	t.CostUSD += more.CostUSD
	t.Unknown = t.Unknown || more.Unknown
}

// Subtract takes away what a part of the requests took.
func (t *Total) Subtract(part Total) {
	t.Turns = max(0, t.Turns-part.Turns)
	t.Usage.Input = max(0, t.Usage.Input-part.Usage.Input)
	t.Usage.Cached = max(0, t.Usage.Cached-part.Usage.Cached)
	t.Usage.Output = max(0, t.Usage.Output-part.Usage.Output)
	t.CostUSD = max(0, t.CostUSD-part.CostUSD)
}

func (t *Total) add(turn Turn) {
	t.Turns += max(turn.Turns, 1)
	t.Usage.Add(turn.Usage)
	t.CostUSD += turn.CostUSD
}

// WorkState is a piece of work, and how far it is.
type WorkState struct {
	Job
	State   State     `json:"state"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended,omitzero"`
	Error   string    `json:"error,omitempty"`
	Total   Total     `json:"total"`
	// Agents are in the order in which they joined.
	Agents []AgentState `json:"agents"`
	// Maps sums up what the maps of the code did.
	Maps Maps `json:"maps"`
}

// AgentState is what one agent has done.
type AgentState struct {
	Name string `json:"name"`
	// Model is set when it is not that of the job.
	Model string `json:"model,omitempty"`
	Total Total  `json:"total"`
	Tools int    `json:"tools"`
	// Last is the tool that it used last.
	Last string    `json:"last,omitempty"`
	Seen time.Time `json:"seen"`
}

// Maps counts the answers of a map of the code, and their characters.
type Maps struct {
	Answers    int `json:"answers"`
	Failed     int `json:"failed"`
	Characters int `json:"characters"`
}

// LogLine is a message with its time.
type LogLine struct {
	Time time.Time `json:"time"`
	Log
}

// Reader reads the journals in a folder. It keeps what it has read, so asking
// again is cheap.
type Reader struct {
	Folder string

	mu    sync.Mutex
	known map[string]page
}

type page struct {
	size     int64
	modified time.Time
	run      Run
}

// Runs returns all commands, the newest first. A journal that cannot be read is
// left out: any program of this user can write into the folder.
func (r *Reader) Runs(now time.Time) ([]Run, error) {
	names, err := files(r.Folder)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	known := make(map[string]page, len(names))
	runs := make([]Run, 0, len(names))
	for _, name := range slices.Backward(names) {
		page, err := r.page(name)
		if err != nil {
			continue
		}
		known[name] = page
		runs = append(runs, page.at(now))
	}
	r.known = known
	return runs, nil
}

// page reads one file, unless it is still the same.
func (r *Reader) page(name string) (page, error) {
	path := filepath.Join(r.Folder, name)
	info, err := os.Lstat(path)
	switch {
	case err != nil:
		return page{}, err
	case !info.Mode().IsRegular():
		return page{}, errors.New("not a file")
	}
	now := page{size: info.Size(), modified: info.ModTime()}
	if old, ok := r.known[name]; ok && old.size == now.size {
		now.run = old.run
		return now, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return page{}, err
	}
	defer file.Close()
	now.run, err = read(io.LimitReader(file, 2*maxFile), func(Entry) bool { return true })
	now.run.ID = strings.TrimSuffix(name, suffix)
	return now, err
}

// at says how the command is doing now.
func (p page) at(now time.Time) Run {
	run := p.run
	if run.State != Running || now.Sub(p.modified) < silence {
		return run
	}
	run.Works = slices.Clone(run.Works)
	run.stop(p.modified.UTC())
	return run
}

// stop says that the command ended without a word.
func (r *Run) stop(at time.Time) {
	r.State, r.Ended = Stopped, at
	for i := range r.Works {
		if work := &r.Works[i]; work.State == Running {
			work.State, work.Ended = Stopped, at
		}
	}
}

// read puts the entries of one journal together. It skips what it does not
// understand, such as a line that is only half there, and what cannot be true.
func read(from io.Reader, possible func(Entry) bool) (Run, error) {
	run := Run{
		State: Running, Works: []WorkState{}, Repositories: []Repository{}, Weaknesses: []Weakness{}, Answers: []Answer{},
		Updates: []Update{}, Pulls: []Pull{}, Logs: []LogLine{},
	}
	lines := bufio.NewScanner(from)
	lines.Buffer(nil, maxLine)
	for lines.Scan() {
		var entry Entry
		switch {
		case json.Unmarshal(lines.Bytes(), &entry) != nil:
		case !possible(entry):
			run.Cut = true
		default:
			entry.clean()
			run.take(entry)
		}
	}
	if run.Started.IsZero() {
		return run, errors.New("this is no journal")
	}
	run.Cut = run.Cut || lines.Err() != nil // a line that is too long ends the journal early
	return run, nil
}

// put adds an entry to a list, as long as there is room.
func put[T any](run *Run, list *[]T, entry T, room int) {
	if len(*list) >= room {
		run.Cut = true
		return
	}
	*list = append(*list, entry)
}

func (r *Run) take(entry Entry) {
	switch {
	case entry.Start != nil && r.Started.IsZero():
		r.Start, r.Started = *entry.Start, entry.Time
	case entry.End != nil:
		r.State, r.Ended, r.Error = Finished, entry.Time, entry.End.Error
		if entry.End.Exit > 1 {
			r.State = Failed
		}
	case entry.Log != nil:
		put(r, &r.Logs, LogLine{entry.Time, *entry.Log}, maxLogs)
	case entry.Repository != nil:
		put(r, &r.Repositories, *entry.Repository, most)
	case entry.Weakness != nil:
		put(r, &r.Weaknesses, *entry.Weakness, most)
	case entry.Answer != nil:
		put(r, &r.Answers, *entry.Answer, most)
	case entry.Update != nil:
		put(r, &r.Updates, *entry.Update, most)
	case entry.Pull != nil:
		put(r, &r.Pulls, *entry.Pull, most)
	default:
		r.takeWork(entry)
	}
}

func (r *Run) takeWork(entry Entry) {
	switch {
	case entry.Job != nil:
		put(r, &r.Works, WorkState{Job: *entry.Job, State: Running, Started: entry.Time, Agents: []AgentState{}}, most)
	case entry.Turn != nil:
		if work := r.work(entry.Turn.Work); work != nil {
			agent := work.agent(entry.Turn.Agent, entry.Time)
			agent.Model = entry.Turn.Model
			agent.Total.add(*entry.Turn)
			work.Total.add(*entry.Turn)
			r.Total.add(*entry.Turn)
		}
	case entry.Tool != nil:
		if work := r.work(entry.Tool.Work); work != nil {
			work.use(*entry.Tool, entry.Time)
		}
	case entry.Done != nil:
		if work := r.work(entry.Done.Work); work != nil {
			work.State, work.Ended, work.Error = Finished, entry.Time, entry.Done.Error
			if work.Error != "" {
				work.State = Failed
			}
			if entry.Done.Stopped {
				work.State = Stopped
			}
			if entry.Done.Unknown {
				r.Total.Unknown, work.Total.Unknown = true, true
				for i := range work.Agents {
					work.Agents[i].Total.Unknown = true
				}
			}
			// The limit counts when nobody knows what a request cost.
			if more := entry.Done.CostUSD - work.Total.CostUSD; more > 0 {
				work.Total.CostUSD += more
				r.Total.CostUSD += more
			}
		}
	}
}

func (r *Run) work(number int) *WorkState {
	index := slices.IndexFunc(r.Works, func(w WorkState) bool { return w.Work == number })
	if index < 0 {
		return nil
	}
	return &r.Works[index]
}

func (w *WorkState) agent(name string, seen time.Time) *AgentState {
	index := slices.IndexFunc(w.Agents, func(a AgentState) bool { return a.Name == name })
	if index < 0 && len(w.Agents) >= maxAgents {
		name = others
		index = slices.IndexFunc(w.Agents, func(a AgentState) bool { return a.Name == name })
	}
	if index < 0 {
		index = len(w.Agents)
		w.Agents = append(w.Agents, AgentState{Name: name})
	}
	w.Agents[index].Seen = seen
	return &w.Agents[index]
}

func (w *WorkState) use(tool Tool, at time.Time) {
	agent := w.agent(tool.Agent, at)
	agent.Tools++
	agent.Last = strings.TrimSpace(tool.Name + " " + tool.Target)
	if !strings.HasPrefix(tool.Name, MapTool) {
		return
	}
	if tool.Failed {
		w.Maps.Failed++
		return
	}
	w.Maps.Answers++
	w.Maps.Characters += tool.Characters
}

// MapTool starts the names of the tools that ask a map of the code.
const MapTool = "graph_"
