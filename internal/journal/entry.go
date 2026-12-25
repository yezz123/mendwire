package journal

import (
	"time"

	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/model"
)

// Entry is one line of a journal. Next to the time, it has one of the others.
type Entry struct {
	Time       time.Time   `json:"time"`
	Start      *Start      `json:"start,omitempty"`
	End        *End        `json:"end,omitempty"`
	Log        *Log        `json:"log,omitempty"`
	Job        *Job        `json:"job,omitempty"`
	Turn       *Turn       `json:"turn,omitempty"`
	Tool       *Tool       `json:"tool,omitempty"`
	Done       *Done       `json:"done,omitempty"`
	Repository *Repository `json:"repository,omitempty"`
	Weakness   *Weakness   `json:"weakness,omitempty"`
	Answer     *Answer     `json:"answer,omitempty"`
	Update     *Update     `json:"update,omitempty"`
	Pull       *Pull       `json:"pull,omitempty"`
}

// Start says which command began.
type Start struct {
	Command string `json:"command"` // such as "run"
	Version string `json:"version"`
	// Project is the folder that the command looks at, without the way there.
	Project string `json:"project,omitempty"`
	// Folder is the whole way to it, because another project can have the same name.
	// It is empty when the journal cannot hold it as it is.
	Folder string `json:"folder,omitempty"`
	// NumbersOnly leaves out what the models work on, and why something failed. An
	// eval sets it: people who tune the agent look at the journal, and some of the
	// questions have to stay hidden from them.
	NumbersOnly bool `json:"numbers_only,omitempty"`
}

// End says how a command ended. A command that was killed has none.
type End struct {
	Exit  int    `json:"exit"`
	Error string `json:"error,omitempty"`
}

// Log is one message of the log.
type Log struct {
	Level   string  `json:"level"`
	Message string  `json:"message"`
	Values  []Value `json:"values,omitempty"`
}

// Value is a part of a message, such as the repository that it is about.
type Value struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// Job is a piece of work that a model gets.
type Job struct {
	Work       int    `json:"work"` // its number in this journal
	Kind       string `json:"kind"` // the name of the skill, such as "triage"
	Repository string `json:"repository,omitempty"`
	Subject    string `json:"subject,omitempty"` // the package
	Model      string `json:"model"`
	// Runs says who does the work: one "agent", a "team", or "claude" for Claude
	// Code, which does not tell what it does in between.
	Runs      string  `json:"runs"`
	BudgetUSD float64 `json:"budget_usd"`
}

// Turn is one request to a model. Each agent of a team has its own, so nothing
// is missing in the sum. Claude Code reports all of its turns as one.
type Turn struct {
	Work    int       `json:"work"`
	Agent   string    `json:"agent"`
	Turns   int       `json:"turns"`
	Usage   llm.Usage `json:"usage"`
	CostUSD float64   `json:"cost_usd"`
	Seconds float64   `json:"seconds"`
	Error   string    `json:"error,omitempty"`
	// Model is set for an agent whose model is not that of the job.
	Model string `json:"model,omitempty"`
}

// Tool is one use of a tool.
type Tool struct {
	Work  int    `json:"work"`
	Agent string `json:"agent"`
	Name  string `json:"name"`
	// Target is the file or the name in the code that it was about.
	Target string `json:"target,omitempty"`
	// Characters is the length of the output, which the model then reads.
	Characters int  `json:"characters"`
	Failed     bool `json:"failed,omitempty"`
}

// Done says how a piece of work ended.
type Done struct {
	Work    int     `json:"work"`
	CostUSD float64 `json:"cost_usd"`
	// Unknown says that the model has no price, so the work was not free.
	Unknown bool `json:"unknown,omitempty"`
	// Stopped says that a person ended it.
	Stopped bool   `json:"stopped,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Repository is a project that was checked.
type Repository struct {
	Name     string   `json:"name"`
	Commit   string   `json:"commit,omitempty"`
	Findings int      `json:"findings"`
	Urgent   int      `json:"urgent"` // those that need action
	Updates  int      `json:"updates"`
	Waiting  int      `json:"waiting"`   // questions without an answer
	Later    int      `json:"postponed"` // updates for the next run
	Seconds  float64  `json:"seconds"`
	Error    string   `json:"error,omitempty"`
	Problems []string `json:"problems,omitempty"`
	// Folder is where a folder of the person is. Another one can have the same name.
	Folder string `json:"folder,omitempty"`
	// Weaknesses counts the problems in the project's own files, also those that
	// are not in the journal.
	Weaknesses int `json:"weaknesses,omitempty"`
	// Looked names the tools that looked at all of the project's own files. What
	// they found before no longer counts.
	Looked []string `json:"looked,omitempty"`
}

// Weakness is a problem in a project's own files, such as a secret. It says where
// the secret is, and never what it is.
type Weakness struct {
	Repository string `json:"repository"`
	model.Weakness
}

// Answer is what the agent found out about one vulnerability in one package.
type Answer struct {
	Repository    string   `json:"repository,omitempty"`
	Vulnerability string   `json:"vulnerability"`
	Package       string   `json:"package"`
	Ecosystem     string   `json:"ecosystem,omitempty"`
	Versions      []string `json:"versions,omitempty"`
	Verdict       string   `json:"verdict"`
	Reach         string   `json:"reach,omitempty"`
	Priority      string   `json:"priority"`
	Reason        string   `json:"reason,omitempty"`
	// Proof names places such as "src/app.py:12", without the code there.
	Proof []string `json:"proof,omitempty"`
}

// Update is one update that was tried.
type Update struct {
	Repository      string   `json:"repository"`
	Package         string   `json:"package"`
	Ecosystem       string   `json:"ecosystem,omitempty"`
	From            string   `json:"from,omitempty"`
	To              string   `json:"to,omitempty"`
	Vulnerabilities []string `json:"vulnerabilities,omitempty"`
	Status          string   `json:"status"` // such as "fixed", or "waiting" when nothing was tried
	TestsBefore     string   `json:"tests_before,omitempty"`
	TestsAfter      string   `json:"tests_after,omitempty"`
	Ready           bool     `json:"ready"`           // whether there is a change to propose
	Agent           bool     `json:"agent,omitempty"` // whether the agent worked on it
	Reason          string   `json:"reason,omitempty"`
}

// Pull is what a run of publish did about one update.
type Pull struct {
	Repository string `json:"repository"`
	Package    string `json:"package"`
	Status     string `json:"status"`
	URL        string `json:"url,omitempty"`
	Reason     string `json:"reason,omitempty"`
	ChecksFail bool   `json:"checks_fail,omitempty"`
}
