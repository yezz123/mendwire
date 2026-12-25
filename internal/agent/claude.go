package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
	"github.com/yezz123/mendwire/skills"
)

const program = "claude"

// claudeReply is what Claude Code prints at the end.
type claudeReply struct {
	IsError bool `json:"is_error"`
	// Subtype is "success" also when a request failed, such as the sign-in. The
	// result then says why.
	Subtype    string          `json:"subtype"`
	StopReason string          `json:"stop_reason"`     // of the model's last message
	EndReason  string          `json:"terminal_reason"` // of the whole run
	Result     string          `json:"result"`
	Errors     []string        `json:"errors"`
	Structured json.RawMessage `json:"structured_output"`
	Cost       float64         `json:"total_cost_usd"`
	Turns      int             `json:"num_turns"`
	// Models counts the tokens of each model that it used. The field usage would
	// leave out its own helpers.
	Models map[string]struct {
		Input   int `json:"inputTokens"` // without the two below
		Cached  int `json:"cacheReadInputTokens"`
		Created int `json:"cacheCreationInputTokens"`
		Output  int `json:"outputTokens"`
	} `json:"modelUsage"`
}

func (r claudeReply) usage() llm.Usage {
	var sum llm.Usage
	for _, used := range r.Models {
		sum.Add(llm.Usage{Input: used.Input + used.Cached + used.Created, Cached: used.Cached, Output: used.Output})
	}
	return sum
}

// crashed reports whether Claude Code broke down and lost count of the cost.
func (r claudeReply) crashed() bool { return r.Subtype == "error_during_execution" && r.Cost == 0 }

// gaveUp reports whether another run would end in the same way. Then a limit was
// reached, such as the money or the tries to keep to the form, or the model
// refused.
func (r claudeReply) gaveUp() bool {
	return strings.HasPrefix(r.Subtype, "error_max_") || r.StopReason == "refusal" || r.EndReason == "prompt_too_long"
}

// problem says why Claude Code stopped before it was done, or returns nil.
func (r claudeReply) problem() error {
	if !r.IsError && r.Subtype == "success" {
		return nil
	}
	// The first line says what went wrong, and the others what to do about it.
	why, _, _ := strings.Cut(cmp.Or(strings.TrimSpace(r.Result), strings.Join(r.Errors, "; "), r.Subtype), "\n")
	why = redact.LastLine(why)
	if why == "success" {
		why = "it did not say why"
	}
	switch {
	case r.gaveUp() || r.crashed():
		return fmt.Errorf("%w: %s", triage.ErrUnfinished, why)
	case r.Cost == 0:
		return fmt.Errorf("%w: %s", ErrUnavailable, why)
	}
	return interruptedError{fmt.Errorf("the agent stopped early: %s", why)}
}

// killed reports whether the system ended a program, for example because the
// memory was full. A shell reports that as 128 plus the number of the signal.
func killed(err error) bool {
	exit, ok := errors.AsType[*exec.ExitError](err)
	return ok && (exit.ExitCode() < 0 || exit.ExitCode() > 128)
}

// closedRules keep Claude Code out of the files that Mendwire's own tools do not
// open either. A rule about Read also covers its other tools for files. The paths
// work like the patterns of a .gitignore file, where "!" makes an exception from
// the rules before it. Each pattern comes twice, because nothing promises that
// the rules ignore upper and lower case.
func closedRules() []string {
	var rules []string
	for _, pattern := range private {
		rules = append(rules, "Read("+pattern+")", "Read("+anyCase(pattern)+")")
	}
	for _, pattern := range harmless {
		rules = append(rules, "Read(!"+pattern+")", "Read(!"+anyCase(pattern)+")")
	}
	return rules
}

var letter = regexp.MustCompile("[a-z]")

// anyCase turns ".env" into ".[eE][nN][vV]".
func anyCase(pattern string) string {
	return letter.ReplaceAllStringFunc(pattern, func(l string) string { return "[" + l + strings.ToUpper(l) + "]" })
}

// runClaude starts Claude Code once.
func (h Host) runClaude(ctx context.Context, model config.Model, work job) (Result, error) {
	tools, permissions := "Read,Glob,Grep", "dontAsk"
	if work.edit {
		tools, permissions = "Read,Edit,Write,Glob,Grep", "acceptEdits"
	}
	args := []string{"--print", "--output-format", "json"}
	if work.steps != nil {
		args = []string{
			"--print", "--output-format", "stream-json", "--verbose", "--include-partial-messages",
			"--settings", `{"showThinkingSummaries":true}`,
		}
	}
	args = append(args,
		"--model", model.ID,
		"--max-budget-usd", strconv.FormatFloat(work.budgetUSD, 'f', 2, 64),
		"--restricted", "--safe-mode", "--strict-mcp-config", "--no-session-persistence",
		"--tools", tools,
		"--permission-mode", permissions, "--permission-prompts", "none",
	)
	args = append(append(args, "--disallowedTools"), closedRules()...)
	if work.schema != "" {
		args = append(args, "--json-schema", work.schema)
	}
	instructions := skills.Text(work.skill)
	if guides := h.shelf(work); len(guides) > 0 {
		dir, note, err := guides.lay()
		if err != nil {
			return Result{}, err
		}
		defer os.RemoveAll(dir)
		args, instructions = append(args, "--add-dir", dir), instructions+note
	}
	env := []string{"DISABLE_AUTOUPDATER=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"}
	if key := h.Getenv(KeyVariable); key != "" { // otherwise Claude Code uses its own login
		env = append(env, KeyVariable+"="+key)
	}
	var printed bytes.Buffer
	var stdout io.Writer = &printed
	var lines *claudeLines
	if work.steps != nil {
		lines = newClaudeLines(work.steps, model.ID, instructions, work.task())
		stdout = lines
	}
	// A person cannot stop it between two requests, only as a whole.
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		select {
		case <-steer.Asked(ctx):
			cancel(steer.ErrStopped)
		case <-ctx.Done():
		}
	}()
	started := time.Now()
	messages, err := h.Runner.Run(ctx, execx.Command{
		Dir: work.dir, Name: program, Args: args, Env: env, Timeout: work.timeout,
		Stdin: instructions + "\n" + work.task(), Stdout: stdout,
	})
	if errors.Is(err, execx.ErrTimeout) || killed(err) || err != nil && steer.WasAsked(ctx) {
		err = fmt.Errorf("%w: %w", triage.ErrUnfinished, err)
	}
	if lines != nil {
		printed.Write(lines.end())
	}
	var reply claudeReply
	if json.Unmarshal(printed.Bytes(), &reply) != nil || reply.Subtype == "" {
		return work.withoutReply(err, redact.LastLine(messages))
	}
	result := Result{Summary: strings.TrimSpace(reply.Result), CostUSD: reply.Cost}
	if reply.crashed() {
		result.CostUSD = work.budgetUSD
	}
	work.turn(journal.Turn{Agent: lead, Turns: reply.Turns, Usage: reply.usage(), CostUSD: reply.Cost, Seconds: time.Since(started).Seconds()}, model)
	err = cmp.Or(reply.problem(), err)
	switch {
	case err != nil:
		return result, err
	case work.schema == "":
		return result, nil
	case len(reply.Structured) == 0:
		return result, fmt.Errorf("%w: it gave no answer in the expected form", triage.ErrUnfinished)
	}
	if err := work.accept(reply.Structured); err != nil {
		return result, fmt.Errorf("%w: its answer could not be read: %w", triage.ErrUnfinished, err)
	}
	return result, nil
}

// withoutReply describes a run that left no reply. If the model did some work,
// nobody knows what it cost, so the whole limit counts.
func (j job) withoutReply(err error, message string) (Result, error) {
	result := Result{CostUSD: j.budgetUSD}
	switch {
	case err == nil:
		err = fmt.Errorf("%w: its answer could not be read", triage.ErrUnfinished)
	case !errors.Is(err, triage.ErrUnfinished): // it most likely did not even start
		result.CostUSD, err = 0, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if message != "" {
		err = fmt.Errorf("%w: %s", err, message)
	}
	return result, err
}
