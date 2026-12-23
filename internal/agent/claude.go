package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/skills"
)

const program = "claude"

// claudeReply is what Claude Code prints at the end.
type claudeReply struct {
	IsError bool `json:"is_error"`
	// Subtype is "success" also when a request failed, such as the sign-in. The
	// result then says why.
	Subtype    string          `json:"subtype"`
	Result     string          `json:"result"`
	Errors     []string        `json:"errors"`
	Structured json.RawMessage `json:"structured_output"`
	Cost       float64         `json:"total_cost_usd"`
}

// runClaude starts Claude Code once.
func (h Host) runClaude(ctx context.Context, model string, work job) (result, error) {
	tools, permissions := "Read,Glob,Grep", "dontAsk"
	if work.edit {
		tools, permissions = "Read,Edit,Write,Glob,Grep", "acceptEdits"
	}
	args := []string{
		"--print", "--output-format", "json",
		"--model", model,
		"--max-budget-usd", strconv.FormatFloat(work.budgetUSD, 'f', 2, 64),
		"--restricted", "--safe-mode", "--strict-mcp-config", "--no-session-persistence",
		"--tools", tools,
		"--permission-mode", permissions, "--permission-prompts", "none",
	}
	if work.schema != "" {
		args = append(args, "--json-schema", work.schema)
	}
	env := []string{"DISABLE_AUTOUPDATER=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"}
	if key := h.Getenv(KeyVariable); key != "" { // otherwise Claude Code uses its own login
		env = append(env, KeyVariable+"="+key)
	}
	var printed bytes.Buffer
	messages, err := h.Runner.Run(ctx, execx.Command{
		Dir: work.dir, Name: program, Args: args, Env: env, Timeout: work.timeout,
		Stdin: skills.Text(work.skill) + "\n" + work.task(), Stdout: &printed,
	})
	var reply claudeReply
	if json.Unmarshal(printed.Bytes(), &reply) != nil {
		var done result
		if err == nil || errors.Is(err, execx.ErrTimeout) {
			done.costUSD = work.budgetUSD // it did work, but nobody knows for how much
		}
		err = cmp.Or(err, errors.New("its answer could not be read"))
		if last := redact.LastLine(messages); last != "" {
			err = fmt.Errorf("%w: %s", err, last)
		}
		return done, fmt.Errorf("run the agent: %w", err)
	}
	done := result{strings.TrimSpace(reply.Result), reply.Cost}
	switch {
	case reply.IsError || reply.Subtype != "success":
		why := cmp.Or(done.text, strings.Join(reply.Errors, "; "), reply.Subtype, "it did not say why")
		return done, fmt.Errorf("the agent stopped early: %s", redact.LastLine(why))
	case err != nil:
		return done, fmt.Errorf("run the agent: %w", err)
	case work.schema == "":
		return done, nil
	case len(reply.Structured) == 0:
		return done, errors.New("the agent gave no answer in the expected form")
	}
	if err := work.accept(reply.Structured); err != nil {
		return done, fmt.Errorf("the agent's answer could not be read: %w", err)
	}
	return done, nil
}
