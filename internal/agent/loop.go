package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/skills"
)

const (
	// requestTimeout is a little longer than LLM Gateway waits for a model.
	requestTimeout = 11 * time.Minute
	maxTurns       = 60
	maxTalk        = 400_000 // characters, about 100,000 tokens
	closingTurns   = 3       // how many more turns a model gets to finish
	maxReminders   = 2
)

const submitTool = "submit_answer"

// notLooked refuses an answer that can only be a guess.
const notLooked = "You have not looked at the project yet. Search and read its files with your tools first."

// toolNote tells a model how to work here. The skills leave that out, because
// it differs between programs.
const toolNote = `
## Your tools

You work through these tools: %s. Paths start at the project's top folder, for
example src/app.py. You cannot run commands, and there is no network. You may
use several tools at once. Work without asking, because nobody can answer.
%s
`

// runLoop lets a model work with Mendwire's own tools until it is done.
func (h Host) runLoop(ctx context.Context, model config.Model, work job) (result, error) {
	root, err := os.OpenRoot(work.dir)
	if err != nil {
		return result{}, err
	}
	defer root.Close()
	if work.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, work.timeout)
		defer cancel()
	}
	space := &workspace{root: root, edit: work.edit}
	tools, ending := space.tools(), "When you are done, write your last message without using a tool."
	if work.schema != "" {
		tools = append(tools, llm.Tool{Name: submitTool, Description: "Hand in your answer. This ends the work.", Parameters: json.RawMessage(work.schema)})
		ending = "When you are done, hand in your answer with " + submitTool + "."
	}
	key := ""
	if model.Provider.Key != "" {
		key = h.Getenv(model.Provider.Key)
	}
	talk := llm.New(h.HTTP.WithTimeout(requestTimeout), model.Provider, key).Start(
		model, tools,
		llm.System(skills.Text(work.skill)+fmt.Sprintf(toolNote, names(tools), ending)), llm.User(work.task()),
	)
	done := result{}
	left, reminders, looked := 0, 0, false
	for turn := 1; ; turn++ {
		answer, err := talk.Next(ctx)
		done.costUSD += answer.CostUSD
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				err = errors.New("the agent ran out of time")
			}
			return done, err
		}
		finished, problem := false, ""
		looks := false // the model sees the outputs only in its next turn
		for _, call := range answer.Calls {
			if work.schema == "" || call.Name != submitTool {
				output := space.do(call)
				looks = looks || !strings.HasPrefix(output, failed)
				talk.Messages = append(talk.Messages, llm.Output(call, output))
				continue
			}
			err := work.accept(json.RawMessage(call.Arguments))
			switch {
			case !looked:
				problem = notLooked
				err = errors.New("nothing was read yet")
			case err == nil:
				return done, nil
			}
			talk.Messages = append(talk.Messages, llm.Output(call, failed+"the answer was not accepted: "+err.Error()))
		}
		if len(answer.Calls) == 0 {
			finished, problem = work.finish(answer.Text)
			if finished && !looked {
				finished, problem = false, notLooked
			}
		}
		looked = looked || looks
		if finished {
			done.text = answer.Text
			return done, nil
		}
		if problem != "" {
			if reminders++; reminders > maxReminders {
				return done, fmt.Errorf("the model gave no usable answer after %d tries; it was told last: %q", reminders, problem)
			}
			talk.Messages = append(talk.Messages, llm.User(problem))
		}
		switch {
		case done.costUSD >= work.budgetUSD:
			return done, fmt.Errorf("the agent reached its cost limit of $%.2f", work.budgetUSD)
		case left > 1:
			left--
		case left == 1:
			return done, errors.New("the agent did not finish within its limits")
		case turn >= maxTurns-closingTurns || done.costUSD+2*answer.CostUSD >= work.budgetUSD || size(talk.Messages) > maxTalk:
			left = closingTurns
			talk.Messages = append(talk.Messages, llm.User("You have almost reached the limit for this work. Finish now with what you know. "+ending))
		}
	}
}

// finish looks at a message without calls. It is the end of the work, or else
// the model hears what is missing.
func (j job) finish(text string) (finished bool, problem string) {
	if j.schema == "" {
		if text != "" {
			return true, ""
		}
		return false, "Your last message was empty. If you are done, write it now. Otherwise go on."
	}
	// Some models write the answer down instead of handing it in.
	if start := strings.Index(text, "{"); start >= 0 {
		var answer json.RawMessage
		if json.NewDecoder(strings.NewReader(text[start:])).Decode(&answer) == nil && j.accept(answer) == nil {
			return true, ""
		}
	}
	return false, "Hand in your answer with " + submitTool + ". If you are not done, go on."
}

func size(messages []llm.Message) int {
	total := 0
	for _, message := range messages {
		total += len(message)
	}
	return total
}
