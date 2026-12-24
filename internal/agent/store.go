package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/redact"
)

// storeTime returns how long the work in the database may take. A push asks it many
// times about each repository, and it can be far away.
func storeTime(repositories int) time.Duration {
	return min(2*time.Minute+time.Duration(repositories)*10*time.Second, 15*time.Minute)
}

// Store is a database with the facts about many repositories. The program
// mendwire-team does the work there, because mem0 is a part of it. It checks the
// address, and encrypts every connection.
type Store struct {
	Runner execx.Runner
	// Address holds the user and the password. The program reads it from its input,
	// because others can see the arguments and the environment of a program.
	Address string
	// CA is the certificate of the server's own authority, or empty.
	CA string
}

// Known is what a database holds about one repository, or what goes there.
type Known struct {
	Name  string        `json:"name"`
	Facts []memory.Fact `json:"facts,omitempty"`
}

// Pushed says what became of the facts about one repository.
type Pushed struct {
	Name  string `json:"name"`
	Added int    `json:"added"`
	// Replaced counts those of the added ones that took the place of an older fact.
	Replaced int `json:"replaced"`
	Known    int `json:"known"`
	// Dropped counts the new ones over the limit, and Removed the oldest ones, which
	// had to make room.
	Dropped int `json:"dropped"`
	Removed int `json:"removed"`
}

// storeRequest is the only line that the program reads for this work.
type storeRequest struct {
	Version      int         `json:"version"`
	Action       string      `json:"action"` // "pull" or "push"
	Address      string      `json:"address"`
	CA           string      `json:"ca,omitempty"`
	Limits       storeLimits `json:"limits"`
	Repositories []Known     `json:"repositories"`
	Scratch      string      `json:"scratch"`
}

type storeLimits struct {
	Added int `json:"added"` // about one repository, in one push
	Kept  int `json:"kept"`  // about one repository
	Days  int `json:"days"`
	// Seconds is the time for the whole work. The program ends by itself, so that it
	// can say what it stored until then.
	Seconds int `json:"seconds"`
}

// storeAnswer is the only line that the program writes.
type storeAnswer struct {
	Pulled []struct {
		Name  string            `json:"name"`
		Facts []json.RawMessage `json:"facts"`
	} `json:"pulled"`
	Pushed  []Pushed `json:"pushed"`
	Expired int      `json:"expired"`
	Problem string   `json:"problem"` // why the push ended too early
}

// Pull returns what the database holds about these repositories, in the same
// order, and changes nothing. A fact in the wrong form comes as an empty one,
// which nobody keeps.
func (s Store) Pull(ctx context.Context, names []string) ([]Known, error) {
	repositories := make([]Known, len(names))
	for i, name := range names {
		repositories[i].Name = name
	}
	answer, err := s.ask(ctx, "pull", repositories)
	if err != nil {
		return nil, err
	}
	for i, name := range names {
		if i >= len(answer.Pulled) || answer.Pulled[i].Name != name {
			return nil, silent(name)
		}
		for _, data := range answer.Pulled[i].Facts {
			var fact memory.Fact
			if json.Unmarshal(data, &fact) != nil {
				fact = memory.Fact{}
			}
			repositories[i].Facts = append(repositories[i].Facts, fact)
		}
	}
	return repositories, nil
}

// Push stores what is new, and deletes what is too old, also about repositories
// that are not among these. It returns the numbers of each repository, in the
// same order, and how many facts were too old. When it fails in the middle, it
// still returns the numbers of those that are done.
func (s Store) Push(ctx context.Context, repositories []Known) (pushed []Pushed, expired int, err error) {
	answer, err := s.ask(ctx, "push", repositories)
	if err != nil {
		return nil, 0, err
	}
	for i, repository := range repositories {
		if i >= len(answer.Pushed) || answer.Pushed[i].Name != repository.Name {
			err = silent(repository.Name)
			break
		}
		pushed = append(pushed, answer.Pushed[i])
	}
	if answer.Problem != "" {
		err = errors.New(teamProgram + ": " + redact.LastLine(s.hide(answer.Problem)))
	}
	return pushed, answer.Expired, err
}

func silent(name string) error { return fmt.Errorf("%s said nothing about %s", teamProgram, name) }

func (s Store) ask(ctx context.Context, action string, repositories []Known) (answer storeAnswer, err error) {
	if !s.Runner.Available(teamProgram) {
		return answer, errors.New("this needs the program " + teamProgram + ", and " + teamProgram + " is not installed: docs/team.md says how to build it")
	}
	// As for a team, no settings of a stranger are in the folder where it runs.
	scratch, err := os.MkdirTemp("", teamProgram+"-")
	if err != nil {
		return answer, err
	}
	defer os.RemoveAll(scratch)
	limit := storeTime(len(repositories))
	request, err := json.Marshal(storeRequest{
		Version: teamVersion, Action: action, Address: s.Address, CA: s.CA, Repositories: repositories, Scratch: scratch,
		Limits: storeLimits{Added: memory.MaxPush, Kept: memory.MaxFacts, Days: memory.MaxDays, Seconds: int(limit.Seconds())},
	})
	if err != nil {
		return answer, err
	}
	var output bytes.Buffer
	messages, err := s.Runner.Run(ctx, execx.Command{
		Dir: scratch, Name: teamProgram, Args: []string{"memory"}, Stdin: string(request) + "\n", Stdout: &output, Timeout: limit + teamGoodbye,
	})
	if err != nil {
		if message := redact.LastLine(s.hide(messages)); message != "" {
			err = fmt.Errorf("%w: %s", err, message)
		}
		return answer, err
	}
	if json.Unmarshal(output.Bytes(), &answer) != nil { // its error could repeat a part of the answer
		return answer, errors.New(teamProgram + " gave no answer that can be read")
	}
	return answer, nil
}

// secretParts finds the password and the host in an address.
var secretParts = regexp.MustCompile(`^[^:]*://[^:]*:(.*)@([^/:?#]*)`)

// hide takes the address, the password and the host out of what the program
// says. The program never shows them, but it could be another one, or an old one.
func (s Store) hide(messages string) string {
	secrets := []string{s.Address}
	if parts := secretParts.FindStringSubmatch(s.Address); parts != nil {
		plain, _ := url.PathUnescape(parts[1]) // empty when it has no right codes
		secrets = append(secrets, parts[1], plain, parts[2])
	}
	for _, secret := range secrets {
		if secret != "" {
			messages = strings.ReplaceAll(messages, secret, redact.Removed)
		}
	}
	return messages
}
