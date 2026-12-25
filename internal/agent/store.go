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
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/redact"
)

// StoreTime returns how long the work in the database may take. A push asks it many
// times about each repository, and it can be far away.
func StoreTime(repositories int) time.Duration {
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
	// Decided says for a push that the facts hold all decisions about the repository.
	// Any other one in the database is no longer true. Without it, those there stay.
	Decided bool `json:"decided,omitempty"`
}

// Pushed says what became of the facts about one repository.
type Pushed struct {
	Name  string `json:"name"`
	Added int    `json:"added"`
	// Replaced counts those of the added ones that took the place of an older fact.
	Replaced int `json:"replaced"`
	Known    int `json:"known"`
	// Dropped counts the new ones over the limit, and Removed the oldest ones, which
	// had to make room, and the decisions that are no longer true.
	Dropped int `json:"dropped"`
	Removed int `json:"removed"`
}

// Shared is a fact that several repositories have in common, as far as the likeness of
// the words can tell. A person has to decide what it is worth.
type Shared struct {
	Kind memory.Kind `json:"kind"`
	// Text is the one of a repository. Those of the others are alike.
	Text         string   `json:"text"`
	Repositories []string `json:"repositories"`
}

const (
	minSharing = 3  // repositories, for a fact that they share
	maxShared  = 10 // of these facts, for one list
)

// Stored says what a push did.
type Stored struct {
	// Pushed has the repositories that are done, in the order of the push.
	Pushed []Pushed
	// Expired counts the facts of all repositories that were too old.
	Expired int
}

// storeRequest is the only line that the program reads for this work.
type storeRequest struct {
	Version      int         `json:"version"`
	Action       string      `json:"action"` // "pull", "push" or "share"
	Address      string      `json:"address"`
	CA           string      `json:"ca,omitempty"`
	Limits       storeLimits `json:"limits"`
	Repositories []Known     `json:"repositories"`
	Scratch      string      `json:"scratch"`
}

type storeLimits struct {
	Added int `json:"added"` // about one repository, in one push
	Kept  int `json:"kept"`  // about one repository, without the decisions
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
	Shared  []Shared `json:"shared"`
}

// Pull returns what the database holds about these repositories, in the same
// order, and changes nothing. A fact in the wrong form comes as an empty one,
// which nobody keeps.
func (s Store) Pull(ctx context.Context, names []string) ([]Known, error) {
	repositories := named(names)
	answer, err := s.ask(ctx, "pull", repositories, StoreTime(len(names)))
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

func named(names []string) []Known {
	repositories := make([]Known, len(names))
	for i, name := range names {
		repositories[i].Name = name
	}
	return repositories
}

// Push stores what is new, and deletes what is too old, also about repositories
// that are not among these. When it fails in the middle, it still returns what it did
// until then.
func (s Store) Push(ctx context.Context, repositories []Known) (Stored, error) {
	answer, err := s.ask(ctx, "push", repositories, StoreTime(len(repositories)))
	if err != nil {
		return Stored{}, err
	}
	done := Stored{Expired: answer.Expired}
	for i, repository := range repositories {
		if i >= len(answer.Pushed) || answer.Pushed[i].Name != repository.Name {
			err = silent(repository.Name)
			break
		}
		done.Pushed = append(done.Pushed, answer.Pushed[i])
	}
	if answer.Problem != "" {
		err = errors.New(teamProgram + ": " + s.clean(answer.Problem))
	}
	return done, err
}

// mostSharing is the longest that a search for shared facts may take. It compares each
// fact with all others.
const mostSharing = 3 * time.Minute

// Share looks for facts that several of these repositories have in common, and changes
// nothing. It is no part of a push, and starts the program again, so that no way in which
// it can fail is a problem for what the push has stored. The texts come from the runs,
// and can still be anything.
func (s Store) Share(ctx context.Context, names []string, limit time.Duration) ([]Shared, error) {
	if len(names) < minSharing {
		return nil, nil
	}
	if limit < 5*time.Second {
		return nil, errors.New("the push took all the time")
	}
	answer, err := s.ask(ctx, "share", named(names), min(limit, mostSharing))
	if err != nil {
		return nil, err
	}
	good := slices.DeleteFunc(answer.Shared, func(one Shared) bool {
		sharing := slices.Compact(slices.Sorted(slices.Values(one.Repositories)))
		return len(sharing) < minSharing || slices.ContainsFunc(sharing, func(name string) bool { return !slices.Contains(names, name) })
	})
	return good[:min(len(good), maxShared)], nil
}

func silent(name string) error { return fmt.Errorf("%s said nothing about %s", teamProgram, name) }

func (s Store) ask(ctx context.Context, action string, repositories []Known, limit time.Duration) (answer storeAnswer, err error) {
	if !s.Runner.Available(teamProgram) {
		return answer, errors.New("this needs the program " + teamProgram + ", and " + teamProgram + " is not installed: docs/team.md says how to install it")
	}
	// As for a team, no settings of a stranger are in the folder where it runs.
	scratch, err := os.MkdirTemp("", teamProgram+"-")
	if err != nil {
		return answer, err
	}
	defer os.RemoveAll(scratch)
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
		if message := s.clean(messages); message != "" {
			err = fmt.Errorf("%w: %s", err, message)
		}
		return answer, err
	}
	if json.Unmarshal(output.Bytes(), &answer) != nil { // its error could repeat a part of the answer
		return answer, errors.New(teamProgram + " gave no answer that can be read")
	}
	return answer, nil
}

// clean returns the last line of what the program says, without any secret.
func (s Store) clean(messages string) string { return redact.LastLine(s.hide(messages)) }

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
