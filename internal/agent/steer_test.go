package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/synctest"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
)

// stops answers every request with the message, and lets a person stop the agent
// during one of them.
func stops(t *testing.T, host *Host, message string, during int) (requests *int) {
	t.Helper()
	requests = new(int)
	control := steer.New(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if *requests++; *requests == during {
			jobs := control.Jobs()
			if len(jobs) != 1 || jobs[0].Kind != steer.Question || jobs[0].Repository != "acme/shop" || jobs[0].MostUSD != 1 || !control.Stop(jobs[0].ID) {
				t.Errorf("jobs: %+v", jobs)
			}
		}
		fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":{"cost":0.1}}`, message)
	}))
	t.Cleanup(server.Close)
	host.Config.Providers[0].URL, host.Steer = server.URL, control
	return requests
}

func asksAboutShop() triage.Question {
	asked := question()
	asked.Repository = "acme/shop"
	return asked
}

func TestAPersonStopsAnAgent(t *testing.T) {
	t.Parallel()
	alone, _ := provider(t, "")
	together, _ := teamHost(t, func(p *play) error {
		for p.turn(lead).Error == "" {
			p.tool(lead, listTool, in{})
		}
		return nil
	})
	for name, host := range map[string]Host{"alone": alone, "a team": together} {
		requests := stops(t, &host, calls(listTool, in{}), 2)
		reply, err := (&Reader{host}).Ask(t.Context(), project(t), asksAboutShop(), 1)
		// The request that was on its way ended, so its cost is known.
		if !errors.Is(err, steer.ErrStopped) || *requests != 2 || reply.CostUSD < 0.199 || reply.CostUSD > 0.201 {
			t.Errorf("%s: $%v after %d requests, %v", name, reply.CostUSD, *requests, err)
		}
		if failedToServe(err, false) {
			t.Errorf("%s: another model takes over from an agent that a person stopped", name)
		}
		if held := host.Steer.Held(); len(held) != 1 || held[0].Why != steer.Stopped || held[0].CostUSD != reply.CostUSD || len(host.Steer.Jobs()) != 0 {
			t.Errorf("%s: held %+v", name, held)
		}
	}
}

// A team hears of the stop in the background, and that can take a moment. Until
// then, no other request may start.
func TestATeamThatWasStoppedAsksNothingMore(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		control := steer.New(true)
		ctx, end := control.Begin(t.Context(), steer.Job{Kind: steer.Question, Repository: "acme/shop"}, 1)
		team := newTeam(voice{client: &llm.Client{}}, job{budgetUSD: 5}, nil, 3, func(error) {})
		defer context.AfterFunc(ctx, team.wake)()
		if !control.Stop(control.Jobs()[0].ID) {
			t.Fatal("the job did not stop")
		}
		refused := make(chan error, 1)
		go func() {
			_, err := team.admit(ctx, teamRequest{Agent: lead})
			refused <- err
		}()
		synctest.Wait()
		if team.running != 0 {
			t.Error("a request started after the stop")
		}
		if err := <-refused; !errors.Is(err, steer.ErrStopped) {
			t.Errorf("admit = %v", err)
		}
		end(0, steer.ErrStopped)
	})
}

// stubborn is Claude Code, which answers nothing before it is done.
type stubborn struct{ control *steer.Control }

func (stubborn) Available(string) bool { return true }

func (s stubborn) Run(ctx context.Context, command execx.Command) (string, error) {
	if len(command.Args) == 1 { // it only asks for the version
		return "2.0.0 (Claude Code)", nil
	}
	s.control.Stop(s.control.Jobs()[0].ID)
	<-ctx.Done()
	return "", errors.New("claude: signal: killed")
}

func TestAPersonStopsClaudeCode(t *testing.T) {
	t.Parallel()
	control := steer.New(true)
	settings := config.Default()
	host := Host{Config: settings, Runner: stubborn{control}, Getenv: func(string) string { return "" }, Steer: control}
	reply, err := (&Reader{host}).Ask(t.Context(), project(t), asksAboutShop(), 0.75)
	if !errors.Is(err, steer.ErrStopped) || reply.CostUSD != 0.75 {
		t.Errorf("nobody knows what it cost, so the whole limit counts: $%v, %v", reply.CostUSD, err)
	}
	if held := control.Held(); len(held) != 1 || held[0].CostUSD != 0.75 {
		t.Errorf("held: %+v", held)
	}
}

// Without a kind, publish would refuse the results of a run in which somebody stopped
// such a job.
func TestEverySkillHasAKind(t *testing.T) {
	t.Parallel()
	found, err := filepath.Glob("../../skills/*/SKILL.md")
	if err != nil || len(found) == 0 {
		t.Fatalf("no skills: %v", err)
	}
	for _, file := range found {
		if name := filepath.Base(filepath.Dir(file)); kindOf[name] == "" {
			t.Errorf("nobody can stop or allow the job %s", name)
		}
	}
}
