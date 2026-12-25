package triage

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scanner"
)

// The page of an order forgets to ask whose order it is. The refund asks for the role.
var orders = map[string]string{
	"src/orders.js": `const router = require("express").Router();

router.get("/orders/:id", signedIn, async (request, response) => {
  const order = await findOrder(request.params.id);
  response.json(order);
});

router.post("/orders/:id/refund", signedIn, support, async (request, response) => {
  await refund(request.params.id);
  response.sendStatus(204);
});
`,
	"src/store.js": "function findOrder(id) {\n  return database.get(\"SELECT * FROM orders WHERE id = ?\", id);\n}\n",
	"src/roles.js": "function support(request, response, next) {\n  if (request.user.role !== \"support\") return response.sendStatus(403);\n  next();\n}\n",
	"src/menu.js":  "module.exports = [\"home\", \"orders\"];\n",
	"package.json": `{"name": "shop"}`,
	".gitignore":   "dist\n",
	"README.md":    "# Shop\n",
}

var (
	readOrder = Entry{"src/orders.js", 3, `router.get("/orders/:id", signedIn, async (request, response) => {`, "GET /orders/:id", "the customer who placed the order"}
	refund    = Entry{"src/orders.js", 8, `router.post("/orders/:id/refund", signedIn, support, async (request, response) => {`, "POST /orders/:id/refund", "the support team"}

	comesIn  = Proof{File: "src/orders.js", Line: 4, Text: "const order = await findOrder(request.params.id);"}
	doesHarm = Proof{File: "src/store.js", Line: 2, Text: `return database.get("SELECT * FROM orders WHERE id = ?", id);`}
	asksRole = Proof{File: "src/roles.js", Line: 2, Text: `if (request.user.role !== "support") return response.sendStatus(403);`}

	anybodyReads = Judgement{Verdict: Real, Reason: "Everybody who is signed in can read the orders of others.", Proof: []Proof{comesIn, doesHarm}}
	onlySupport  = Judgement{Verdict: Harmless, Reason: "Only the support team gets through.", Proof: []Proof{asksRole}}
)

// team stands for all agents: the lead, those that look at an entry, and those that doubt.
type team struct {
	mu      sync.Mutex
	listed  []EntryQuestion
	models  []string // the first one answers
	list    func(EntryQuestion) (EntryReply, error)
	checked []string // the lines that the first agents were asked about
	first   func(CodeQuestion) Judgement
	doubted []string // those that the second ones were asked about
	second  func(SecondCodeQuestion) (Judgement, error)
	opened  []string // files that every agent opens; nil when nobody knows
}

func (f *team) ListEntries(_ context.Context, _ string, question EntryQuestion, _ float64) (EntryReply, error) {
	f.listed = append(f.listed, question)
	reply, err := f.list(question)
	reply.Model = cmp.Or(reply.Model, question.Models[0])
	return reply, err
}

func (f *team) AskAboutCode(_ context.Context, _ string, question CodeQuestion, _ float64) (CodeReply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checked = append(f.checked, strconv.Itoa(question.Places[0].Line))
	return CodeReply{Judgements: map[int]Judgement{1: f.first(question)}, CostUSD: 0.1, Files: f.opened, Model: question.Models[0]}, nil
}

func (f *team) DoubtCode(_ context.Context, _ string, question SecondCodeQuestion, _ float64) (CodeReply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.doubted = append(f.doubted, strconv.Itoa(question.Places[0].Line))
	said, err := f.second(question)
	return CodeReply{Judgements: map[int]Judgement{1: said}, CostUSD: 0.1, Files: f.opened, Model: f.models[0]}, err
}

// newTeam finds both places, one of them without a check, and the second agent agrees.
func newTeam() *team {
	return &team{
		models: []string{"m"},
		list: func(question EntryQuestion) (EntryReply, error) {
			reply := EntryReply{CostUSD: 0.1}
			for _, entry := range []Entry{readOrder, refund} {
				if slices.Contains(question.Files, entry.File) {
					reply.Entries = append(reply.Entries, entry)
				}
			}
			return reply, nil
		},
		first: func(question CodeQuestion) Judgement {
			if strings.HasPrefix(question.Places[0].Problem, readOrder.Name) {
				return anybodyReads
			}
			return onlySupport
		},
		second: func(SecondCodeQuestion) (Judgement, error) { return anybodyReads, nil },
		opened: []string{},
	}
}

// notes is the memory of a test. Several agents use it at the same time.
type notes struct {
	mu    *sync.Mutex
	saved judgements
	lists map[string]Listed
}

func (n notes) Judgement(key string) (Judgement, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.saved.Judgement(key)
}

func (n notes) SaveJudgement(key string, judgement Judgement) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.saved.SaveJudgement(key, judgement)
}

func (n notes) Listed(repository string) (Listed, bool) {
	listed, known := n.lists[repository]
	return listed, known
}

func (n notes) SaveListed(repository string, listed Listed) { n.lists[repository] = listed }

func newNotes() notes { return notes{&sync.Mutex{}, judgements{}, map[string]Listed{}} }

func (f *team) explorer(memory notes, dollars float64) *Explorer {
	return &Explorer{Lead: f, Memory: memory, Judge: &Judge{Asker: f, Doubter: f, Models: f.models, Budget: NewBudget(dollars), Memory: memory, Now: time.Now}}
}

func shopIn(t *testing.T) ExploreRequest {
	t.Helper()
	dir := t.TempDir()
	for name, text := range orders {
		gittest.Write(t, dir, name, text)
	}
	return ExploreRequest{Repository: "acme/shop", Dir: dir, Skip: scanner.LeavesOut}
}

func explore(t *testing.T, explorer *Explorer, request ExploreRequest) Explored {
	t.Helper()
	explored, err := explorer.Run(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if err := explored.Validate(); err != nil {
		t.Errorf("the job that publishes would refuse this: %v", err)
	}
	return explored
}

func TestAgentsFindAMissingAccessCheck(t *testing.T) {
	t.Parallel()
	agents := newTeam()
	explored := explore(t, agents.explorer(newNotes(), 5), shopIn(t))
	if !explored.Complete() || len(explored.Problems) > 0 || len(explored.Entries) != 2 {
		t.Fatalf("%+v", explored)
	}
	want := model.Weakness{
		Tool: "access", Rule: "missing-check", Title: missingTitle, URL: missingURL, File: "src/orders.js", Line: 3, Severity: model.SeverityHigh,
	}
	if got := explored.Mistakes(); !slices.Equal(got, []model.Weakness{want}) {
		t.Errorf("mistakes: %+v", got)
	}
	if got := explored.Of(readOrder); got == nil || !slices.Equal(got.Proof, []Proof{comesIn, doesHarm}) || got.Read != nil {
		t.Errorf("the lines of the way are missing: %+v", got)
	}
	if files := agents.listed[0].Files; !slices.Equal(files, []string{"src/menu.js", "src/orders.js", "src/roles.js", "src/store.js"}) {
		t.Errorf("the lead looks at %q", files)
	}
	// Nobody has to doubt that a place is fine.
	if len(agents.checked) != 2 || !slices.Equal(agents.doubted, []string{"3"}) {
		t.Errorf("asked about %q, and doubted %q", agents.checked, agents.doubted)
	}
	table := explored.Table("acme/shop", "abc", 10_000)
	for _, text := range []string{
		"| a check is missing | GET /orders/:id in [src/orders.js:3](https://github.com/acme/shop/blob/abc/src/orders.js#L3) | the customer who placed the order | Everybody who is signed in",
		"[src/store.js:2](https://github.com/acme/shop/blob/abc/src/store.js#L2)", "A second agent looked too, and came to the same answer.",
	} {
		if !strings.Contains(table, text) {
			t.Errorf("the table lacks %q:\n%s", text, table)
		}
	}
	if rest := explored.Rest("acme/shop", "abc", 10); rest != "An agent found no missing check behind 1 other place.\n" {
		t.Errorf("rest: %q", rest)
	}
}

func TestWithoutAProofNothingIsAMistake(t *testing.T) {
	t.Parallel()
	elsewhere := Proof{File: "src/menu.js", Line: 1, Text: `module.exports = ["home", "orders"];`}
	for name, proof := range map[string][]Proof{
		"nothing":               nil,
		"one line":              {comesIn},
		"a made-up line":        {comesIn, {File: "src/store.js", Line: 2, Text: "return everything();"}},
		"a way from elsewhere":  {elsewhere, doesHarm},
		"a text about the code": {comesIn, {File: "README.md", Line: 1, Text: "# Shop"}},
		"a search":              {comesIn, {Search: "isOwner"}},
	} {
		agents := newTeam()
		agents.first = func(CodeQuestion) Judgement {
			return Judgement{Verdict: Real, Reason: "Everybody can read it.", Proof: proof}
		}
		explored := explore(t, agents.explorer(newNotes(), 5), shopIn(t))
		if got := explored.Of(readOrder); len(explored.Mistakes()) > 0 || got == nil || got.Verdict != Unclear || len(agents.checked) != 4 || len(agents.doubted) > 0 {
			t.Errorf("%s: %+v, asked %d times, doubted %d times", name, got, len(agents.checked), len(agents.doubted))
		}
	}
}

func TestASecondAgentDoubtsAMissingCheck(t *testing.T) {
	t.Parallel()
	filtered := Judgement{Verdict: Harmless, Reason: "The role is asked for.", Proof: []Proof{asksRole}}
	for name, tt := range map[string]struct {
		second, last Judgement
		want         CodeVerdict
		mistake      bool
	}{
		"agrees":                      {anybodyReads, anybodyReads, Real, true},
		"a doubt without a proof":     {Judgement{Verdict: Unclear, Reason: "A program before it may ask."}, anybodyReads, Real, true},
		"an objection with a made-up": {Judgement{Verdict: Harmless, Reason: "No.", Proof: []Proof{{File: "src/roles.js", Line: 1, Text: "no such line"}}}, anybodyReads, Real, true},
		"proves it wrong":             {filtered, filtered, Harmless, false},
		"both have a proof":           {filtered, anybodyReads, Unclear, false},
		"nobody can tell":             {filtered, Judgement{Verdict: Unclear, Reason: "It depends."}, Unclear, false},
	} {
		agents := newTeam()
		first, asked := agents.first, 0
		agents.first = func(question CodeQuestion) Judgement {
			if question.Places[0].Line != 3 {
				return first(question)
			}
			if asked++; asked == 1 {
				return anybodyReads
			}
			return tt.last
		}
		agents.second = func(SecondCodeQuestion) (Judgement, error) { return tt.second, nil }
		explored := explore(t, agents.explorer(newNotes(), 5), shopIn(t))
		got := explored.Of(readOrder)
		if got == nil || got.Verdict != tt.want || len(explored.Mistakes()) > 0 != tt.mistake || got.SecondLook() == "" {
			t.Errorf("%s: %+v, mistakes %+v", name, got, explored.Mistakes())
		}
	}
}

func TestNobodySeesAMistakeBeforeTheSecondLook(t *testing.T) {
	t.Parallel()
	agents, memory, request := newTeam(), newNotes(), shopIn(t)
	agree := agents.second
	agents.second = func(SecondCodeQuestion) (Judgement, error) { return Judgement{}, errors.New("the provider is down") }
	explored := explore(t, agents.explorer(memory, 5), request)
	if len(explored.Mistakes()) > 0 || explored.Of(readOrder) != nil || !slices.Equal(explored.Waiting(), []Entry{readOrder}) || explored.Complete() || !slices.Equal(explored.Problems, []string{"src/orders.js: nobody could look a second time: the provider is down"}) {
		t.Fatalf("%+v", explored)
	}
	if text := explored.Table("acme/shop", "abc", 10_000) + explored.Rest("acme/shop", "abc", 10); strings.Contains(text, "Everybody") || !strings.Contains(text, "Nobody has finished looking at these places yet:\n\n- GET /orders/:id in") {
		t.Errorf("a person sees\n%s", text)
	}
	if unknown := explored.Unknown(); !unknown("src/orders.js") || unknown("src/store.js") {
		t.Error("the file can still have a mistake")
	}

	// The next run does not pay for the first answer again.
	agents.second, agents.checked, agents.doubted = agree, nil, nil
	explored = explore(t, agents.explorer(memory, 5), request)
	if len(explored.Mistakes()) != 1 || len(agents.checked) > 0 || !slices.Equal(agents.doubted, []string{"3"}) || len(agents.listed) != 1 {
		t.Errorf("%+v; asked %q, doubted %q, listed %d times", explored, agents.checked, agents.doubted, len(agents.listed))
	}
}

func TestOnlyWhatChangedIsReadAgain(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		opened        []string
		file, text    string
		notes         string
		listed        []string // the files that the lead gets
		checked, seen []string
	}{
		"nothing changed":                {opened: []string{}},
		"a file of the proof":            {[]string{}, "src/store.js", "// new\n" + orders["src/store.js"], "", []string{"src/store.js"}, []string{"3"}, []string{"3"}},
		"a file that nobody opened":      {[]string{}, "src/menu.js", "module.exports = [];\n", "", []string{"src/menu.js"}, nil, nil},
		"a file that all agents opened":  {[]string{"src/menu.js"}, "src/menu.js", "module.exports = [];\n", "", []string{"src/menu.js"}, []string{"3", "8"}, []string{"3"}},
		"nobody knows what they opened":  {nil, "src/menu.js", "module.exports = [];\n", "", []string{"src/menu.js"}, []string{"3", "8"}, []string{"3"}},
		"a list of packages":             {nil, "package.json", `{"name": "store"}`, "", nil, nil, nil},
		"the lines moved":                {[]string{}, "src/orders.js", "\n" + orders["src/orders.js"], "", []string{"src/orders.js"}, []string{"4", "9"}, []string{"4"}},
		"a new test":                     {nil, "test/orders.test.js", "test();\n", "", nil, []string{"3", "8"}, []string{"3"}},
		"people say something different": {[]string{}, "", "", "Everybody may read orders.", []string{"src/menu.js", "src/orders.js", "src/roles.js", "src/store.js"}, []string{"3", "8"}, []string{"3"}},
	} {
		agents, memory, request := newTeam(), newNotes(), shopIn(t)
		agents.opened = tt.opened
		explore(t, agents.explorer(memory, 5), request)
		agents.listed, agents.checked, agents.doubted = nil, nil, nil
		if tt.file != "" {
			gittest.Write(t, request.Dir, tt.file, tt.text)
		}
		request.Notes = tt.notes
		explored := explore(t, agents.explorer(memory, 5), request)
		var files []string
		for _, question := range agents.listed {
			files = append(files, question.Files...)
		}
		slices.Sort(agents.checked)
		if !slices.Equal(files, tt.listed) || !slices.Equal(agents.checked, tt.checked) || !slices.Equal(agents.doubted, tt.seen) {
			t.Errorf("%s: the lead got %q, asked about %q, doubted %q", name, files, agents.checked, agents.doubted)
		}
		if len(explored.Mistakes()) != 1 || !explored.Complete() {
			t.Errorf("%s: %+v", name, explored)
		}
	}
}

// The lead may choose other words for a place that it has seen before. That is no reason
// to pay for the same question again.
func TestAPlaceKeepsItsWords(t *testing.T) {
	t.Parallel()
	agents, memory, request := newTeam(), newNotes(), shopIn(t)
	agents.opened = []string{}
	explore(t, agents.explorer(memory, 5), request)
	agents.checked = nil
	list := agents.list
	agents.list = func(question EntryQuestion) (EntryReply, error) {
		reply, err := list(question)
		for i := range reply.Entries {
			reply.Entries[i].Name, reply.Entries[i].Who = "An order", "somebody"
		}
		return reply, err
	}
	gittest.Write(t, request.Dir, "src/orders.js", orders["src/orders.js"]+strings.Repeat("\n", 20)+"// the end\n")
	explored := explore(t, agents.explorer(memory, 5), request)
	if len(explored.Entries) != 2 || explored.Entries[0].Name != readOrder.Name || explored.Entries[0].Who != readOrder.Who {
		t.Errorf("%+v", explored.Entries)
	}
}

func TestARemovedPlaceIsForgotten(t *testing.T) {
	t.Parallel()
	agents, memory, request := newTeam(), newNotes(), shopIn(t)
	explore(t, agents.explorer(memory, 5), request)
	if err := os.Remove(filepath.Join(request.Dir, "src/orders.js")); err != nil {
		t.Fatal(err)
	}
	if explored := explore(t, agents.explorer(memory, 5), request); len(explored.Entries) > 0 || !explored.Complete() || len(agents.listed) != 1 {
		t.Errorf("%+v", explored)
	}
}

func TestTheReportSaysWhatNobodyHasRead(t *testing.T) {
	t.Parallel()
	wrong := Entry{"src/orders.js", 3, "router.get(\"/invented\")", "GET /invented", "nobody"}
	everything := []string{"."}
	for name, tt := range map[string]struct {
		change  func(*team, *ExploreRequest)
		dollars float64
		unread  []string
		entries int
		problem string
	}{
		"the lead leaves out a folder": {func(f *team, _ *ExploreRequest) {
			f.list = func(EntryQuestion) (EntryReply, error) {
				return EntryReply{Entries: []Entry{readOrder}, Unread: []string{"src/roles.js", "src/me*"}}, nil
			}
		}, 5, []string{"src/roles.js"}, 1, ""},
		"the lead leaves out everything": {func(f *team, _ *ExploreRequest) {
			f.list = func(EntryQuestion) (EntryReply, error) { return EntryReply{Unread: []string{"src/"}}, nil }
		}, 5, everything, 0, ""},
		"the lead fails": {func(f *team, _ *ExploreRequest) {
			f.list = func(EntryQuestion) (EntryReply, error) { return EntryReply{}, errors.New("no answer") }
		}, 5, everything, 0, "the list of the places where data comes in is not complete: no answer"},
		"a line that is not there": {func(f *team, _ *ExploreRequest) {
			f.list = func(EntryQuestion) (EntryReply, error) { return EntryReply{Entries: []Entry{refund, wrong}}, nil }
		}, 5, []string{"src/orders.js"}, 1, "1 place in the list did not pass"},
		"a place without words": {func(f *team, _ *ExploreRequest) {
			f.list = func(EntryQuestion) (EntryReply, error) {
				return EntryReply{Entries: []Entry{{readOrder.File, 3, readOrder.Text, "", "all"}}}, nil
			}
		}, 5, []string{"src/orders.js"}, 0, "name is missing"},
		"a file outside": {func(f *team, _ *ExploreRequest) {
			f.list = func(EntryQuestion) (EntryReply, error) {
				return EntryReply{Entries: []Entry{{"../secret.js", 3, readOrder.Text, "GET /", "all"}}}, nil
			}
		}, 5, nil, 0, "is not inside the project"},
		"a file with a secret": {func(_ *team, r *ExploreRequest) { r.Closed = []string{"src/roles.js", "README.md"} }, 5, []string{"src/roles.js"}, 2, ""},
		"too little money":     {func(*team, *ExploreRequest) {}, 0.2, everything, 0, ""},
		"a file that is too big": {func(_ *team, r *ExploreRequest) {
			gittest.Write(t, r.Dir, "src/huge.js", strings.Repeat("a", MaxFile+1))
		}, 5, []string{"src/huge.js"}, 2, ""},
	} {
		agents, request := newTeam(), shopIn(t)
		agents.first = func(CodeQuestion) Judgement { return Judgement{Verdict: Unclear, Reason: "It depends."} }
		tt.change(agents, &request)
		memory := newNotes()
		explored := explore(t, agents.explorer(memory, tt.dollars), request)
		if !slices.Equal(explored.Unread, tt.unread) || len(explored.Entries) != tt.entries || !strings.Contains(strings.Join(explored.Problems, "\n"), tt.problem) || tt.problem == "" && len(explored.Problems) > 0 {
			t.Errorf("%s: unread %q, entries %+v, problems %q", name, explored.Unread, explored.Entries, explored.Problems)
		}
		if explored.Complete() != (len(tt.unread) == 0) {
			t.Errorf("%s: complete = %t", name, explored.Complete())
		}
		// What nobody has read is asked about again, and only that.
		if tt.dollars < 1 || slices.Equal(tt.unread, []string{"src/huge.js"}) || request.Closed != nil {
			continue
		}
		agents.listed = nil
		explore(t, agents.explorer(memory, 5), request)
		var again []string
		if len(agents.listed) > 0 {
			again = agents.listed[0].Files
		}
		if slices.Equal(tt.unread, everything) && len(again) != 4 || !slices.Equal(tt.unread, everything) && !slices.Equal(again, tt.unread) {
			t.Errorf("%s: the next run asks about %q", name, again)
		}
	}
}

// Many files take several questions. A part that is too long for the model gets shorter,
// and does not keep the lead from the files behind it.
func TestTheLeadReadsInParts(t *testing.T) {
	t.Parallel()
	agents, memory, request := newTeam(), newNotes(), shopIn(t)
	for i := range maxFiles + 50 {
		gittest.Write(t, request.Dir, fmt.Sprintf("pages/%03d.js", i), fmt.Sprintf("page(%d);\n", i))
	}
	list := agents.list
	agents.list = func(question EntryQuestion) (EntryReply, error) {
		if len(question.Files) > 150 {
			return EntryReply{CostUSD: 1}, fmt.Errorf("the agent stopped: %w", ErrUnfinished)
		}
		return list(question)
	}
	explored := explore(t, agents.explorer(memory, 10), request)
	if len(agents.listed) != 2 || len(explored.Unread) != maxFiles || len(explored.Mistakes()) != 1 || len(explored.Problems) != 1 {
		t.Fatalf("%d questions, %d unread, %+v", len(agents.listed), len(explored.Unread), explored.Problems)
	}
	agents.listed = nil
	if explored = explore(t, agents.explorer(memory, 10), request); len(agents.listed) != 2 || len(agents.listed[0].Files) != maxFiles/2 || !explored.Complete() {
		t.Errorf("%d questions, %d unread, %+v", len(agents.listed), len(explored.Unread), explored.Problems)
	}
}

func TestPeopleCanAcceptAPlace(t *testing.T) {
	t.Parallel()
	agents, request := newTeam(), shopIn(t)
	request.Accepted = func(found model.Weakness) bool { return found.ID() == MissingCheck && found.Line == 3 }
	explored := explore(t, agents.explorer(newNotes(), 5), request)
	if explored.Accepted != 1 || len(explored.Entries) != 1 || len(explored.Mistakes()) > 0 || !slices.Equal(agents.checked, []string{"8"}) {
		t.Errorf("%+v, asked about %q", explored, agents.checked)
	}
	if rest := explored.Rest("acme/shop", "abc", 10); !strings.Contains(rest, "The configuration accepts 1 place.") {
		t.Errorf("rest: %q", rest)
	}
}

// Another process wrote the results, and it ran the code of strangers.
func TestForgedAccessChecksAreRefused(t *testing.T) {
	t.Parallel()
	good := func() Explored {
		judgement := anybodyReads
		judgement.Rule, judgement.File, judgement.Line = MissingCheck, readOrder.File, readOrder.Line
		judgement.Second = &Second{Verdict: Verdict(Real)}
		return Explored{Entries: []Entry{readOrder}, Judgements: []Judgement{judgement}}
	}
	if explored := good(); explored.Validate() != nil || len(explored.Mistakes()) != 1 {
		t.Fatalf("%v, %+v", explored.Validate(), explored.Mistakes())
	}
	for name, change := range map[string]func(*Explored){
		"a file outside":       func(e *Explored) { e.Entries[0].File = "../x" },
		"no line":              func(e *Explored) { e.Entries[0].Line = 0 },
		"a long name":          func(e *Explored) { e.Entries[0].Name = strings.Repeat("a", maxEntryName+1) },
		"a long text":          func(e *Explored) { e.Entries[0].Who = strings.Repeat("a", maxEntryWho+1) },
		"a key":                func(e *Explored) { e.Entries[0].Who = "ghp_" + strings.Repeat("a1B2", 9) },
		"another rule":         func(e *Explored) { e.Judgements[0].Rule = "opengrep/x" },
		"one line":             func(e *Explored) { e.Judgements[0].Proof = e.Judgements[0].Proof[:1] },
		"a way from elsewhere": func(e *Explored) { e.Judgements[0].Proof = []Proof{doesHarm, comesIn} },
		"an invented word":     func(e *Explored) { e.Judgements[0].Second = &Second{Verdict: "sure"} },
		"more answers":         func(e *Explored) { e.Judgements = append(e.Judgements, e.Judgements[0]) },
		"too many":             func(e *Explored) { e.Entries = make([]Entry, maxEntries+1) },
	} {
		explored := good()
		explored.Entries, explored.Judgements = slices.Clone(explored.Entries), slices.Clone(explored.Judgements)
		change(&explored)
		if explored.Validate() == nil {
			t.Errorf("%s passes", name)
		}
	}
	explored := good()
	explored.Judgements[0].Second = nil
	if len(explored.Mistakes()) > 0 {
		t.Error("nobody has looked a second time")
	}
}

func TestTextsOfAnEntryStayData(t *testing.T) {
	t.Parallel()
	explored := Explored{Entries: []Entry{{"src/a.js", 1, "get()", "GET / | <img src=x> @acme", "[all](https://example.com)"}}, Unread: []string{"a`b", "."}}
	text := explored.Rest("acme/shop", "abc", 10)
	if strings.Contains(text, "<img") || strings.Contains(text, " @acme") || !strings.Contains(text, "- all of the code\n") {
		t.Errorf("%s", text)
	}
	if explored.Entries = append(explored.Entries, slices.Repeat(explored.Entries, 20)...); !strings.Contains(explored.Rest("acme/shop", "abc", 10), "- and 11 more\n") {
		t.Error("the list has no limit")
	}
}

func TestQuestionsToTheLeadHoldNoKeys(t *testing.T) {
	t.Parallel()
	agents, request := newTeam(), shopIn(t)
	key := "ghp_" + strings.Repeat("a1B2", 9)
	request.Notes, request.Organization = "Use "+key, "And "+key
	explore(t, agents.explorer(newNotes(), 5), request)
	if text := fmt.Sprintf("%+v", agents.listed); strings.Contains(text, key) || !strings.Contains(text, "Use ") {
		t.Errorf("%s", text)
	}
	if fields := reflect.TypeFor[EntryQuestion]().NumField(); fields != 6 {
		t.Errorf("look whether this test has to cover the new field, of %d", fields)
	}
}

// A limit for the whole project must not end in a report that all is well, neither today
// nor in the next run.
func TestTooManyPlacesAreNotSilentlyDropped(t *testing.T) {
	t.Parallel()
	agents, memory, request := newTeam(), newNotes(), shopIn(t)
	request.Accepted = func(model.Weakness) bool { return true } // so nobody has to look at them
	const pages = 20
	var known []Entry
	for i := range maxEntries {
		file, line := fmt.Sprintf("pages/%02d.js", i%pages), fmt.Sprintf(`get("/%d", page);`, i)
		known = append(known, Entry{file, i/pages + 1, line, fmt.Sprintf("GET /%d", i), "all"})
	}
	for i := range pages {
		var text strings.Builder
		for _, entry := range known {
			if entry.File == fmt.Sprintf("pages/%02d.js", i) {
				text.WriteString(entry.Text + "\n")
			}
		}
		gittest.Write(t, request.Dir, fmt.Sprintf("pages/%02d.js", i), text.String())
	}
	agents.list = func(EntryQuestion) (EntryReply, error) { return EntryReply{}, nil }
	explore(t, agents.explorer(memory, 5), request)
	full := memory.lists[request.Repository]
	full.Entries = known
	memory.SaveListed(request.Repository, full)
	if explored := explore(t, agents.explorer(memory, 5), request); explored.Accepted != maxEntries || !explored.Complete() {
		t.Fatalf("%d places, unread %q", explored.Accepted, explored.Unread)
	}

	gittest.Write(t, request.Dir, "shop.js", "get(\"/shop\", page);\n")
	agents.list = func(question EntryQuestion) (EntryReply, error) {
		if slices.Contains(question.Files, "shop.js") {
			return EntryReply{Entries: []Entry{{"shop.js", 1, `get("/shop", page);`, "GET /shop", "all"}}}, nil
		}
		return EntryReply{Unread: question.Files}, nil
	}
	first := explore(t, agents.explorer(memory, 5), request)
	if first.Complete() || len(first.Unread) != 1 || first.Accepted != maxEntries || len(first.Problems) != 1 {
		t.Fatalf("it says that all is well: %d places, unread %q, problems %q", first.Accepted, first.Unread, first.Problems)
	}
	agents.listed = nil
	if next := explore(t, agents.explorer(memory, 5), request); next.Complete() || !slices.Equal(next.Unread, first.Unread) || !slices.Equal(agents.listed[0].Files, first.Unread) {
		t.Errorf("the next run says that all is well: %d places, unread %q", next.Accepted, next.Unread)
	}
}

// When a provider is down, another model makes the list. It counts as long as that one is
// among those that a person has chosen.
func TestAnotherModelCanMakeTheList(t *testing.T) {
	t.Parallel()
	agents, memory, request := newTeam(), newNotes(), shopIn(t)
	agents.models = []string{"small", "large"}
	list := agents.list
	agents.list = func(question EntryQuestion) (EntryReply, error) {
		reply, err := list(question)
		reply.Model, reply.Notes = "large", []string{"small could not be used: it is down"}
		return reply, err
	}
	explored := explore(t, agents.explorer(memory, 5), request)
	if !explored.Complete() || !slices.Equal(explored.Notes, []string{"small could not be used: it is down"}) {
		t.Errorf("unread %q, notes %q", explored.Unread, explored.Notes)
	}
	asked := len(agents.listed)
	if explore(t, agents.explorer(memory, 5), request); len(agents.listed) != asked {
		t.Error("the list of a model that takes over does not count")
	}
	agents.models = []string{"small"}
	if explore(t, agents.explorer(memory, 5), request); len(agents.listed) == asked {
		t.Error("the list of a model that nobody wants any more still counts")
	}
}

// The model whose list was wrong hears it, and not the one that is down.
func TestTheSameModelCorrectsItsList(t *testing.T) {
	t.Parallel()
	agents, request := newTeam(), shopIn(t)
	agents.models = []string{"small", "large"}
	list := agents.list
	agents.list = func(question EntryQuestion) (EntryReply, error) {
		reply, err := list(question)
		reply.Model = "large"
		if len(question.Refused) == 0 {
			reply.Entries[0].Text = "made up"
		}
		return reply, err
	}
	if explored := explore(t, agents.explorer(newNotes(), 5), request); !explored.Complete() {
		t.Errorf("unread %q, problems %q", explored.Unread, explored.Problems)
	}
	if last := agents.listed[len(agents.listed)-1]; !slices.Equal(last.Models, []string{"large"}) || len(last.Refused) == 0 {
		t.Errorf("the correction goes to %q", last.Models)
	}
}
