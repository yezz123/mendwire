package access

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/parallel"
)

// State says whether a person has to do something.
type State string

// The states, from good to bad.
const (
	Ready    State = "ready"
	Optional State = "optional" // it is not there, and this configuration does not need it
	Missing  State = "missing"  // it is not there, and something will not work
	Broken   State = "broken"   // it is there, and does not work
)

// Group is a kind of access.
type Group string

// The groups, in the order for people.
const (
	OnGitHub     Group = "GitHub"
	Repositories Group = "Repositories"
	Models       Group = "Models"
	Programs     Group = "Programs"
)

// Item is one thing that Mendwire can or cannot reach. It never holds a key.
type Item struct {
	Group Group  `json:"group"`
	Name  string `json:"name"`
	State State  `json:"state"`
	Text  string `json:"text"`
	// Fix is what a person can do about it, and Link where.
	Fix  string `json:"fix,omitempty"`
	Link string `json:"link,omitempty"`
}

// Blocks reports whether something will not work because of this.
func (i Item) Blocks() bool { return i.State == Missing || i.State == Broken }

// Need is a model that the configuration uses, and what keeps it from running.
type Need struct {
	For, Model string
	Problem    error
	// Untested says that the model works here, but never passed the test for that.
	Untested bool
}

const (
	createApp    = "Create a GitHub App with `mendwire access create-app`"
	setupGuide   = "https://github.com/yezz123/mendwire/blob/main/docs/setup.md"
	atOnce       = 8
	loginCommand = "Run `gh auth login`"
)

// Check looks at everything that a configuration needs. It only reads.
func (k *Keys) Check(ctx context.Context, cfg config.Config, needs []Need) []Item {
	items := []Item{k.checkLogin(ctx)}
	items = append(items, k.checkApps(ctx, cfg)...)
	items = append(items, k.checkToken(ctx, ReadVariable), k.checkToken(ctx, WriteVariable))
	items = append(items, k.checkWorkflows(ctx, cfg)...)
	items = append(items, k.checkRepositories(ctx, cfg)...)
	for _, need := range needs {
		item := Item{Group: Models, Name: need.Model, State: Ready, Text: "ready for " + need.For}
		if need.Problem != nil {
			item.State, item.Text, item.Fix, item.Link = Missing, need.Problem.Error(), "Mendwire needs it for "+need.For, setupGuide
		} else if need.Untested {
			item.Text += ", but never passed a test on this computer"
			item.Fix = "Try it with `mendwire models test " + need.Model + "`"
		}
		items = append(items, item)
	}
	return append(items, k.checkPrograms(cfg)...)
}

func (k *Keys) checkLogin(ctx context.Context) Item {
	item := Item{Group: OnGitHub, Name: "gh", State: Optional, Link: "https://cli.github.com"}
	if !k.Runner.Available("gh") {
		item.Text, item.Fix = "the gh command is not installed", "Install it, and Mendwire can use its login"
		return item
	}
	login := k.Login(ctx)
	if login.Token == "" {
		item.Text, item.Fix = "gh has no login for github.com", loginCommand
		return item
	}
	user, scopes, err := k.GitHub(login.Token).User(ctx)
	switch {
	case err != nil:
		item.State, item.Text, item.Fix = Broken, "GitHub does not accept the login: "+reason(err), loginCommand
	case len(scopes) > 0 && !slices.Contains(scopes, "repo"):
		item.State, item.Text, item.Fix = Broken, user.Login+" is logged in, but the login cannot write", "Run `gh auth refresh --scopes repo`"
	default:
		item.State, item.Text, item.Link = Ready, "logged in as "+user.Login, ""
	}
	return item
}

func (k *Keys) checkApps(ctx context.Context, cfg config.Config) []Item {
	var items []Item
	for _, owner := range k.Owners() {
		app, found, err := k.App(owner)
		if !found && err == nil {
			continue
		}
		item := Item{Group: OnGitHub, Name: "GitHub App for " + owner, State: Ready}
		if err == nil {
			app, err = k.tryApp(ctx, app)
			item.Name, item.Text, item.Link = app.Name, "installed for "+app.Owner.Login, InstallPage(app)
		}
		problem, lacks := errors.AsType[*lacking](err)
		switch {
		case lacks && problem.optional:
			item.Text += ", but lacks a permission (" + problem.permissions + ") that repairs of workflows need"
		case err != nil:
			item.State, item.Text = Broken, reason(err)
			if lacks {
				item.Text = "lacks a permission (" + problem.permissions + ")"
			}
			if slices.ContainsFunc(cfg.Repositories, func(r config.Repository) bool { return strings.EqualFold(ownerOf(r.Name), owner) }) {
				item.State = Missing
			}
		}
		switch {
		case lacks:
			steps := problem.steps()
			item.Fix, item.Link = strings.ToUpper(steps[:1])+steps[1:], cmp.Or(problem.add, problem.accept)
		case item.Link == "":
			item.Fix = createApp
		case err != nil:
			item.Fix = "Choose its repositories on GitHub"
		}
		items = append(items, item)
	}
	if len(items) == 0 {
		items = append(items, Item{
			Group: OnGitHub, Name: "GitHub App", State: Optional, Text: "there is none on this computer", Fix: createApp,
			Link: "https://docs.github.com/apps",
		})
	}
	return items
}

// tryApp looks for what an app cannot do yet, and returns it with its name of
// today.
func (k *Keys) tryApp(ctx context.Context, app github.App) (github.App, error) {
	signed, err := app.Sign(time.Now())
	if err != nil {
		return app, err
	}
	client := k.GitHub(signed)
	now, _ := current(ctx, client, app)
	if _, err := k.fromApp(ctx, app.Owner.Login, writing); err != nil {
		return now, err
	}
	_, err = installed(ctx, client, app, repairing)
	if problem, lacks := errors.AsType[*lacking](err); lacks {
		problem.optional = true
	}
	return now, err
}

func (k *Keys) checkToken(ctx context.Context, name string) Item {
	item := Item{Group: OnGitHub, Name: name, State: Optional, Text: "not set", Link: setupGuide}
	token := k.Getenv(name)
	if token == "" {
		return item
	}
	user, _, err := k.GitHub(token).User(ctx)
	switch {
	case httpx.HasStatus(err, 403): // the token of an app, which belongs to nobody
		item.State, item.Text = Ready, "set"
	case err != nil:
		item.State, item.Text, item.Fix = Broken, "GitHub does not accept it: "+reason(err), "Create a new token"
	default:
		item.State, item.Text = Ready, "set, and belongs to "+user.Login
	}
	return item
}

// checkWorkflows looks at the keys that change workflows, if the configuration
// wants that.
func (k *Keys) checkWorkflows(ctx context.Context, cfg config.Config) []Item {
	if !cfg.RepairsWorkflows() {
		return nil
	}
	var items []Item
	seen := map[string]bool{}
	for _, repository := range cfg.Repositories {
		owner := ownerOf(repository.Name)
		if name := strings.ToLower(owner); !seen[name] {
			seen[name] = true
			items = append(items, k.checkWorkflowKey(ctx, owner))
		}
	}
	return items
}

func (k *Keys) checkWorkflowKey(ctx context.Context, owner string) Item {
	item := Item{Group: OnGitHub, Name: "Workflows of " + owner, State: Missing, Link: setupGuide}
	key, err := k.Workflows(ctx, owner)
	switch {
	case err != nil:
		item.Text, item.Fix = reason(err), "Finish the setup of the GitHub App"
		return item
	case key.Token == "":
		item.Text, item.Fix = "there is no key that repairs workflows", "Create a GitHub App with `mendwire access create-app`, or set "+WriteVariable
		return item
	case key.app:
		item.State, item.Text = Ready, "repairs come from "+key.From
		return item
	}
	_, scopes, err := k.GitHub(key.Token).User(ctx)
	switch {
	case err != nil || len(scopes) == 0: // checkToken says what is wrong with the key itself
		item.State, item.Text = Ready, "repairs come from "+key.From+", and GitHub does not say whether it may change workflows"
	case !slices.Contains(scopes, "workflow"):
		item.Text, item.Fix = key.From+" may not change workflows", "Create a token that has the scope workflow"
		if key.From == loginName {
			item.Fix = "Run `gh auth refresh --scopes workflow`"
		}
	default:
		item.State, item.Text = Ready, "repairs come from "+key.From
	}
	return item
}

// checkRepositories looks at each repository, and at the one with the issues.
func (k *Keys) checkRepositories(ctx context.Context, cfg config.Config) []Item {
	items := make([]Item, len(cfg.Repositories))
	_ = parallel.Run(ctx, len(items), atOnce, func(ctx context.Context, i int) error {
		items[i] = k.checkRepository(ctx, cfg.Repositories[i].Name, cfg.Mode == config.ModePullRequest)
		return nil
	})
	if name := cfg.Tracker.Repository; name != "" {
		return slices.Concat(items, []Item{k.checkTracker(ctx, name)})
	}
	return items
}

func ownerOf(repository string) string {
	owner, _, _ := strings.Cut(repository, "/")
	return owner
}

func (k *Keys) checkRepository(ctx context.Context, name string, pulls bool) Item {
	item := Item{Group: Repositories, Name: name, State: Missing, Link: "https://github.com/" + name}
	reader, err := k.Read(ctx, ownerOf(name))
	if err != nil {
		item.Text, item.Fix = reason(err), "Finish the setup of the GitHub App"
		return item
	}
	writer, err := k.Write(ctx, ownerOf(name))
	if err != nil {
		item.Text, item.Fix = reason(err), "Finish the setup of the GitHub App"
		return item
	}
	found, from, err := k.look(ctx, name, writer, reader, k.Everyday())
	if err != nil {
		item.Text, item.Fix = unreadable(err, from), createApp+", or check the name"
		return item
	}
	switch {
	case found.Archived:
		item.State, item.Text, item.Fix = Broken, "it is archived, so nobody can change it", "Remove it from mendwire.yml"
	case found.Private && reader.Token == "":
		item.Text, item.Fix = "it is private, and `mendwire run` has no key that only reads", createApp+", or set "+ReadVariable
	case !pulls:
		item.State, item.Text = Ready, "Mendwire can read it"
	default:
		if item.Text = k.cannotWrite(ctx, found, writer); item.Text != "" {
			item.Fix = createApp + ", or set " + WriteVariable
			if writer.app {
				item.Fix = "Add it to the repositories of the app"
			}
			return item
		}
		item.State, item.Text = Ready, "pull requests come from "+writer.From
	}
	return item
}

// look reads a repository with the first key that there is.
func (k *Keys) look(ctx context.Context, name string, keys ...Key) (found github.Repository, from string, err error) {
	var key Key
	if index := slices.IndexFunc(keys, func(k Key) bool { return k.Token != "" }); index >= 0 {
		key = keys[index]
	}
	found, err = k.GitHub(key.Token).Repository(ctx, name)
	return found, key.From, err
}

func unreadable(err error, from string) string {
	switch {
	case !httpx.HasStatus(err, 404):
		return reason(err)
	case from == "":
		return "GitHub does not show it without a login: it is private, or the name is wrong"
	default:
		return "GitHub does not show it to " + from
	}
}

// cannotWrite says why a key opens no pull requests in a repository, or nothing.
// What a person may do is not always what their token may do, and GitHub does not
// tell the difference before the first try.
func (k *Keys) cannotWrite(ctx context.Context, found github.Repository, writer Key) string {
	switch {
	case writer.Token == "":
		return "there is no key that opens pull requests"
	case !writer.app:
		if !found.Permissions.Push {
			return writer.From + " may not write here"
		}
		return ""
	}
	names, err := k.GitHub(writer.Token).Reachable(ctx)
	switch {
	case err != nil:
		return reason(err)
	case !slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(name, found.FullName) }):
		return writer.From + " may not open it"
	}
	return ""
}

func (k *Keys) checkTracker(ctx context.Context, name string) Item {
	item := Item{Group: Repositories, Name: name + " (issues)", State: Missing, Link: "https://github.com/" + name + "/issues"}
	writer, err := k.Issues(ctx, name)
	if err != nil {
		item.Text, item.Fix = reason(err), "Finish the setup of the GitHub App"
		return item
	}
	found, from, err := k.look(ctx, name, writer)
	switch {
	case err != nil:
		item.Text, item.Fix = unreadable(err, from), "Check tracker.repository in mendwire.yml"
	case !found.HasIssues:
		item.State, item.Text, item.Fix = Broken, "its issues are turned off", "Turn them on in the settings of the repository"
	default:
		if item.Text = k.cannotWrite(ctx, found, writer); item.Text != "" {
			item.Fix = createApp + ", or set " + WriteVariable
			break
		}
		item.State, item.Text = Ready, "issues come from "+writer.From
	}
	return item
}

// program is a command that Mendwire runs.
type program struct {
	name, use, fix, link string
	needed               bool
}

func (k *Keys) checkPrograms(cfg config.Config) []Item {
	asks := cfg.Triage.Mode.Asks() || cfg.Agent.Enabled
	scans := cfg.Scanners != config.Scanners{}
	var items []Item
	for _, program := range []program{
		{"git", "clones the repositories", "Install it", "https://git-scm.com", len(cfg.Repositories) > 0},
		{"docker", "runs Trivy, Gitleaks, zizmor and Opengrep", "Install it, or turn off scanners in mendwire.yml", "https://docs.docker.com/get-started/get-docker/", scans},
		{"mendwire-team", "runs a team of agents", "Install it as docs/team.md says", "https://github.com/yezz123/mendwire/blob/main/docs/team.md", cfg.Team.Enabled && asks},
		{"graphify", "draws the map of the code, which saves tokens", "Install it as docs/agent.md says", "https://github.com/yezz123/mendwire/blob/main/docs/agent.md#a-map-of-the-code", false},
	} {
		item := Item{Group: Programs, Name: program.name, State: Ready, Text: program.use}
		if !k.Runner.Available(program.name) {
			item.State, item.Text, item.Fix, item.Link = Optional, "not installed; it "+program.use, program.fix, program.link
			if program.needed {
				item.State = Missing
			}
		}
		items = append(items, item)
	}
	return items
}

// reason shortens an error of GitHub to what a person needs.
func reason(err error) string {
	switch {
	case httpx.HasStatus(err, 401):
		return "the key is wrong or too old"
	case httpx.HasStatus(err, 403):
		return "the key may not do this"
	}
	return fmt.Sprint(err)
}
