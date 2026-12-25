// Package access knows which key opens what on GitHub: a token from the
// environment, a GitHub App, or the login of the gh command. It also finds out
// what is still missing on this computer.
package access

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/github"
)

// The variables with a token. The one that writes never goes near project code.
// GitHub Actions sets HereVariable to the repository of the workflow.
const (
	HereVariable  = "GITHUB_REPOSITORY"
	ReadVariable  = "MENDWIRE_READ_TOKEN"
	WriteVariable = "MENDWIRE_WRITE_TOKEN"
)

const loginName = "the login of gh"

// What a token of the app may do. The app itself has all of it, unless its owner
// wants no repairs of workflows. Code of the projects can run beside the first
// kind of token. So that one cannot read issues, which tell where a project is
// vulnerable.
var (
	reading   = github.Permissions{"metadata": "read", "contents": "read", "pull_requests": "read", "actions": "read"}
	looking   = github.Permissions{"metadata": "read", "contents": "read", "pull_requests": "read", "issues": "read", "actions": "read"}
	writing   = github.Permissions{"metadata": "read", "contents": "write", "pull_requests": "write", "issues": "write", "actions": "read"}
	repairing = github.Permissions{"metadata": "read", "contents": "write", "pull_requests": "write", "workflows": "write"}
)

// Key is a token, and where it comes from.
type Key struct {
	Token string
	From  string // for people; it never shows the token
	app   bool
}

// Keys finds the key for each job. Create one with its fields, and share it: it
// remembers the tokens of an app until they are old.
type Keys struct {
	Getenv func(string) string
	Runner execx.Runner
	// GitHub returns a client with a token.
	GitHub func(token string) *github.Client
	// Apps is the folder with the GitHub Apps. Empty means that there are none.
	Apps string
	// UseLogin allows the login of gh, which belongs to a real person. Without
	// it, gh is never asked.
	UseLogin bool

	mu    sync.Mutex
	lent  map[string]lease
	login *Key // of gh, once it was asked
}

// lease is a token of an app. They last an hour, and a run can take two.
type lease struct {
	key     Key
	expires time.Time
}

// Folder is where this computer keeps the GitHub Apps, or "" when it has no
// place for them. It is never in a checkout, where a commit could take them along.
func Folder() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "mendwire", "apps")
}

// workflow reports whether this is a GitHub Actions job. It gets its keys by name
// there, and nothing else counts.
func (k *Keys) workflow() bool { return k.Getenv(HereVariable) != "" }

// Everyday returns the token of a workflow or of a person, for what is public.
func (k *Keys) Everyday() Key {
	for _, name := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
		if token := k.Getenv(name); token != "" {
			return Key{Token: token, From: name}
		}
	}
	return Key{}
}

// Read returns the key for the repositories of an owner that cannot write. Code
// of the projects runs beside it. So it never is the login of gh, which can
// write. Without a key, only public repositories open.
func (k *Keys) Read(ctx context.Context, owner string) (Key, error) {
	if token := k.Getenv(ReadVariable); token != "" {
		return Key{Token: token, From: ReadVariable}, nil
	}
	return k.fromApp(ctx, owner, reading)
}

// Write returns the key that opens pull requests in the repositories of an owner.
func (k *Keys) Write(ctx context.Context, owner string) (Key, error) {
	return k.write(ctx, owner, writing)
}

// Workflows returns the key that opens pull requests with changed workflows.
// GitHub wants another permission for these, which only this key of an app has.
func (k *Keys) Workflows(ctx context.Context, owner string) (Key, error) {
	return k.write(ctx, owner, repairing)
}

func (k *Keys) write(ctx context.Context, owner string, permissions github.Permissions) (Key, error) {
	if token := k.Getenv(WriteVariable); token != "" {
		return Key{Token: token, From: WriteVariable}, nil
	}
	if key, err := k.fromApp(ctx, owner, permissions); err != nil || key.Token != "" {
		return key, err
	}
	return k.Login(ctx), nil
}

// Issues returns the key that writes the issues of a repository. GitHub gives
// every workflow a token for its own repository, so only issues in another one
// need a key of a person. Outside a workflow, the everyday token may be for
// something else.
func (k *Keys) Issues(ctx context.Context, repository string) (Key, error) {
	everyday := k.Everyday()
	if everyday.Token != "" && strings.EqualFold(k.Getenv(HereVariable), repository) {
		return everyday, nil
	}
	if token := k.Getenv(WriteVariable); token != "" {
		return Key{Token: token, From: WriteVariable}, nil
	}
	if k.workflow() {
		return Key{}, nil
	}
	if key, err := k.fromApp(ctx, ownerOf(repository), writing); err != nil || key.Token != "" {
		return key, err
	}
	if everyday.Token != "" {
		return everyday, nil
	}
	return k.Login(ctx), nil
}

// Look returns a key for showing a person what is on GitHub. It never is the key
// that was made for writing.
func (k *Keys) Look(ctx context.Context, owner string) Key {
	if token := k.Getenv(ReadVariable); token != "" {
		return Key{Token: token, From: ReadVariable}
	}
	if key, err := k.fromApp(ctx, owner, looking); err == nil && key.Token != "" {
		return key
	}
	if key := k.Everyday(); key.Token != "" {
		return key
	}
	return k.Login(ctx)
}

// Login returns the token of the gh command, if it is installed and logged in.
func (k *Keys) Login(ctx context.Context) Key {
	if !k.UseLogin || k.workflow() || !k.Runner.Available("gh") {
		return Key{}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.login == nil {
		var token strings.Builder
		_, err := k.Runner.Run(ctx, execx.Command{
			Name: "gh", Args: []string{"auth", "token", "--hostname", "github.com"}, Stdout: &token, Timeout: 10 * time.Second, Env: k.ghSettings(),
		})
		if ctx.Err() != nil {
			return Key{}
		}
		k.login = &Key{}
		if text := strings.TrimSpace(token.String()); err == nil && text != "" {
			k.login = &Key{Token: text, From: loginName}
		}
	}
	return *k.login
}

// ghSettings names what gh needs to find its login, beyond what every program
// gets: its own folder, and the keyring on Linux.
func (k *Keys) ghSettings() []string {
	var settings []string
	for _, name := range []string{"GH_CONFIG_DIR", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "APPDATA", "LOCALAPPDATA"} {
		if value := k.Getenv(name); value != "" {
			settings = append(settings, name+"="+value)
		}
	}
	return settings
}

// fromApp returns a token of the app of an owner, or none without such an app.
func (k *Keys) fromApp(ctx context.Context, owner string, permissions github.Permissions) (Key, error) {
	if k.workflow() {
		return Key{}, nil
	}
	app, found, err := k.App(owner)
	if err != nil || !found {
		return Key{}, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	name := strings.ToLower(owner) + " " + fmt.Sprint(permissions)
	if known := k.lent[name]; time.Until(known.expires) > 15*time.Minute {
		return known.key, nil
	}
	signed, err := app.Sign(time.Now())
	if err != nil {
		return Key{}, err
	}
	client := k.GitHub(signed)
	installation, err := installed(ctx, client, app, permissions)
	if err != nil {
		return Key{}, err
	}
	made, err := client.InstallationToken(ctx, installation.ID, permissions)
	if err != nil {
		return Key{}, fmt.Errorf("the GitHub App %s: %w", app.Slug, err)
	}
	key := Key{Token: made.Token, From: "the GitHub App " + app.Slug, app: true}
	if k.lent == nil {
		k.lent = map[string]lease{}
	}
	k.lent[name] = lease{key, made.ExpiresAt}
	return key, nil
}

// lacking says that an app may not do something. Its owner can change that.
type lacking struct {
	app, permissions string
	// GitHub asks twice: first the owner of the app, on the page add, and then
	// the owner of the repositories. Without add, the first step is done.
	add, accept string
	optional    bool // only repairs of workflows need it
}

func (l *lacking) Error() string {
	return fmt.Sprintf("the GitHub App %s lacks a permission (%s); %s", l.app, l.permissions, l.steps())
}

func (l *lacking) steps() string {
	if l.add == "" {
		return "accept it at " + l.accept
	}
	return "add it at " + l.add + ", and then accept it at " + l.accept
}

// installed finds the installation of an app with its owner. Only the owner can
// have one, because the app is private.
func installed(ctx context.Context, client *github.Client, app github.App, permissions github.Permissions) (github.Installation, error) {
	all, err := client.Installations(ctx)
	if err != nil {
		return github.Installation{}, fmt.Errorf("the GitHub App %s: %w", app.Slug, err)
	}
	index := slices.IndexFunc(all, func(i github.Installation) bool { return strings.EqualFold(i.Account.Login, app.Owner.Login) })
	if index >= 0 && all[index].SuspendedAt == nil && len(all[index].Permissions.Lacking(permissions)) == 0 {
		return all[index], nil
	}
	app, registered := current(ctx, client, app)
	switch {
	case index < 0:
		return github.Installation{}, fmt.Errorf("the GitHub App %s is not installed yet; choose its repositories at %s", app.Slug, InstallPage(app))
	case all[index].SuspendedAt != nil:
		return github.Installation{}, fmt.Errorf("the GitHub App %s is suspended; see %s", app.Slug, InstallPage(app))
	}
	found := all[index]
	problem := &lacking{
		app: app.Slug, permissions: strings.Join(found.Permissions.Lacking(permissions), ", "), accept: cmp.Or(found.URL, InstallPage(app)),
	}
	if len(registered.Lacking(permissions)) > 0 {
		app.Owner.Type = cmp.Or(app.Owner.Type, found.Account.Type) // Mendwire did not always save it
		problem.add = SettingsPage(app) + "/permissions"
	}
	return github.Installation{}, problem
}

// current returns an app as GitHub knows it now, and what it may ask for. Its
// owner can change both there, also the name. When GitHub does not tell, the app
// stays as it was saved.
func current(ctx context.Context, client *github.Client, app github.App) (github.App, github.Permissions) {
	now, permissions, err := client.App(ctx)
	if err != nil || now.ID != app.ID || !slugPattern.MatchString(now.Slug) {
		return app, nil
	}
	app.Name, app.Slug, app.Owner.Type = now.Name, now.Slug, now.Owner.Type
	return app, permissions
}

// SettingsPage is where the owner of an app changes it.
func SettingsPage(app github.App) string {
	account := ""
	if app.Owner.Type == "Organization" {
		account = "organizations/" + app.Owner.Login + "/"
	}
	return "https://github.com/" + account + "settings/apps/" + app.Slug
}

// InstallPage is where a person chooses the repositories of an app.
func InstallPage(app github.App) string {
	return "https://github.com/apps/" + app.Slug + "/installations/new"
}

var (
	ownerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	slugPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)
)

func (k *Keys) file(owner string) string {
	return filepath.Join(k.Apps, strings.ToLower(owner)+".json")
}

// App returns the app of an owner, if this computer has one.
func (k *Keys) App(owner string) (app github.App, found bool, err error) {
	if k.Apps == "" || !ownerPattern.MatchString(owner) {
		return app, false, nil
	}
	data, err := os.ReadFile(k.file(owner))
	if errors.Is(err, fs.ErrNotExist) {
		return app, false, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &app)
	}
	if err == nil && (app.ID == 0 || !slugPattern.MatchString(app.Slug) || !strings.EqualFold(app.Owner.Login, owner)) {
		err = errors.New("it does not describe the app of this owner")
	}
	if err != nil {
		return github.App{}, false, fmt.Errorf("read the GitHub App in %s: %w", k.file(owner), err)
	}
	return app, true, nil
}

// Owners lists the accounts that have an app on this computer.
func (k *Keys) Owners() []string {
	if k.Apps == "" {
		return nil
	}
	entries, err := os.ReadDir(k.Apps)
	if err != nil {
		return nil
	}
	var owners []string
	for _, entry := range entries {
		if owner, isApp := strings.CutSuffix(entry.Name(), ".json"); isApp && ownerPattern.MatchString(owner) {
			owners = append(owners, owner)
		}
	}
	return owners
}

// Save keeps an app for later commands, where only this user can read it. An
// earlier app of the same owner stays beside it, because its key exists nowhere
// else.
func (k *Keys) Save(app github.App) error {
	switch {
	case k.Apps == "":
		return errors.New("this computer has no folder for the settings of programs")
	case !ownerPattern.MatchString(app.Owner.Login) || !slugPattern.MatchString(app.Slug):
		return errors.New("GitHub's answer has a name that no account can have")
	}
	data, err := json.MarshalIndent(app, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(k.Apps, 0o700); err != nil {
		return err
	}
	path := k.file(app.Owner.Login)
	if earlier, found, _ := k.App(app.Owner.Login); found {
		if err := os.Rename(path, fmt.Sprintf("%s.%d", path, earlier.ID)); err != nil {
			return err
		}
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(append(data, '\n'))
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lent = nil
	return cmp.Or(err, file.Close())
}
