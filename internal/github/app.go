package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/httpx"
)

// App is a GitHub App, and the key that proves that Mendwire may act for it.
type App struct {
	ID    int64  `json:"id"`
	Slug  string `json:"slug"`
	Name  string `json:"name"`
	URL   string `json:"html_url"`
	Owner struct {
		Login string `json:"login"`
		Type  string `json:"type,omitempty"` // "User" or "Organization"
	} `json:"owner"`
	Key string `json:"pem"`
}

// Permissions says what a token may do, such as "contents": "read".
type Permissions map[string]string

// Lacking lists which of the other permissions these do not include, such as
// "contents: write".
func (p Permissions) Lacking(others Permissions) []string {
	level := map[string]int{"read": 1, "write": 2, "admin": 3}
	var lacking []string
	for name, wanted := range others {
		if level[p[name]] < level[wanted] {
			lacking = append(lacking, name+": "+wanted)
		}
	}
	slices.Sort(lacking)
	return lacking
}

// CreateApp finishes what a person began on GitHub's page for a new app. The
// code works once, for an hour, and needs no token.
func (c *Client) CreateApp(ctx context.Context, code string) (App, error) {
	var created App
	err := c.call(ctx, http.MethodPost, "/app-manifests/"+url.PathEscape(code)+"/conversions", nil, nil, &created)
	if status, ok := errors.AsType[*httpx.StatusError](err); ok { // which would show the code
		return App{}, fmt.Errorf("GitHub did not hand over the new app (%d %s); its code works once, for an hour", status.Code, http.StatusText(status.Code))
	}
	if err != nil {
		return App{}, err
	}
	if created.ID == 0 || created.Slug == "" || created.Owner.Login == "" {
		return App{}, errors.New("GitHub's answer does not describe an app")
	}
	_, err = created.key()
	return created, err
}

func (a App) key() (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(a.Key))
	if block == nil {
		return nil, errors.New("the key of the GitHub App is not in PEM format")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if key, ok := parsed.(*rsa.PrivateKey); ok && err == nil {
		return key, nil
	}
	return nil, errors.New("the key of the GitHub App is not an RSA key") // the cause could quote the key
}

// Sign returns a token that stands for the app itself, for the next minutes. It
// can only ask about installations, and for their tokens.
func (a App) Sign(now time.Time) (string, error) {
	key, err := a.key()
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{
		"iss": strconv.FormatInt(a.ID, 10),
		"iat": now.Add(-time.Minute).Unix(), // the clock here may be ahead of GitHub's
		"exp": now.Add(8 * time.Minute).Unix(),
	})
	if err != nil {
		return "", err
	}
	encode := base64.RawURLEncoding.EncodeToString
	text := encode([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + encode(claims)
	sum := sha256.Sum256([]byte(text))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", fmt.Errorf("sign for the GitHub App: %w", err)
	}
	return text + "." + encode(signature), nil
}

// App returns what GitHub knows about an app now, and what the app may ask for.
// The client needs a token that the app signed. The key is not in the answer.
func (c *Client) App(ctx context.Context) (App, Permissions, error) {
	var found struct {
		App
		Permissions Permissions `json:"permissions"`
	}
	err := c.call(ctx, http.MethodGet, "/app", nil, nil, &found)
	return found.App, found.Permissions, err
}

// Installation is an account that lets an app into its repositories.
type Installation struct {
	ID      int64 `json:"id"`
	Account struct {
		Login string `json:"login"`
		Type  string `json:"type"` // "User" or "Organization"
	} `json:"account"`
	URL         string      `json:"html_url"` // the settings of the installation
	Permissions Permissions `json:"permissions"`
	SuspendedAt *time.Time  `json:"suspended_at"`
}

// Installations lists where an app is installed. The client needs a token that
// the app signed.
func (c *Client) Installations(ctx context.Context) ([]Installation, error) {
	return list[Installation](ctx, c, "/app/installations", nil)
}

// InstallationToken is a token for the repositories of one installation.
type InstallationToken struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// InstallationToken asks for a token that can do no more than the permissions
// say. The client needs a token that the app signed.
func (c *Client) InstallationToken(ctx context.Context, installation int64, permissions Permissions) (InstallationToken, error) {
	var made InstallationToken
	path := "/app/installations/" + strconv.FormatInt(installation, 10) + "/access_tokens"
	err := c.call(ctx, http.MethodPost, path, nil, map[string]any{"permissions": permissions}, &made)
	if err == nil && made.Token == "" {
		err = errors.New("GitHub's answer has no token")
	}
	return made, err
}

// Reachable lists the repositories that an installation's token opens.
func (c *Client) Reachable(ctx context.Context) ([]string, error) {
	var names []string
	query := url.Values{"per_page": {strconv.Itoa(pageSize)}}
	for range maxPages {
		var page struct {
			Repositories []Repository `json:"repositories"`
		}
		header, err := c.send(ctx, http.MethodGet, "/installation/repositories", query, nil, &page)
		if err != nil {
			return nil, err
		}
		for _, repository := range page.Repositories {
			names = append(names, repository.FullName)
		}
		if query, err = nextPage(header); query == nil || err != nil {
			return names, err
		}
	}
	return names, nil
}

// User is an account.
type User struct {
	Login string `json:"login"`
	Type  string `json:"type"` // "User", or "Bot" for an app
}

// Person reports whether the user is no app. An account that a company made for a
// program looks like a person.
func (u User) Person() bool { return u.Type == "User" }

// User returns the owner of the client's token, and the scopes of the token.
// Only the older kind of token has scopes. The tokens of an app have no owner.
func (c *Client) User(ctx context.Context) (User, []string, error) {
	var user User
	header, err := c.send(ctx, http.MethodGet, "/user", nil, nil, &user)
	var scopes []string
	for scope := range strings.SplitSeq(header.Get("X-Oauth-Scopes"), ",") {
		if scope = strings.TrimSpace(scope); scope != "" {
			scopes = append(scopes, scope)
		}
	}
	return user, scopes, err
}
