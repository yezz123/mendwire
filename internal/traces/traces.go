// Package traces sends what agents do to a service that shows it to people, such
// as LangSmith: what each agent was told, wrote and used, and what Mendwire made of
// its answer. It speaks the protocol of OpenTelemetry, which many services take.
//
// It is off until a person names the service and the repositories in the
// environment. No file of a project can turn it on. A Span can be nil. Then nothing
// is sent, so nobody has to check.
package traces

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/httpx"
)

const (
	// Repositories is the variable with the repositories whose work may be sent. The
	// other two are the usual ones of OpenTelemetry. People also set those for other
	// programs, so they turn nothing on.
	Repositories = "MENDWIRE_TRACES"
	address      = "OTEL_EXPORTER_OTLP_ENDPOINT"
	headers      = "OTEL_EXPORTER_OTLP_HEADERS"

	// patience is how long a command waits at its end until everything is sent.
	patience = 10 * time.Second
	// minSecret is shorter than any key. The headers also hold plain words.
	minSecret = 20
)

// Sender sends the work of one command.
type Sender struct {
	http         *httpx.Client
	url, host    string
	version      string
	header       http.Header
	secrets      []string // what the headers hold
	repositories []string
	patience     time.Duration

	ctx     context.Context // of the requests, which go on when the work was stopped
	stop    context.CancelFunc
	sending sync.WaitGroup

	mu       sync.Mutex // for what follows
	sent     int
	problems []error
}

// Open reads the environment. It returns nil when no person has turned this on, and
// an error when something is missing for it.
func Open(getenv func(string) string, client *httpx.Client, version string) (*Sender, error) {
	s := &Sender{http: client.WithoutRedirects(), version: version, header: http.Header{}, patience: patience}
	for name := range strings.SplitSeq(getenv(Repositories), ",") {
		if name = strings.TrimSpace(name); name != "" {
			s.repositories = append(s.repositories, name)
		}
	}
	if len(s.repositories) == 0 {
		return nil, nil //nolint:nilnil // a nil sender is one that is off
	}
	for _, name := range s.repositories {
		if owner, project, _ := strings.Cut(name, "/"); owner == "" || project == "" || strings.ContainsAny(name, "* ") {
			return nil, fmt.Errorf("%s has to list repositories such as acme/web, with commas between them", Repositories)
		}
	}
	target, err := url.Parse(strings.TrimSpace(getenv(address)))
	switch {
	case err != nil || target.Host == "" || target.User != nil: // quoting it could show a password
		return nil, fmt.Errorf("%s has to be the address of the service that shows them, without a password", address)
	case target.Scheme != "https" && (target.Scheme != "http" || !here(target.Hostname())):
		return nil, fmt.Errorf("%s has to start with https://", address)
	}
	s.url, s.host = target.JoinPath("v1", "traces").String(), target.Host
	for pair := range strings.SplitSeq(getenv(headers), ",") {
		if strings.TrimSpace(pair) == "" {
			continue
		}
		name, value, found := strings.Cut(pair, "=")
		value, err := url.PathUnescape(strings.TrimSpace(value))
		if name = strings.TrimSpace(name); !found || name == "" || err != nil {
			return nil, fmt.Errorf("%s has to look like name=value,name=value", headers) // no value, which can be a key
		}
		s.header.Set(name, value)
		for _, word := range append(strings.Fields(value), value) {
			if len(word) >= minSecret {
				s.secrets = append(s.secrets, word)
			}
		}
	}
	s.ctx, s.stop = context.WithCancel(context.Background())
	return s, nil
}

// here reports whether a host is this computer.
func here(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

// wants reports whether the work on a repository may be sent.
func (s *Sender) wants(repository string) bool {
	return slices.ContainsFunc(s.repositories, func(name string) bool { return strings.EqualFold(name, repository) })
}

// send sends a finished tree in the background. The work never waits for that, and
// does not fail with it.
func (s *Sender) send(spans []*Span) {
	s.sending.Go(func() {
		defer func() { // a crash here would end the whole program
			if value := recover(); value != nil {
				s.mu.Lock()
				defer s.mu.Unlock()
				s.problems = append(s.problems, fmt.Errorf("a crash of Mendwire, so please report this: %v", value))
			}
		}()
		for _, body := range encode(spans, s.version) {
			header := s.header.Clone()
			header.Set("Content-Type", "application/x-protobuf")
			_, err := s.http.Bytes(s.ctx, httpx.Request{
				Method: http.MethodPost, URL: s.url, Header: header, Content: body, Secrets: s.secrets, Repeatable: true,
			})
			if err != nil {
				s.mu.Lock()
				defer s.mu.Unlock()
				s.problems = append(s.problems, err)
				return // without its first part, nobody could read the rest
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.sent++
	})
}

// Close waits a little until everything is sent. It returns a line for a person,
// who should know what left the computer.
func (s *Sender) Close() (string, error) {
	if s == nil {
		return "", nil
	}
	timer := time.AfterFunc(s.patience, s.stop)
	s.sending.Wait()
	timer.Stop()
	s.stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	all := s.sent + len(s.problems)
	if all == 0 {
		return "no steps were sent, because no agent worked on a repository in " + Repositories, nil
	}
	if len(s.problems) > 0 {
		return "", fmt.Errorf("%d of %d questions and changes could not be sent: %w", len(s.problems), all, s.problems[0])
	}
	return fmt.Sprintf("the steps of the agents were sent to %s, for %d questions and changes", s.host, all), nil
}
