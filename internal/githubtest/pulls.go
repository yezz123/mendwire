package githubtest

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/github"
)

const noDrafts = "Draft pull requests are not supported in this repository."

// listPulls returns the newest pull requests first, open or closed.
func (s *Server) listPulls(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	_, branch, _ := strings.Cut(query.Get("head"), ":")
	var found []*github.PullRequest
	for _, pull := range slices.Backward(s.Pulls) {
		if pull.Head.Ref == branch || !query.Has("head") && query.Get("state") == pull.State {
			found = append(found, pull)
		}
	}
	reply(w, http.StatusOK, page(w, r, found))
}

func (s *Server) createPull(w http.ResponseWriter, r *http.Request) {
	sent := decode[struct {
		Title, Body, Head, Base string
		Draft                   bool
	}](r)
	if sent.Draft && s.NoDrafts {
		refuse(w, http.StatusUnprocessableEntity, noDrafts)
		return
	}
	if tooLong(w, sent.Title, sent.Body) {
		return
	}
	number := len(s.Pulls) + 1
	pull := &github.PullRequest{
		Number: number, NodeID: fmt.Sprintf("PR_%d", number), URL: fmt.Sprintf("https://github.test/pull/%d", number),
		Title: sent.Title, Body: sent.Body, State: "open", Draft: sent.Draft,
	}
	pull.Head.Ref, pull.Head.SHA = sent.Head, s.Branches[sent.Head]
	s.Pulls = append(s.Pulls, pull)
	s.Bases[number] = sent.Base
	reply(w, http.StatusCreated, pull)
}

func (s *Server) showPull(w http.ResponseWriter, r *http.Request) {
	if pull := find(w, r, s.Pulls); pull != nil {
		reply(w, http.StatusOK, pull)
	}
}

func (s *Server) changePull(w http.ResponseWriter, r *http.Request) {
	pull := find(w, r, s.Pulls)
	if pull == nil {
		return
	}
	sent := decode[struct{ Title, Body string }](r)
	if tooLong(w, sent.Title, sent.Body) {
		return
	}
	pull.Title, pull.Body = sent.Title, sent.Body
	reply(w, http.StatusOK, pull)
}

func (s *Server) setDraft(w http.ResponseWriter, id string, draft bool) {
	if draft && s.NoDrafts {
		fail(w, noDrafts)
		return
	}
	for _, pull := range s.Pulls {
		if pull.NodeID == id {
			pull.Draft = draft
		}
	}
	reply(w, http.StatusOK, map[string]any{"data": struct{}{}})
}
