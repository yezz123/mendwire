package githubtest

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
)

// Commit is a commit made through the API.
type Commit struct {
	Parent, Message string
	Files           map[string]string
	Deleted         []string
}

// Comparison says how a commit differs from another one.
type Comparison struct {
	// Status is "ahead", "behind", "diverged" or "identical".
	Status string `json:"status"`
	Files  []File `json:"files"`
}

// File is a file that a comparison names.
type File struct {
	Name   string `json:"filename"`
	Former string `json:"previous_filename,omitempty"`
}

// listCommits returns the last commit of a branch. The default one is called main.
func (s *Server) listCommits(w http.ResponseWriter, r *http.Request) {
	commit, exists := s.Branches[cmp.Or(r.URL.Query().Get("sha"), "main")]
	if !exists {
		refuse(w, http.StatusNotFound, "Not Found")
		return
	}
	reply(w, http.StatusOK, []map[string]string{{"sha": commit}})
}

func (s *Server) compare(w http.ResponseWriter, r *http.Request) {
	found, known := s.Compared[r.PathValue("range")]
	if !known {
		refuse(w, http.StatusNotFound, "Not Found")
		return
	}
	reply(w, http.StatusOK, found)
}

func (s *Server) branch(w http.ResponseWriter, r *http.Request) {
	commit, exists := s.Branches[r.PathValue("branch")]
	if !exists {
		refuse(w, http.StatusNotFound, "Not Found")
		return
	}
	reply(w, http.StatusOK, map[string]any{"object": map[string]string{"type": "commit", "sha": commit}})
}

func (s *Server) createBranch(w http.ResponseWriter, r *http.Request) {
	sent := decode[struct{ Ref, SHA string }](r)
	branch := strings.TrimPrefix(sent.Ref, "refs/heads/")
	if _, exists := s.Branches[branch]; exists {
		refuse(w, http.StatusUnprocessableEntity, "Reference already exists")
		return
	}
	s.Branches[branch] = sent.SHA
	reply(w, http.StatusCreated, struct{}{})
}

// moveBranch also moves the open pull request made from the branch.
func (s *Server) moveBranch(w http.ResponseWriter, r *http.Request) {
	branch := r.PathValue("branch")
	if _, exists := s.Branches[branch]; !exists {
		refuse(w, http.StatusUnprocessableEntity, "Reference does not exist")
		return
	}
	sent := decode[struct {
		SHA   string
		Force bool
	}](r)
	if !sent.Force && s.Commits[sent.SHA].Parent != s.Branches[branch] {
		refuse(w, http.StatusUnprocessableEntity, "Update is not a fast forward")
		return
	}
	s.Branches[branch] = sent.SHA
	for _, pull := range s.Pulls {
		if pull.Head.Ref == branch && pull.State == "open" {
			pull.Head.SHA = s.Branches[branch]
		}
	}
	reply(w, http.StatusOK, struct{}{})
}

func (s *Server) deleteBranch(w http.ResponseWriter, r *http.Request) {
	delete(s.Branches, r.PathValue("branch"))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) createCommit(w http.ResponseWriter, input mutation) {
	if s.Branches[input.Branch.BranchName] != input.ExpectedHeadOid {
		fail(w, "Expected branch to point to another commit")
		return
	}
	made := Commit{Parent: input.ExpectedHeadOid, Message: input.Message.Headline + "\n\n" + input.Message.Body, Files: map[string]string{}}
	for _, file := range input.FileChanges.Additions {
		data, _ := base64.StdEncoding.DecodeString(file.Contents)
		made.Files[file.Path] = string(data)
	}
	for _, file := range input.FileChanges.Deletions {
		made.Deleted = append(made.Deleted, file.Path)
	}
	id := fmt.Sprintf("%040d", len(s.Commits)+1)
	s.Commits[id] = made
	s.Branches[input.Branch.BranchName] = id
	reply(w, http.StatusOK, map[string]any{"data": map[string]any{"createCommitOnBranch": map[string]any{"commit": map[string]string{"oid": id}}}})
}
