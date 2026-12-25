package githubtest

import (
	"net/http"
	"slices"
	"strconv"

	"github.com/yezz123/mendwire/internal/github"
)

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request) {
	reply(w, http.StatusOK, map[string]any{"workflow_runs": page(w, r, s.Runs[r.URL.Query().Get("head_sha")])})
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	reply(w, http.StatusOK, map[string]any{"jobs": page(w, r, s.Jobs[id])})
}

func (s *Server) showLog(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	log, known := s.Logs[id]
	if !known {
		refuse(w, http.StatusForbidden, "Must have admin rights to Repository.")
		return
	}
	_, _ = w.Write([]byte(log))
}

func (s *Server) listArtifacts(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	found := slices.DeleteFunc(slices.Clone(s.Artifacts), func(a github.Artifact) bool { return name != "" && a.Name != name })
	reply(w, http.StatusOK, map[string]any{"total_count": len(found), "artifacts": page(w, r, found)})
}

func (s *Server) showArchive(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	archive, known := s.Archives[id]
	if !known {
		refuse(w, http.StatusGone, "Artifact has expired")
		return
	}
	_, _ = w.Write(archive)
}
