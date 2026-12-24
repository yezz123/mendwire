package githubtest

import (
	"net/http"
	"strconv"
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
