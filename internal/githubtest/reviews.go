package githubtest

import (
	"cmp"
	"net/http"
	"strconv"

	"github.com/yezz123/mendwire/internal/github"
)

// about answers with what the server holds about the pull request in the path.
func about[T any](s *Server, held map[int][]T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if find(w, r, s.Pulls) == nil {
			return
		}
		number, _ := strconv.Atoi(r.PathValue("number"))
		reply(w, http.StatusOK, page(w, r, held[number]))
	}
}

// Say writes a comment on a pull request in the name of a person, and returns it.
func (s *Server) Say(number int, login, text string) github.Comment {
	s.lastComment++
	comment := github.Comment{ID: s.lastComment, Body: text, User: github.User{Login: login, Type: "User"}, Association: "NONE"}
	comment.URL = "https://github.test/pull/" + strconv.Itoa(number) + "#issuecomment-" + strconv.FormatInt(comment.ID, 10)
	s.PullComments[number] = append(s.PullComments[number], comment)
	return comment
}

// Review writes a review in the name of a person, with comments on lines, and returns
// its number. The state is CHANGES_REQUESTED unless the review has another one.
func (s *Server) Review(number int, login string, review github.Review, lines ...github.LineComment) int64 {
	s.lastComment++
	review.ID, review.User = s.lastComment, github.User{Login: login, Type: "User"}
	review.State = cmp.Or(review.State, "CHANGES_REQUESTED")
	review.URL = "https://github.test/pull/" + strconv.Itoa(number) + "#pullrequestreview-" + strconv.FormatInt(review.ID, 10)
	s.Reviews[number] = append(s.Reviews[number], review)
	for _, line := range lines {
		s.lastComment++
		line.ID, line.Review, line.User = s.lastComment, review.ID, review.User
		line.URL = "https://github.test/pull/" + strconv.Itoa(number) + "#discussion_r" + strconv.FormatInt(line.ID, 10)
		s.LineComments[number] = append(s.LineComments[number], line)
	}
	return review.ID
}
