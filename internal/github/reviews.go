package github

import (
	"context"
	"regexp"
	"strconv"
	"time"
)

// Review is what somebody wrote after looking at a pull request.
type Review struct {
	ID   int64  `json:"id"`
	User User   `json:"user"`
	Body string `json:"body"`
	// State is APPROVED, CHANGES_REQUESTED, COMMENTED, DISMISSED or PENDING.
	State string `json:"state"`
	URL   string `json:"html_url"`
	// Association is what the author is to the repository, as in a Comment.
	Association string    `json:"author_association"`
	SubmittedAt time.Time `json:"submitted_at"`
}

// Reviews returns the reviews of a pull request, oldest first.
func (c *Client) Reviews(ctx context.Context, repository string, number int) ([]Review, error) {
	return list[Review](ctx, c, "/repos/"+repository+"/pulls/"+strconv.Itoa(number)+"/reviews", nil)
}

// LineComment is a comment on a line of a pull request. Each one belongs to a review.
type LineComment struct {
	Comment
	Review int64  `json:"pull_request_review_id"`
	Path   string `json:"path"`
	// Line is where it is now, or 0 when the line is gone. Original is where it was.
	Line     int `json:"line"`
	Original int `json:"original_line"`
	// Hunk is the change around the line, which is at its end.
	Hunk string `json:"diff_hunk"`
}

// LineComments returns the comments on the lines of a pull request, oldest first.
func (c *Client) LineComments(ctx context.Context, repository string, number int) ([]LineComment, error) {
	return list[LineComment](ctx, c, "/repos/"+repository+"/pulls/"+strconv.Itoa(number)+"/comments", nil)
}

// ChangedFile is a file that a pull request changes.
type ChangedFile struct {
	Name string `json:"filename"`
	// Patch is empty when it is too large for GitHub, or not a text.
	Patch string `json:"patch"`
}

// ChangedFiles returns up to 100 files that a pull request changes.
func (c *Client) ChangedFiles(ctx context.Context, repository string, number int) ([]ChangedFile, error) {
	found, _, err := pages[ChangedFile](ctx, c, "/repos/"+repository+"/pulls/"+strconv.Itoa(number)+"/files", nil, 1)
	return found, err
}

// unsaid matches the parts of a comment that its author did not say: what GitHub does
// not show, and quoted lines, also in a list. It matches code as well, and keeps that
// in its first group, because the signs have no meaning in there.
var unsaid = regexp.MustCompile("((?m:^[ \\t]*```)(?s:.*?)(?:(?m:^[ \\t]*```)|\\z)|`+[^`\\n]+`+)" +
	`|<!--(?s:.*?)(?:-->|\z)|(?m:^[ \t]*(?:(?:[-*+]|\d+[.)])[ \t]+)*>.*$)`)

// Visible returns what the author of a comment says in it, and everybody can see.
func Visible(comment string) string { return unsaid.ReplaceAllString(comment, "$1") }
