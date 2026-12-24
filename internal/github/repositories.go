package github

import (
	"context"
	"net/http"
)

// Repository is the part of a repository's description that Mendwire needs.
type Repository struct {
	FullName  string `json:"full_name"`
	Private   bool   `json:"private"`
	Archived  bool   `json:"archived"` // nobody can change it
	HasIssues bool   `json:"has_issues"`
	// Permissions says what the owner of the token may do here. A token can be
	// allowed less than that. Without a token, it is all false.
	Permissions struct {
		Push bool `json:"push"`
	} `json:"permissions"`
}

// Repository describes a repository.
func (c *Client) Repository(ctx context.Context, name string) (Repository, error) {
	var repository Repository
	err := c.call(ctx, http.MethodGet, "/repos/"+name, nil, nil, &repository)
	return repository, err
}
