package github

import (
	"context"
	"net/http"
)

// Repository is the part of a repository's description that Mendwire needs.
type Repository struct {
	FullName string `json:"full_name"`
	Private  bool   `json:"private"`
}

// Repository describes a repository.
func (c *Client) Repository(ctx context.Context, name string) (Repository, error) {
	var repository Repository
	err := c.call(ctx, http.MethodGet, "/repos/"+name, nil, nil, &repository)
	return repository, err
}
