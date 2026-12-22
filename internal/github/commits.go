package github

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
)

const headPrefix = "refs/heads/"

// CreateBranch points a new branch at a commit.
func (c *Client) CreateBranch(ctx context.Context, repository, branch, commit string) error {
	body := map[string]string{"ref": headPrefix + branch, "sha": commit}
	return c.call(ctx, http.MethodPost, "/repos/"+repository+"/git/refs", nil, body, nil)
}

// MoveBranch points an existing branch at another commit, dropping the commits
// it had.
func (c *Client) MoveBranch(ctx context.Context, repository, branch, commit string) error {
	body := map[string]any{"sha": commit, "force": true}
	return c.call(ctx, http.MethodPatch, "/repos/"+repository+"/git/"+headPrefix+branch, nil, body, nil)
}

// DeleteBranch removes a branch.
func (c *Client) DeleteBranch(ctx context.Context, repository, branch string) error {
	return c.call(ctx, http.MethodDelete, "/repos/"+repository+"/git/"+headPrefix+branch, nil, nil, nil)
}

// Commit is a change to publish.
type Commit struct {
	Repository string
	Branch     string
	// Parent is the commit the branch must be at. GitHub refuses the commit
	// when the branch has moved.
	Parent  string
	Message string
	Files   map[string][]byte
	Deleted []string
}

// CreateCommit adds a commit to a branch and returns its ID. GitHub signs it on
// behalf of the token's owner, so it shows as verified.
func (c *Client) CreateCommit(ctx context.Context, commit Commit) (string, error) {
	type addition struct {
		Path     string `json:"path"`
		Contents string `json:"contents"`
	}
	type deletion struct {
		Path string `json:"path"`
	}
	additions, deletions := []addition{}, []deletion{}
	for path, data := range commit.Files {
		additions = append(additions, addition{path, base64.StdEncoding.EncodeToString(data)})
	}
	for _, path := range commit.Deleted {
		deletions = append(deletions, deletion{path})
	}
	headline, body, _ := strings.Cut(commit.Message, "\n")
	request := map[string]any{
		"query": `mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid } } }`,
		"variables": map[string]any{"input": map[string]any{
			"branch":          map[string]string{"repositoryNameWithOwner": commit.Repository, "branchName": commit.Branch},
			"expectedHeadOid": commit.Parent,
			"message":         map[string]string{"headline": headline, "body": strings.TrimSpace(body)},
			"fileChanges":     map[string]any{"additions": additions, "deletions": deletions},
		}},
	}
	var response struct {
		Data struct {
			Create struct {
				Commit struct {
					OID string `json:"oid"`
				} `json:"commit"`
			} `json:"createCommitOnBranch"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := c.call(ctx, http.MethodPost, "/graphql", nil, request, &response); err != nil {
		return "", err
	}
	if len(response.Errors) > 0 {
		return "", errors.New("create commit: " + response.Errors[0].Message)
	}
	if response.Data.Create.Commit.OID == "" {
		return "", errors.New("create commit: GitHub returned no commit")
	}
	return response.Data.Create.Commit.OID, nil
}
