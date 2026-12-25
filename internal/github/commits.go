package github

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/yezz123/mendwire/internal/httpx"
)

const headPrefix = "refs/heads/"

// BranchHead returns the last commit of a branch, or nothing when there is no such
// branch.
func (c *Client) BranchHead(ctx context.Context, repository, branch string) (string, error) {
	var found struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	err := c.call(ctx, http.MethodGet, "/repos/"+repository+"/git/ref/heads/"+branch, nil, nil, &found)
	if httpx.HasStatus(err, http.StatusNotFound) {
		return "", nil
	}
	return found.Object.SHA, err
}

// CreateBranch points a new branch at a commit.
func (c *Client) CreateBranch(ctx context.Context, repository, branch, commit string) error {
	body := map[string]string{"ref": headPrefix + branch, "sha": commit}
	return c.call(ctx, http.MethodPost, "/repos/"+repository+"/git/refs", nil, body, nil)
}

// MoveBranch points an existing branch at another commit, dropping the commits
// it had.
func (c *Client) MoveBranch(ctx context.Context, repository, branch, commit string) error {
	return c.pointBranch(ctx, repository, branch, commit, true)
}

// AdvanceBranch points an existing branch at a commit on top of it. GitHub refuses that
// when the branch has other commits by now, so nobody's work gets lost.
func (c *Client) AdvanceBranch(ctx context.Context, repository, branch, commit string) error {
	return c.pointBranch(ctx, repository, branch, commit, false)
}

func (c *Client) pointBranch(ctx context.Context, repository, branch, commit string, force bool) error {
	body := map[string]any{"sha": commit, "force": force}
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
	input := map[string]any{
		"branch":          map[string]string{"repositoryNameWithOwner": commit.Repository, "branchName": commit.Branch},
		"expectedHeadOid": commit.Parent,
		"message":         map[string]string{"headline": headline, "body": strings.TrimSpace(body)},
		"fileChanges":     map[string]any{"additions": additions, "deletions": deletions},
	}
	var response struct {
		Create struct {
			Commit struct {
				OID string `json:"oid"`
			} `json:"commit"`
		} `json:"createCommitOnBranch"`
	}
	const query = `mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid } } }`
	if err := c.graphql(ctx, query, input, &response); err != nil {
		return "", fmt.Errorf("create commit: %w", err)
	}
	if response.Create.Commit.OID == "" {
		return "", errors.New("create commit: GitHub returned no commit")
	}
	return response.Create.Commit.OID, nil
}
