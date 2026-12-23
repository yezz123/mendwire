package github

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// SecurityAdvisory is an advisory published by a repository's maintainers.
type SecurityAdvisory struct {
	GHSA            string    `json:"ghsa_id"`
	CVE             string    `json:"cve_id"`
	URL             string    `json:"html_url"`
	Summary         string    `json:"summary"`
	Description     string    `json:"description"`
	Severity        string    `json:"severity"`
	PublishedAt     time.Time `json:"published_at"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		VulnerableRange string `json:"vulnerable_version_range"`
		PatchedVersions string `json:"patched_versions"`
	} `json:"vulnerabilities"`
}

// SecurityAdvisories returns a repository's 100 most recent published
// advisories. Older ones have long since reached the shared databases.
func (c *Client) SecurityAdvisories(ctx context.Context, repository string) ([]SecurityAdvisory, error) {
	var advisories []SecurityAdvisory
	query := url.Values{"state": {"published"}, "sort": {"published"}, "direction": {"desc"}, "per_page": {strconv.Itoa(pageSize)}}
	err := c.call(ctx, http.MethodGet, "/repos/"+repository+"/security-advisories", query, nil, &advisories)
	return advisories, err
}
