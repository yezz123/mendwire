package source

import (
	"cmp"
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/version"
)

const cveBaseURL = "https://cveawg.mitre.org/api/cve/"

// cveRecord is the part of a CVE record written by the vendor.
type cveRecord struct {
	Metadata struct {
		ID        string    `json:"cveId"`
		State     string    `json:"state"`
		Published time.Time `json:"datePublished"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Title    string           `json:"title"`
			Affected []cveAffected    `json:"affected"`
			Metrics  []map[string]any `json:"metrics"`
		} `json:"cna"`
	} `json:"containers"`
}

type cveAffected struct {
	Vendor        string       `json:"vendor"`
	Product       string       `json:"product"`
	DefaultStatus string       `json:"defaultStatus"`
	Versions      []cveVersion `json:"versions"`
}

type cveVersion struct {
	Version         string      `json:"version"`
	LessThan        string      `json:"lessThan"`
	LessThanOrEqual string      `json:"lessThanOrEqual"`
	Status          string      `json:"status"`
	Type            string      `json:"versionType"`
	Changes         []cveChange `json:"changes"`
}

// cveChange gives the versions of a range another status from one of them on.
type cveChange struct {
	At     string `json:"at"`
	Status string `json:"status"`
}

func (c cveChange) safe() bool { return c.Status == "unaffected" }

// name returns the name of the product in lower case. Go writes itself into the
// vendor, and the package with the flaw into the product.
func (a cveAffected) name() string {
	if strings.EqualFold(a.Vendor, "Go standard library") || a.isGoTool() {
		return "go"
	}
	return strings.ToLower(a.Product)
}

// isGoTool reports whether the flaw is in a tool such as the go command, which
// is not part of the programs that it compiles.
func (a cveAffected) isGoTool() bool { return strings.EqualFold(a.Vendor, "Go toolchain") }

func fetchCVE(ctx context.Context, client *httpx.Client, baseURL, id string) (cveRecord, error) {
	var record cveRecord
	_, err := client.JSON(ctx, httpx.Request{URL: baseURL + url.PathEscape(id)}, &record)
	return record, err
}

var rangeOperator = regexp.MustCompile(`[<>=,]`)

// everything is the answer for a record that leaves the question open.
var everything = version.Ranges{{}}

// versions returns the affected versions of the named products, and those for
// which the record leaves the question open. It reports false when the record
// is about other products only.
func (r cveRecord) versions(products []string) (affected, unclear version.Ranges, named bool) {
	for _, part := range r.Containers.CNA.Affected {
		if slices.Contains(products, part.name()) {
			inside, open := part.ranges()
			affected, unclear, named = append(affected, inside...), append(unclear, open...), true
		}
	}
	return affected, unclear, named
}

// ranges returns the affected versions, and those for which the question stays
// open.
func (a cveAffected) ranges() (affected, unclear version.Ranges) {
	if strings.EqualFold(a.DefaultStatus, "affected") {
		unclear = everything // the list names the versions that are safe
	}
	for _, entry := range a.Versions {
		inside, open := entry.ranges()
		affected, unclear = append(affected, inside...), append(unclear, open...)
	}
	if !slices.ContainsFunc(affected, func(span version.Range) bool { return !span.IsExact() }) {
		unclear = everything // Oracle leaves out the releases that it no longer supports
	}
	if a.isGoTool() {
		return nil, append(unclear, affected...) // the scan does not know whether it is there
	}
	return affected, unclear
}

// ranges returns the affected versions of the entry, and those for which it
// leaves the question open.
func (v cveVersion) ranges() (affected, unclear version.Ranges) {
	for _, change := range v.Changes {
		if !change.safe() {
			unclear = everything // the flaw came back
		}
	}
	if v.Status == "unaffected" || v.Type == "git" { // a commit has no place among releases
		return nil, unclear
	}
	affected, err := v.parse()
	if err != nil {
		unclear = everything // next to what it could read
	}
	if v.Status != "affected" {
		return nil, append(unclear, affected...) // nobody checked these
	}
	for _, span := range affected {
		if release, _, more := strings.Cut(span.Fixed, "+"); more {
			// Grafana fixed 12.0.2 in 12.0.2+security-01. Both count as the same
			// version, and the scan does not know which one is there.
			unclear = append(unclear, version.Range{Introduced: release, LastAffected: release})
		}
		if span.IsExact() {
			// Node.js names only the last affected release of a line, and MongoDB
			// only the line. Both mean other releases too.
			line := version.Major(span.Introduced)
			unclear = append(unclear, version.Range{Introduced: line, LastAffected: version.EndOf(span.LastAffected)})
		}
	}
	return affected, unclear
}

// parse reads the versions that the entry describes.
func (v cveVersion) parse() (version.Ranges, error) {
	upper := strings.TrimSpace(cmp.Or(v.LessThan, v.LessThanOrEqual))
	if upper == "" || rangeOperator.MatchString(v.Version) {
		return version.ParseRanges(v.Version)
	}
	// "8.2.*" starts at 8.2. What is no version, such as "*", "n/a" or
	// "unspecified", stands for the first version of all.
	span := version.Range{Introduced: strings.TrimRight(strings.TrimSpace(v.Version), ".*xX")}
	if span.Check() != nil {
		span.Introduced = ""
	}
	span.LineFixes = v.fixes()
	switch {
	case upper == "*": // no end
	case strings.HasSuffix(upper, "*"): // a whole release line, which gets no fix of its own
		span.LastAffected = version.EndOf(upper)
	case v.LessThan != "":
		span.Fixed = upper
	default:
		span.LastAffected = upper
	}
	if err := span.Check(); err != nil {
		return nil, err
	}
	return version.Ranges{span}, nil
}

// fixes returns the fixes inside the range. F5 names one for each release line
// of nginx. Read to the letter, the one in 1.28.2 would cover 1.29.0 too, but
// that line got its own.
func (v cveVersion) fixes() []string {
	var fixes []string
	for _, change := range v.Changes {
		if change.safe() {
			fixes = append(fixes, change.At)
		}
	}
	return fixes
}

func (r cveRecord) severity() model.Severity {
	highest := model.SeverityUnknown
	for _, metric := range r.Containers.CNA.Metrics {
		for _, name := range []string{"cvssV4_0", "cvssV3_1", "cvssV3_0"} {
			details, _ := metric[name].(map[string]any)
			text, _ := details["baseSeverity"].(string)
			if severity, err := model.ParseSeverity(text); err == nil {
				highest = max(highest, severity)
			}
		}
	}
	return highest
}
