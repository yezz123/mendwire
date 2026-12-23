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
	Version         string `json:"version"`
	LessThan        string `json:"lessThan"`
	LessThanOrEqual string `json:"lessThanOrEqual"`
	Status          string `json:"status"`
	Type            string `json:"versionType"`
	Changes         []struct {
		At     string `json:"at"`
		Status string `json:"status"`
	} `json:"changes"`
}

// name returns the name of the product in lower case. Go writes itself into the
// vendor, and the package with the flaw into the product.
func (a cveAffected) name() string {
	switch strings.ToLower(a.Vendor) {
	case "go standard library", "go toolchain":
		return "go"
	}
	return strings.ToLower(a.Product)
}

func fetchCVE(ctx context.Context, client *httpx.Client, baseURL, id string) (cveRecord, error) {
	var record cveRecord
	_, err := client.JSON(ctx, httpx.Request{URL: baseURL + url.PathEscape(id)}, &record)
	return record, err
}

var rangeOperator = regexp.MustCompile(`[<>=,]`)

// about returns the parts of the record about the named products.
func (r cveRecord) about(products []string) []cveAffected {
	return slices.DeleteFunc(slices.Clone(r.Containers.CNA.Affected), func(affected cveAffected) bool {
		return !slices.Contains(products, affected.name())
	})
}

// affectedRanges returns the affected versions of one product. It reports false
// when the record does not settle the question for every version: when it names
// a version that cannot be read, or only exact versions, as Oracle does for the
// releases it still supports.
func affectedRanges(parts []cveAffected) (ranges version.Ranges, conclusive bool) {
	conclusive = true
	for _, affected := range parts {
		if strings.EqualFold(affected.DefaultStatus, "affected") {
			conclusive = false // the list names the versions that are safe
		}
		for _, entry := range affected.Versions {
			for _, change := range entry.Changes {
				conclusive = conclusive && change.Status == "unaffected" // else the flaw came back
			}
			if entry.Status != "affected" || entry.Type == "git" { // a commit has no place among releases
				continue
			}
			read, err := entry.ranges()
			if err != nil {
				conclusive = false
				continue
			}
			ranges = append(ranges, read...)
		}
	}
	if !slices.ContainsFunc(ranges, func(span version.Range) bool { return !span.IsExact() }) {
		conclusive = false
	}
	return ranges, conclusive
}

// ranges returns the versions that the entry describes.
func (v cveVersion) ranges() (version.Ranges, error) {
	upper := cmp.Or(v.LessThan, v.LessThanOrEqual)
	if upper == "" || rangeOperator.MatchString(v.Version) {
		return version.ParseRanges(v.Version)
	}
	// "8.2.*" starts at 8.2, and "*" at the first version of all.
	span := version.Range{Introduced: strings.TrimRight(v.Version, ".*xX"), LineFixes: v.fixes()}
	if span.Introduced == "unspecified" {
		span.Introduced = ""
	}
	switch {
	case upper == "*": // no end
	case strings.HasSuffix(upper, "*"): // a whole release line, which gets no fix of its own
		span.LastAffected = version.EndOf(upper)
	case v.LessThan != "":
		span.Fixed = v.LessThan
	default:
		span.LastAffected = v.LessThanOrEqual
	}
	return version.Ranges{span}, span.Check()
}

// fixes returns the fixes inside the range. F5 names one for each release line
// of nginx. Read to the letter, the one in 1.28.2 would cover 1.29.0 too, but
// that line got its own.
func (v cveVersion) fixes() []string {
	var fixes []string
	for _, change := range v.Changes {
		if change.Status == "unaffected" {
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
