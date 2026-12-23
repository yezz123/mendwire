package tracker

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

func TestDigestOfALongTime(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Tracker.NewIssues = 100
	var all []model.Finding
	for i := range 4 + digestLimit + 2 {
		all = append(all, finding(fmt.Sprintf("CVE-2026-%d", i), model.SeverityHigh))
	}

	sync(t, tracker, checked(all))
	at.now = at.now.AddDate(0, 0, 1) // 11 days after publication, two are resolved
	sync(t, tracker, checked(all[2:]))
	at.now = at.now.AddDate(0, 0, 97) // 108 days after publication, one more, and one is accepted
	last := checked(all[4:])
	last.Repositories[0].Scan.Ignored = []scan.Ignored{{Finding: all[3], Reason: "not used"}}
	sync(t, tracker, last)
	at.now = at.now.AddDate(0, 0, 2)

	_, text, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// The first two do not change the median any more, and nobody has resolved
	// the accepted one.
	requireText(t, text, "| Open vulnerabilities | 27 |", "| Found in a project this week | 0 |", "| Resolved in a project this week | 1 |",
		"| Median time from publication to resolution, last 30 days | 108 days |", "\nand 2 more in the open issues.\n")
	if rows := strings.Count(text, "https://github.test/issues/"); rows != digestLimit || len(server.Issues) != len(all) {
		t.Errorf("%d rows for %d issues in:\n%s", rows, len(server.Issues), text)
	}
}
