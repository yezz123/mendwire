package tracker

import (
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
)

// These are copies of what the first versions wrote into issues and comments.
// Such texts still exist, so do not change them together with the code.
const (
	oldRecord = `<!-- mendwire {"id":"CVE-2026-1","severity":"medium","summary":"Bad thing","url":"https://osv.dev/1","briefing":"https://zw.test/1","exploited":"2026-11-30","published":"2026-11-21T06:00:00Z","projects":[` +
		`{"repository":"acme/api","component":"\u0040acme/ui\u00401.0.0","path":"package-lock.json","fixed":"1.0.1","first_seen":"2026-12-01T06:00:00Z","resolved_at":"2026-12-02T06:00:00Z","due":"2026-12-04T00:00:00Z","days":3,"accepted":"not used","priority":"critical","why":"attackers already use it"},` +
		`{"repository":"acme/web","component":"\u0040acme/ui\u00401.0.0","path":"package-lock.json","fixed":"1.0.1","first_seen":"2026-12-01T06:00:00Z","pull_request":"https://github.test/pull/7","checks_fail":true,"due":"2026-12-04T00:00:00Z","days":3,"priority":"critical","why":"attackers already use it","change":"+ fix\n"}],` +
		`"answers":[{"repository":"acme/web","commit":"2222222222222222222222222222222222222222","vulnerability":"CVE-2026-1","ecosystem":"npm","package":"\u0040acme/ui","versions":["1.0.0"],"answer":"affected","reach":"hard","reason":"The page uses it.","proof":[{"file":"app.js","line":3},{"search":"sanitize("}],"asked":"2026-12-01T06:00:00Z","model":"claude"}]} -->`
	oldRecordOfTools = `<!-- mendwire {"id":"CVE-2026-2","severity":"high","summary":"Another thing","url":"https://osv.dev/1","published":"2026-11-21T06:00:00Z","projects":[` +
		`{"repository":"acme/web","component":"\u0040acme/ui\u00401.0.0","path":"package-lock.json","first_seen":"2026-12-01T06:00:00Z","due":"2026-12-31T00:00:00Z","days":30,"priority":"high","why":"this is the official rating","workaround":"https://github.test/pull/9"},` +
		`{"repository":"acme/web","component":"\u0040acme/ui\u00401.0.0","path":"tools/package-lock.json","first_seen":"2026-12-01T06:00:00Z","priority":"low","why":"only development tools have it","workaround":"https://github.test/pull/9","only_in_tools":true}]} -->`
	oldRecordOfFiles = `<!-- mendwire {"tool":"zizmor","commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","found":[{"tool":"zizmor","rule":"unpinned-uses","title":"bad","file":"a.yml","line":3,"severity":"high","url":"https://docs.zizmor.sh/unpinned-uses"}],` +
		`"project":{"repository":"acme/web","component":"","path":"","first_seen":"2026-12-01T06:00:00Z","due":"2026-12-31T00:00:00Z","days":30,"priority":"high"}} -->`
	oldRecordOfCosts   = `<!-- mendwire {"runs":[{"at":"2026-12-01T06:00:00Z","usd":1.25}]} -->`
	oldRecordOfReplies = `<!-- mendwire {"reply":true} -->`
)

func TestOldRecordsStayReadable(t *testing.T) {
	t.Parallel()
	requireSame[record](t, oldRecord)
	requireSame[record](t, oldRecordOfTools)
	requireSame[weaknessRecord](t, oldRecordOfFiles)
	requireSame[costRecord](t, oldRecordOfCosts)
	requireSame[replyRecord](t, oldRecordOfReplies)
}

// requireSame reads a record and writes it again. A field with another name or
// type would get lost on the way.
func requireSame[T any](t *testing.T, text string) {
	t.Helper()
	var state T
	if !marker.Read(text, &state) {
		t.Errorf("cannot read %s", text)
		return
	}
	again, err := marker.Append("", state)
	if err != nil || strings.TrimSpace(again) != text {
		t.Errorf("read and written again (%v):\n%s\nwant:\n%s", err, again, text)
	}
}

// Nothing has changed since an earlier version wrote the issue, so its record
// has to stay the same, with the days, the answers and the pull requests.
func TestSyncKeepsAnOldRecord(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Triage.Mode = config.TriageSuggest
	server.Issues = []*githubtest.Issue{{Number: 1, Title: "Old", Body: "Old text.\n\n" + oldRecord + "\n", State: "open", Names: []string{IssueLabel}}}
	at.now = at.now.AddDate(0, 0, 2)
	known := finding("CVE-2026-1", model.SeverityMedium)
	known.Advisory.Summary, known.Advisory.Briefing = "Bad thing", "https://zw.test/1"
	known.Advisory.Exploited = &model.Exploited{Added: "2026-11-30"}
	run := checked([]model.Finding{known})
	run.Repositories[0].Fixes = []bundle.Fix{{Plan: fix.Plan{Ecosystem: "npm", Name: "@acme/ui"}, Skipped: "a pull request is open"}}
	if got := sync(t, tracker, run); got != (Summary{Updated: 1}) {
		t.Errorf("summary = %+v", got)
	}
	text := strings.Replace(server.Issues[0].Body, `"run":"2026-12-03T06:00:00Z",`, "", 1) // only this is new
	if !strings.HasSuffix(text, oldRecord+"\n") {
		t.Errorf("the record has changed:\n%s\nwant:\n%s", text, oldRecord)
	}
}
