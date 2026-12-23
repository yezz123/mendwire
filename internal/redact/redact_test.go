package redact

import (
	"strings"
	"testing"
)

func TestText(t *testing.T) {
	t.Parallel()
	const hidden = "ABCDEFGHIJ1234567890"
	for _, text := range []string{
		"token ghp_" + hidden, "key=sk-ant-api03-" + hidden, "AKIA" + hidden, "github_pat_" + hidden,
		"-----BEGIN RSA PRIVATE KEY-----\n" + hidden + "\n-----END RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\n" + hidden,
		"Bearer eyJhbGciOiJIUzI1NiJ9." + hidden + "." + hidden,
	} {
		got := Text("before " + text + "\nafter")
		if strings.Contains(got, hidden) || !strings.HasPrefix(got, "before ") {
			t.Errorf("%q became %q", text, got)
		}
		// Proofs of the agent point to lines.
		if strings.Count(got, "\n") != strings.Count(text, "\n")+1 {
			t.Errorf("%q has another number of lines: %q", text, got)
		}
	}
	const harmless = "ghp_ and a task-list, CVE-2026-1"
	if got := Text(harmless); got != harmless {
		t.Errorf("%q became %q", harmless, got)
	}
}

func TestLastLine(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 290)
	for messages, want := range map[string]string{
		"":                                 "",
		"one\ntwo":                         "two",
		"one\r\n two \r\n\n":               "two",
		"one\n" + long + long:              (long + long)[:maxLine],
		long + " ghp_ABCDEFGHIJ1234567890": long + " " + Removed,
	} {
		if got := LastLine(messages); got != want {
			t.Errorf("%q became %q, want %q", messages, got, want)
		}
	}
}
