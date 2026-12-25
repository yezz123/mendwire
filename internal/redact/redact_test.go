package redact

import (
	"strings"
	"testing"
)

const (
	body = "ABCDEFGHIJ1234567890"
	long = body + body + body
	hex  = "0123456789abcdef0123456789abcdef"
)

// credentials has at least one of each kind. They are in parts, so that no
// scanner takes this file for a leak.
var credentials = []string{
	"-----BEGIN PRIVATE " + "KEY-----\n" + body + "\n-----END PRIVATE " + "KEY-----",
	"-----BEGIN RSA PRIVATE " + "KEY-----\r\n" + body + "\r\n" + body + "\r\n-----END RSA PRIVATE " + "KEY-----",
	"-----BEGIN PGP PRIVATE " + "KEY BLOCK-----\n\n" + body + "\n-----END PGP PRIVATE " + "KEY BLOCK-----",
	"ghp_" + body, "github_pat_" + body, "ghs_12345_eyJ" + body + "." + body + "." + body,
	"glpat-" + body, "glpat-" + body + ".01." + body, "glrt-t1_" + body,
	"npm_" + long, "pypi-" + long, "dckr_pat_" + body,
	"sk-ant-api03-" + body, "sk-proj-" + long, "sk-or-v1-" + hex + hex, "sk-" + hex, "llmgtwy_" + long, "hf_" + long,
	"AKIA" + body, "ASIA" + "ABCDEFGHIJ234567", "AIza" + long, "dop_v1_" + hex + hex,
	"sk_live_" + body, "rk_live_" + body, "xoxb-" + body, "xapp-1-" + body,
	"eyJhbGciOiJIUzI1NiJ9." + body + "." + body,
	"lsv2_pt_" + hex + "_" + body, "lsv2_tr_" + hex,
}

func TestText(t *testing.T) {
	t.Parallel()
	for _, credential := range credentials {
		// Proofs of the agent point to lines, so their number stays the same.
		want := "key=" + Removed + strings.Repeat("\n", strings.Count(credential, "\n")) + ", after"
		if got := Text("key=" + credential + ", after"); got != want {
			t.Errorf("%q became %q", credential, got)
		}
	}
	// Code and JSON write a line break as two letters, and the second looks like a part of the key.
	for _, sign := range []string{`\n`, `\t`, `\r`, `\\n`, `\u003c`, `\x1b`} {
		if got := Text(`"line` + sign + "ghp_" + body + `"`); got != `"line`+sign+Removed+`"` {
			t.Errorf("after %s, the key became %q", sign, got)
		}
	}
	if got := Text("-----BEGIN PRIVATE " + "KEY-----\n" + body); got != Removed+"\n" {
		t.Errorf("half a key became %q", got)
	}
	for _, harmless := range []string{
		"ghp_ and a task-list, CVE-2026-1", "npm_config_cache", "npm_package_dependencies_react_router_dom_version",
		"pypi-publish", "sk-container-id-1", "sk-admin-dashboard-panel", "llmgtwy_your_api_key_here", "hf_hub_download",
		"ASIA_PACIFIC_SOUTHEAST", "asia-northeast1", "xapp-symbolic-icons", "xoxo-and-good-night",
		"glassfish-embedded-web-container", "highp_precision_float", "-----BEGIN PUBLIC KEY-----\n" + body,
	} {
		if got := Text(harmless); got != harmless {
			t.Errorf("%q became %q", harmless, got)
		}
	}
}

// The line numbers in a proof rest on the first promise, and a text that comes
// here twice on the second.
func FuzzText(f *testing.F) {
	for _, credential := range credentials {
		f.Add("one\nkey=" + credential + "\nthree")
	}
	f.Fuzz(func(t *testing.T, text string) {
		once := Text(text)
		if got, want := strings.Count(once, "\n"), strings.Count(text, "\n"); got != want {
			t.Errorf("%q has %d line breaks, want %d", once, got, want)
		}
		if again := Text(once); again != once {
			t.Errorf("%q became %q", once, again)
		}
	})
}

func TestKey(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ text, key, want string }{
		{"wrong key the-key-of-acme, not the-key-of-acme-2", "the-key-of-acme", "wrong key [removed], not [removed]-2"},
		{"wrong key the-key-of-acme.", " the-key-of-acme\n", "wrong key [removed]."},
		{"wrong key ghp_" + body, "the-key-of-acme", "wrong key [removed]"},
		{"none of the models is loaded", "none", "none of the models is loaded"},
		{"no key", "", "no key"},
	} {
		if got := Key(tt.text, tt.key); got != tt.want {
			t.Errorf("%q became %q, want %q", tt.text, got, tt.want)
		}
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
