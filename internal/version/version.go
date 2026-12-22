// Package version compares version strings across ecosystems and evaluates the
// affected ranges that advisories publish.
//
// Ecosystems disagree about version syntax, so this is a tolerant comparison
// that covers semantic versions, Python versions and the forms runtimes use
// (8.4.0RC1, 10.6p2, 1.1.1w). OSV.dev does the exact per-ecosystem matching on
// its side; this package handles the sources that only publish ranges.
package version

import (
	"cmp"
	"strings"
)

// Ranks of the parts that can follow the numeric release.
const (
	rankDev = iota - 5
	rankAlpha
	rankBeta
	rankPreview
	rankOtherPreRelease
	rankEnd
	rankPost
	rankSuffix
)

var wordRanks = map[string]int{
	"dev": rankDev,
	"a":   rankAlpha, "alpha": rankAlpha,
	"b": rankBeta, "beta": rankBeta,
	"c": rankPreview, "rc": rankPreview, "pre": rankPreview, "preview": rankPreview,
	"post": rankPost, "p": rankPost, "r": rankPost, "rev": rankPost, "patch": rankPost,
}

// token is one comparable part of a version: a number, or a ranked word.
type token struct {
	numeric bool
	number  string // digits without leading zeros
	rank    int
	word    string
}

var endToken = token{rank: rankEnd}

// Compare returns -1, 0 or 1 as a sorts before, equal to or after b.
func Compare(a, b string) int {
	epochA, restA := splitEpoch(a)
	epochB, restB := splitEpoch(b)
	if order := compareNumbers(epochA, epochB); order != 0 {
		return order
	}
	tokensA, tokensB := tokenize(restA), tokenize(restB)
	for i := range max(len(tokensA), len(tokensB)) {
		left, right := endToken, endToken
		if i < len(tokensA) {
			left = tokensA[i]
		}
		if i < len(tokensB) {
			right = tokensB[i]
		}
		if order := compareTokens(left, right); order != 0 {
			return order
		}
	}
	return 0
}

// Release returns the leading numeric parts of a version, so "8.4.0RC1" gives
// ["8" "4" "0"].
func Release(value string) []string {
	_, rest := splitEpoch(value)
	var release []string
	for _, part := range tokenize(rest) {
		if !part.numeric {
			break
		}
		release = append(release, part.number)
	}
	return release
}

// SameLine reports whether two versions share their first depth release parts.
func SameLine(a, b string, depth int) bool {
	left, right := Release(a), Release(b)
	if len(left) < depth || len(right) < depth {
		return false
	}
	for i := range depth {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// Major returns the first release part, or "" when there is none.
func Major(value string) string {
	if release := Release(value); len(release) > 0 {
		return release[0]
	}
	return ""
}

func splitEpoch(value string) (epoch, rest string) {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(strings.TrimPrefix(value, "v"), "V")
	if head, tail, found := strings.Cut(value, "!"); found && isDigits(head) {
		return head, tail
	}
	if head, tail, found := strings.Cut(value, ":"); found && isDigits(head) {
		return head, tail
	}
	return "0", value
}

func tokenize(value string) []token {
	value, _, _ = strings.Cut(strings.ToLower(value), "+") // build metadata never orders
	var tokens []token
	for i := 0; i < len(value); {
		switch {
		case isDigit(value[i]):
			end := i
			for end < len(value) && isDigit(value[end]) {
				end++
			}
			tokens = append(tokens, token{numeric: true, number: trimZeros(value[i:end])})
			i = end
		case isLetter(value[i]):
			end := i
			for end < len(value) && isLetter(value[end]) {
				end++
			}
			word := value[i:end]
			rank, known := wordRanks[word]
			// OpenSSL numbers patches with a bare trailing letter: 1.1.1a is
			// newer than 1.1.1, whereas 1.1a1 is a Python alpha.
			lettered := len(word) == 1 && rank < rankEnd && end == len(value) && i > 0 && isDigit(value[i-1])
			if !known || lettered {
				// "-canary" and "~ubuntu" mark something before the release;
				// a bare letter, as in 1.1.1w, marks something after it.
				rank = rankSuffix
				if i > 0 && (value[i-1] == '-' || value[i-1] == '~') {
					rank = rankOtherPreRelease
				}
			}
			tokens = append(tokens, token{rank: rank, word: word})
			i = end
		default:
			i++
		}
	}
	return tokens
}

func compareTokens(a, b token) int {
	switch {
	case a.numeric && b.numeric:
		return compareNumbers(a.number, b.number)
	case a.numeric:
		return -compareWordToNumber(b, a)
	case b.numeric:
		return compareWordToNumber(a, b)
	}
	if order := cmp.Compare(a.rank, b.rank); order != 0 {
		return order
	}
	if a.rank == rankSuffix || a.rank == rankOtherPreRelease {
		return strings.Compare(a.word, b.word)
	}
	return 0
}

// compareWordToNumber orders a word, or the end of a version, against a
// number. A trailing zero equals the end, so 1.0 and 1.0.0 match.
func compareWordToNumber(word, number token) int {
	if word.rank == rankEnd && number.number == "0" {
		return 0
	}
	if word.rank < rankEnd {
		return -1
	}
	if word.rank > rankEnd && number.number == "0" {
		return 1
	}
	return -1
}

func compareNumbers(a, b string) int {
	a, b = trimZeros(a), trimZeros(b)
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

func trimZeros(digits string) string {
	if trimmed := strings.TrimLeft(digits, "0"); trimmed != "" {
		return trimmed
	}
	return "0"
}

func isDigits(value string) bool {
	for i := range len(value) {
		if !isDigit(value[i]) {
			return false
		}
	}
	return value != ""
}

func isDigit(b byte) bool  { return b >= '0' && b <= '9' }
func isLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }
