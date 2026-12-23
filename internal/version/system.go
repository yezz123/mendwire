package version

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// Order returns how to compare the versions of a kind of component. The
// packages of Linux distributions have rules of their own.
func Order(kind model.Kind) func(a, b string) int {
	if kind == model.KindOS {
		return compareSystem
	}
	return Compare
}

// alpinePreRelease finds what Alpine writes for Debian's "~rc1".
var alpinePreRelease = regexp.MustCompile(`_(alpha|beta|pre|rc)`)

// compareSystem orders versions the way dpkg and apk do. The text and the
// numbers of a version take turns, and the revision behind the last "-" counts
// last.
func compareSystem(a, b string) int {
	epochA, upstreamA, revisionA := splitSystem(a)
	epochB, upstreamB, revisionB := splitSystem(b)
	return cmp.Or(compareNumbers(epochA, epochB), compareTurns(upstreamA, upstreamB), compareTurns(revisionA, revisionB))
}

func splitSystem(value string) (epoch, upstream, revision string) {
	epoch, rest := splitEpoch(alpinePreRelease.ReplaceAllString(value, "~$1"))
	if upstream, revision, found := strings.CutLast(rest, "-"); found {
		return epoch, upstream, revision
	}
	return epoch, rest, ""
}

func compareTurns(a, b string) int {
	for a != "" || b != "" {
		var textA, textB, numberA, numberB string
		textA, a = cutRun(a, false)
		textB, b = cutRun(b, false)
		numberA, a = cutRun(a, true)
		numberB, b = cutRun(b, true)
		if order := cmp.Or(compareText(textA, textB), compareNumbers(numberA, numberB)); order != 0 {
			return order
		}
	}
	return 0
}

// cutRun cuts off the digits, or the text up to the next digit, at the start.
func cutRun(value string, digits bool) (run, rest string) {
	end := 0
	for end < len(value) && isDigit(value[end]) == digits {
		end++
	}
	return value[:end], value[end:]
}

func compareText(a, b string) int {
	for i := range max(len(a), len(b)) {
		if order := cmp.Compare(weight(a, i), weight(b, i)); order != 0 {
			return order
		}
	}
	return 0
}

// weight says where a character sorts: "~" comes before the end of the text,
// and letters come before other signs. Alpine's "_p1" comes right after the end.
func weight(text string, i int) int {
	switch {
	case i >= len(text):
		return 0
	case text[i] == '~':
		return -1
	case text[i] == '_':
		return 1
	case isLetter(text[i]):
		return int(text[i])
	default:
		return int(text[i]) + 256
	}
}
