package version

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// Order returns how to compare the versions of a component. The packages of
// Linux distributions have rules of their own.
func Order(component model.Component) func(a, b string) int {
	if component.Kind != model.KindOS {
		return Compare
	}
	distribution, _, _ := strings.Cut(strings.ToLower(component.Ecosystem), ":")
	switch distribution {
	case "debian", "echo", "ubuntu", "alpine", "chainguard", "minimos", "wolfi":
		return compareSystem
	default: // only a Trivy report has the others, and they use rpm
		return compareRPM
	}
}

// alpinePreRelease finds what Alpine writes for Debian's "~rc1".
var alpinePreRelease = regexp.MustCompile(`_(alpha|beta|pre|rc)`)

// compareSystem orders versions the way dpkg and apk do. The text and the
// numbers of a version take turns, and the revision behind the last "-" counts
// last.
func compareSystem(a, b string) int {
	return compareBy(compareTurns, alpinePreRelease.ReplaceAllString(a, "~$1"), alpinePreRelease.ReplaceAllString(b, "~$1"))
}

// rpmPart finds what counts for rpm: numbers, words, "~" and "^".
var rpmPart = regexp.MustCompile(`[0-9]+|[A-Za-z]+|[~^]`)

// compareRPM orders versions the way rpm does.
func compareRPM(a, b string) int { return compareBy(compareParts, a, b) }

func compareParts(a, b string) int {
	// An empty part marks the end, which comes after "~" and before the rest.
	left, right := append(rpmPart.FindAllString(a, -1), ""), append(rpmPart.FindAllString(b, -1), "")
	return slices.CompareFunc(left, right, func(a, b string) int {
		order := cmp.Compare(rankPart(a), rankPart(b))
		if order == 0 && isDigits(a) {
			return compareNumbers(a, b)
		}
		return cmp.Or(order, strings.Compare(a, b))
	})
}

func rankPart(part string) int {
	switch {
	case part == "~":
		return 0
	case part == "":
		return 1
	case part == "^":
		return 2
	case isLetter(part[0]):
		return 3
	default:
		return 4
	}
}

// compareBy compares the epoch, then the version, then the revision.
func compareBy(compare func(a, b string) int, a, b string) int {
	epochA, upstreamA, revisionA := splitSystem(a)
	epochB, upstreamB, revisionB := splitSystem(b)
	return cmp.Or(compareNumbers(epochA, epochB), compare(upstreamA, upstreamB), compare(revisionA, revisionB))
}

func splitSystem(value string) (epoch, upstream, revision string) {
	epoch, rest := splitEpoch(value)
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
