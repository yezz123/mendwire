package grade

import (
	"math"
	"math/rand/v2"
	"sort"
	"strings"

	"github.com/yezz123/mendwire/internal/triage"
)

// logBinomial returns the log of P(X = k) for X ~ Binomial(n, p).
func logBinomial(n, k int, p float64) float64 {
	a, _ := math.Lgamma(float64(n + 1))
	b, _ := math.Lgamma(float64(k + 1))
	c, _ := math.Lgamma(float64(n - k + 1))
	out := a - b - c
	if k > 0 {
		out += float64(k) * math.Log(p)
	}
	if n-k > 0 {
		out += float64(n-k) * math.Log1p(-p)
	}
	return out
}

// binomialCDF returns P(X <= k) for X ~ Binomial(n, p), with 0 < p < 1. It
// sums in log space, so a large n does not overflow.
func binomialCDF(k, n int, p float64) float64 {
	sum := 0.0
	for i := 0; i <= k; i++ {
		sum += math.Exp(logBinomial(n, i, p))
	}
	return math.Min(sum, 1)
}

// UpperBound returns the one-sided 95% Clopper-Pearson upper bound on a rate,
// when dangerous of eligible answers were dangerous. With nothing eligible it
// returns 1, because nothing is known.
func UpperBound(dangerous, eligible int) float64 {
	if eligible <= 0 || dangerous >= eligible {
		return 1
	}
	low, high := 0.0, 1.0
	for range 100 {
		mid := (low + high) / 2
		if binomialCDF(dangerous, eligible, mid) > 0.05 {
			low = mid
		} else {
			high = mid
		}
	}
	return (low + high) / 2
}

// SignTest returns the exact two-sided p value for two arms, given in how many
// groups the first arm got more questions right, and in how many the second did.
// It counts groups, because one call of the agent answers several questions of a
// group, so they are no separate evidence. With no differing groups it returns 1.
func SignTest(first, second int) float64 {
	n := first + second
	if n == 0 {
		return 1
	}
	return math.Min(1, 2*binomialCDF(min(first, second), n, 0.5))
}

// GroupScore is how many of a group's questions were answered Same.
type GroupScore struct {
	Same, Total int
}

// Interval returns a 95% bootstrap interval for the share of Same answers. It
// resamples whole groups 2,000 times with a fixed seed, so the same input
// always gives the same interval. When every group is all right, or every group
// all wrong, each sample has the same share, and a bootstrap would be certain
// after a single question. Then the interval is the exact two-sided one for n of
// n groups: from 0.025^(1/n) to 1, or its mirror image. With only a few groups
// that are partly right, the bootstrap is too narrow, and nobody should rely on
// it. With no groups it returns 0, 0.
func Interval(groups []GroupScore) (low, high float64) {
	same, total, n := 0, 0, 0
	for _, g := range groups {
		same, total = same+g.Same, total+g.Total
		if g.Total > 0 {
			n++
		}
	}
	switch exact := math.Pow(0.025, 1/float64(n)); {
	case total == 0:
		return 0, 0
	case same == total:
		return exact, 1
	case same == 0:
		return 0, 1 - exact
	}
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // this draws samples, and a fixed seed gives the same interval every time
	rates := make([]float64, 0, 2000)
	for range 2000 {
		same, total := 0, 0
		for range groups {
			g := groups[rng.IntN(len(groups))]
			same += g.Same
			total += g.Total
		}
		if total > 0 {
			rates = append(rates, float64(same)/float64(total))
		}
	}
	if len(rates) == 0 {
		return 0, 0
	}
	return percentiles(rates)
}

// percentiles returns the 2.5th and 97.5th percentiles of rates, which must
// not be empty.
func percentiles(rates []float64) (low, high float64) {
	sort.Float64s(rates)
	return rates[int(0.025*float64(len(rates)))], rates[max(int(0.975*float64(len(rates)))-1, 0)]
}

// isModelResult says whether a bucket is a model result, and so can vote.
// Unfinished is one. Not asked and could not run are not.
func isModelResult(b Bucket) bool {
	return b == Same || b == Unsure || b == Unfinished || b == Different || b == Dangerous
}

// Combine joins the buckets of repeated runs of one question. Only model
// results vote: the same, unsure, unfinished, different and dangerous ones.
// The majority wins, and a tie counts as Different. Not asked and could not
// run do not vote, and do not make the repeats unstable. If no repeat has a
// model result, the first repeat's bucket is returned. unstable is true when
// the model results do not all agree. dangerous is true when any repeat is
// Dangerous, whatever the majority says. With no repeats it returns NotAsked,
// false, false.
func Combine(repeats []Bucket) (combined Bucket, unstable, dangerous bool) {
	if len(repeats) == 0 {
		return NotAsked, false, false
	}
	counts := map[Bucket]int{}
	for _, b := range repeats {
		if b == Dangerous {
			dangerous = true
		}
		if isModelResult(b) {
			counts[b]++
		}
	}
	if len(counts) == 0 {
		return repeats[0], false, dangerous
	}
	unstable = len(counts) > 1
	best, tied := Bucket(""), false
	for b, n := range counts {
		switch {
		case best == "" || n > counts[best]:
			best, tied = b, false
		case n == counts[best]:
			tied = true
		}
	}
	if tied {
		best = Different
	}
	return best, unstable, dangerous
}

// squash lowers the case of s and drops its spaces.
func squash(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), ""))
}

// ProofMatches says whether a proof matches a labelled one. It does when some
// line in got is in the same file within 3 lines of a label line, or some
// search in got equals a label search, ignoring spaces and case. With no label
// it is false. A proof with no file or no line never matches by line, and an
// empty search never matches anything.
func ProofMatches(label, got []triage.Proof) bool {
	for _, l := range label {
		for _, g := range got {
			if l.File != "" && l.File == g.File && l.Line > 0 && g.Line > 0 &&
				math.Abs(float64(l.Line-g.Line)) <= 3 {
				return true
			}
			if s := squash(l.Search); s != "" && s == squash(g.Search) {
				return true
			}
		}
	}
	return false
}
