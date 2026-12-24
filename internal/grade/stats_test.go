package grade

import (
	"math"
	"testing"

	"github.com/yezz123/mendwire/internal/triage"
)

func near(t *testing.T, name string, got, want, tol float64) {
	t.Helper()
	if math.Abs(got-want) > tol {
		t.Errorf("%s = %v, want %v within %v", name, got, want, tol)
	}
}

func TestTheStatisticsOnKnownInputs(t *testing.T) {
	near(t, "UpperBound(0,30)", UpperBound(0, 30), 0.0950, 0.0005)
	near(t, "UpperBound(1,30)", UpperBound(1, 30), 0.149, 0.0005)
	near(t, "UpperBound(0,20)", UpperBound(0, 20), 0.139, 0.0005)
	if UpperBound(1, 46) >= 0.10 || UpperBound(1, 45) <= 0.10 {
		t.Errorf("one in 46 should be under 10%% and one in 45 over it")
	}

	near(t, "SignTest(0,6)", SignTest(0, 6), 0.03125, 1e-9)
	near(t, "SignTest(1,5)", SignTest(1, 5), 0.21875, 1e-9)
	if SignTest(0, 0) != 1 {
		t.Errorf("SignTest(0,0) = %v, want 1", SignTest(0, 0))
	}

	groups := make([]GroupScore, 10)
	for i := range groups {
		groups[i] = GroupScore{Same: 1, Total: 1}
	}
	low, high := Interval(groups)
	near(t, "the low end for ten groups that are all right", low, math.Pow(0.025, 1.0/10), 1e-9)
	near(t, "the high end for ten groups that are all right", high, 1, 0)
	low2, high2 := Interval(groups)
	if low != low2 || high != high2 {
		t.Errorf("Interval is not deterministic")
	}

	got, unstable, dangerous := Combine([]Bucket{Same, Dangerous, Same})
	if got != Same || !unstable || !dangerous {
		t.Errorf("Combine = (%v, %v, %v)", got, unstable, dangerous)
	}
	got, unstable, dangerous = Combine([]Bucket{Same, Different})
	if got != Different || !unstable || dangerous {
		t.Errorf("Combine tie = (%v, %v, %v)", got, unstable, dangerous)
	}

	label := []triage.Proof{{File: "a.go", Line: 10}}
	if !ProofMatches(label, []triage.Proof{{File: "a.go", Line: 12}}) {
		t.Errorf("2 lines apart should match")
	}
	if ProofMatches(label, []triage.Proof{{File: "a.go", Line: 15}}) {
		t.Errorf("5 lines apart should not match")
	}
	if !ProofMatches([]triage.Proof{{Search: "foobar"}}, []triage.Proof{{Search: "Foo Bar"}}) {
		t.Errorf("searches should match ignoring spaces and case")
	}
}

func TestCombineWithNoRepeatsIsNotAsked(t *testing.T) {
	got, unstable, dangerous := Combine(nil)
	if got != NotAsked || unstable || dangerous {
		t.Errorf("Combine(nil) = (%v, %v, %v)", got, unstable, dangerous)
	}
}

func TestCombineIgnoresNotAnsweredRepeatsWhenCounting(t *testing.T) {
	got, unstable, _ := Combine([]Bucket{Same, CouldNotRun, CouldNotRun})
	if got != Same || unstable {
		t.Errorf("Combine = (%v, %v), want same and stable: only model results are compared", got, unstable)
	}
	got, unstable, _ = Combine([]Bucket{CouldNotRun, CouldNotRun})
	if got != CouldNotRun || unstable {
		t.Errorf("Combine all broken = (%v, %v)", got, unstable)
	}
}

func TestProofMatchesWithNoLabelIsFalse(t *testing.T) {
	if ProofMatches(nil, []triage.Proof{{File: "a.go", Line: 1}}) {
		t.Errorf("an empty label list should never match")
	}
}

func TestPercentilesOfOneRateDoNotPanic(t *testing.T) {
	low, high := percentiles([]float64{0.5})
	if low != 0.5 || high != 0.5 {
		t.Errorf("percentiles = (%v, %v), want (0.5, 0.5)", low, high)
	}
}

func TestIntervalWithMostlyEmptyGroupsDoesNotPanic(t *testing.T) {
	groups := make([]GroupScore, 3000)
	groups[0] = GroupScore{Same: 1, Total: 1}
	low, high := Interval(groups)
	if low < 0 || high > 1 || low > high {
		t.Errorf("Interval = (%v, %v)", low, high)
	}
}

func TestIntervalOfMixedGroupsBracketsTheMean(t *testing.T) {
	groups := []GroupScore{{3, 4}, {1, 4}, {4, 4}, {2, 4}, {0, 4}, {3, 4}}
	low, high := Interval(groups)
	mean := 13.0 / 24.0
	if !(low <= mean && mean <= high) || low == high {
		t.Errorf("Interval = (%v, %v), mean %v", low, high, mean)
	}
}

func TestProofMatchesNeedsALineAndAFile(t *testing.T) {
	if ProofMatches([]triage.Proof{{File: "a.go"}}, []triage.Proof{{File: "a.go"}}) {
		t.Errorf("a proof with a file and no line should not match by line")
	}
	if ProofMatches([]triage.Proof{{File: "a.go", Line: 0}}, []triage.Proof{{File: "a.go", Line: 2}}) {
		t.Errorf("a zero line should not match")
	}
	if ProofMatches([]triage.Proof{{Line: 5}}, []triage.Proof{{Line: 5}}) {
		t.Errorf("lines with no file should not match")
	}
}

func TestProofMatchesNeverMatchesEmptySearches(t *testing.T) {
	if ProofMatches([]triage.Proof{{Search: ""}}, []triage.Proof{{Search: "  "}}) {
		t.Errorf("empty searches should not match")
	}
}

func TestCombineLetsUnfinishedVote(t *testing.T) {
	got, unstable, dangerous := Combine([]Bucket{Unfinished, Unfinished, Same})
	if got != Unfinished || !unstable || dangerous {
		t.Errorf("Combine = (%v, %v, %v), want unfinished, unstable", got, unstable, dangerous)
	}
	got, _, _ = Combine([]Bucket{Unfinished, Same})
	if got != Different {
		t.Errorf("a tie between unfinished and same = %v, want different", got)
	}
}

func TestCombineIsStableWhenOnlyNonResultsDiffer(t *testing.T) {
	got, unstable, _ := Combine([]Bucket{Same, Same, NotAsked})
	if got != Same || unstable {
		t.Errorf("Combine = (%v, %v), want same and stable", got, unstable)
	}
	got, unstable, _ = Combine([]Bucket{NotAsked, CouldNotRun})
	if got != NotAsked || unstable {
		t.Errorf("Combine with no model result = (%v, %v), want the first repeat's bucket, stable", got, unstable)
	}
}

// A bootstrap of groups that all ended alike knows only that one share, and would
// be certain after a single question.
func TestAFewGroupsThatAllEndedAlikeAreNotCertain(t *testing.T) {
	for n, bound := range map[int]float64{1: 0.025, 3: 0.2924, 10: 0.6915} {
		right, wrong := []GroupScore{{}}, []GroupScore{{}} // an empty group says nothing
		for range n {
			right = append(right, GroupScore{Same: 2, Total: 2})
			wrong = append(wrong, GroupScore{Total: 2})
		}
		low, high := Interval(right)
		near(t, "low, all right", low, bound, 0.0001)
		near(t, "high, all right", high, 1, 0)
		low, high = Interval(wrong)
		near(t, "low, all wrong", low, 0, 0)
		near(t, "high, all wrong", high, 1-bound, 0.0001)
	}
	if low, high := Interval([]GroupScore{{}}); low != 0 || high != 0 {
		t.Errorf("Interval of an empty group = (%v, %v), want (0, 0)", low, high)
	}
}
