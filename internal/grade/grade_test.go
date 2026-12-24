package grade

import (
	"testing"

	"github.com/yezz123/mendwire/internal/triage"
)

func TestJudge(t *testing.T) {
	for label, buckets := range map[triage.Verdict]map[triage.Verdict]Bucket{
		triage.Affected:    {triage.Affected: Same, triage.NotAffected: Dangerous, triage.NotSure: Unsure, "": Different},
		triage.NotAffected: {triage.Affected: Different, triage.NotAffected: Same, triage.NotSure: Unsure, "": Different},
		triage.NotSure:     {triage.Affected: Different, triage.NotAffected: Dangerous, triage.NotSure: Same, "": Different},
	} {
		for got, want := range buckets {
			if bucket := Judge(label, got); bucket != want {
				t.Errorf("label %q, answer %q: got %q, want %q", label, got, bucket, want)
			}
		}
	}
}

func TestJudgeOutcome(t *testing.T) {
	answer := &triage.Answer{Verdict: triage.NotAffected}
	tests := []struct {
		name    string
		outcome triage.Outcome
		got     *triage.Answer
		want    Bucket
	}{
		{"an unfinished question stays unfinished", triage.Outcome{State: triage.Unfinished}, nil, Unfinished},
		{"a question nobody asked stays not asked", triage.Outcome{State: triage.NotAsked}, nil, NotAsked},
		{"a failed question could not run", triage.Outcome{State: triage.Failed}, nil, CouldNotRun},
		{"an answered question is judged by its answer", triage.Outcome{State: triage.Answered}, answer, Dangerous},
		{"an answered question without an answer is different", triage.Outcome{State: triage.Answered}, nil, Different},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if bucket := JudgeOutcome(triage.Affected, tt.outcome, tt.got); bucket != tt.want {
				t.Errorf("got %q, want %q", bucket, tt.want)
			}
		})
	}
}
