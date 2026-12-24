package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

func readExpected(path string) ([]triage.Answer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file struct {
		Findings []triage.Answer `json:"findings"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(file.Findings) == 0 {
		return nil, fmt.Errorf("%s has no findings", path)
	}
	for i, answer := range file.Findings {
		if err := answer.Validate(); err != nil {
			return nil, fmt.Errorf("%s: findings[%d] (%s): %w", path, i, answer.Vulnerability, err)
		}
	}
	return file.Findings, nil
}

// compare holds the agent's answers against a person's. "Not sure" is safe,
// because Mendwire then treats the project as affected. Calling an affected
// project "not affected" is the mistake that must never happen.
func (a *App) compare(expected []triage.Answer, report triageReport) error {
	same, unsure, wrong, dangerous := 0, 0, 0, 0
	for _, want := range expected {
		index := slices.IndexFunc(report.Findings, func(d triage.Decided) bool {
			return hasID(d.Finding, want.Vulnerability) && model.SameName(d.Package, want.Package)
		})
		got := triage.Verdict("")
		if index >= 0 {
			got = report.Findings[index].Verdict
		}
		switch grade.Judge(want.Verdict, got) {
		case grade.Same:
			same++
			continue
		case grade.Dangerous:
			dangerous++
		case grade.Unsure:
			unsure++
		default:
			wrong++
		}
		if got == "" {
			got = "no answer"
		}
		fmt.Fprintf(a.Stderr, "%s in %s: expected %q, got %q\n", want.Vulnerability, want.Package, want.Verdict, got)
	}
	fmt.Fprintf(a.Stderr, "Compared with %d expected answers: %d the same, %d unsure, %d different, %d wrongly \"not affected\".\n", len(expected), same, unsure, wrong, dangerous)
	if wrong+dangerous > 0 {
		return errors.New("the agent's answers differ from the expected ones")
	}
	return nil
}
